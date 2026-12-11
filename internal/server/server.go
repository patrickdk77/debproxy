// Package server exposes the apt repository over HTTP: static signed snapshots
// (/current, /{date}, /{snapshot-id}), a dynamic /live view of upstream plus
// cache, the global pool with lazy pull-through, and the published signing keys.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/avail"
	"github.com/debproxy/debproxy/internal/config"
	"github.com/debproxy/debproxy/internal/ingest"
	"github.com/debproxy/debproxy/internal/metadata"
	"github.com/debproxy/debproxy/internal/metrics"
	"github.com/debproxy/debproxy/internal/model"
	"github.com/debproxy/debproxy/internal/publish"
	"github.com/debproxy/debproxy/internal/safego"
	"github.com/debproxy/debproxy/internal/signing"
	"github.com/debproxy/debproxy/internal/storage"
	"github.com/debproxy/debproxy/internal/upstream"
	"github.com/debproxy/debproxy/internal/valkeycache"
	"github.com/debproxy/debproxy/internal/webhook"
)

// Server handles all repository HTTP requests.
type Server struct {
	cfg        *config.Config
	store      storage.Storage
	index      metadata.MetadataIndex
	key        *signing.Key
	client     *http.Client
	indexCache *upstream.IndexCache
	notifier   *webhook.Notifier
	exists     *ingest.ExistsCache // shared with syncer; nil disables re-index

	mu               sync.Mutex
	liveCache        map[string]*liveEntry          // key: os/codename
	stagedLive       map[string]*stagedLiveEntry    // key: os/codename; see stageLiveEntry
	liveBuilding     map[string]chan struct{}       // in-flight builds
	retryCancel      map[string]context.CancelFunc  // background mismatch retries
	retiredLive      map[string][]*retiredLiveEntry // key: os/codename; see retireLiveEntryLocked
	pendingPeerAdopt map[string]context.CancelFunc  // key: os/codename; see handleLiveUpdatedMessage

	// validOSCodename and validTriple bound metric-label cardinality to the
	// configured universe. Keys are "os/codename" and "os/codename/upstream"
	// respectively, built once from cfg.ResolvedLayouts. Deeper path segments
	// (section, first-letter bucket, package name, filename) are per-package
	// and unbounded, so they're never validated or used as metric labels.
	validOS         map[string]bool
	validOSCodename map[string]bool
	validTriple     map[string]bool

	// snapList caches each OS's snapshot listing for snapListTTL; see
	// resolveSnapshot.
	snapListMu sync.Mutex
	snapList   map[string]snapListEntry

	// valkey optionally backs /live's compressed serving artifacts with a
	// shared Valkey deployment so multiple debproxy replicas avoid redundant
	// compression work. Nil unless EnableValkey is called; see valkey.go.
	valkey *serverValkeyBacking

	// keyPayloads holds the published public-key files, rendered once
	// from the in-memory signing key so /keys/* never reaches the
	// storage backend. See serveKeyFromMemory in keys.go.
	keyPayloadsOnce sync.Once
	keyPayloads     map[string][]byte

	// resolveMu guards the two maps below; see resolvePoolPackage.
	resolveMu       sync.Mutex
	resolveMiss     map[string]time.Time
	resolveInflight map[string]*resolveFlight
}

const (
	// liveMaxAge is how long a client -- or an intermediate cache/CDN --
	// may reuse a /live or /current response without revalidating; it is
	// what httpCacheControl advertises.
	//
	// Deliberately its own value rather than derived from the rebuild
	// schedule. schedule.refresh governs how often this replica goes
	// looking for new upstream data, a question about upstreams; this
	// governs how long a client may hold an InRelease whose referenced
	// files all have to stay fetchable, a question about memory (see
	// liveRetiredRetention, which is pinned to it). Deriving one from the
	// other at a multi-hour refresh interval would keep every superseded
	// generation -- hundreds of MB for a large layout -- resident for
	// that entire interval.
	liveMaxAge = 5 * time.Minute

	// liveExpiryJitter is the maximum random spread added on top of
	// schedule.refresh when dating a live entry's expiry. Replicas that
	// adopted the same generation share its builtAt exactly, so without
	// this they would all go stale on the same instant and rebuild in one
	// synchronized burst.
	liveExpiryJitter = 5 * time.Minute
)

// liveSwitchoverDelay is how long a newly-built generation is held staged
// -- resolvable by hash on every replica, but not yet served on any
// plain-named path and not yet named by any InRelease -- before every
// replica promotes it at once. See stageLiveEntry.
//
// It has to comfortably exceed the time a peer needs to fetch a whole
// layout's compressed indexes from the publisher (tens of MB over the
// local network, against serverValkeyBacking.peerHTTP's 30s per-request
// timeout), because a peer that has not finished staging when the deadline
// passes promotes late, which is the split this whole mechanism exists to
// close. The budget a peer actually gets is this minus its own
// liveUpdateInvalidateJitter draw, so 30s leaves at least 20s to pull a
// full layout. A peer that overruns anyway still promotes as soon as its
// own fetch completes, so the cost of being wrong here is a brief window
// on one replica, not a stuck generation.
//
// Note this bounds only when the new generation starts being ADVERTISED.
// Its files answer by-hash from the moment each one lands (see
// stagePartialLiveEntry), so a slow fetch delays the switchover, never
// by-hash availability of what has already arrived.
//
// A var, not a const, so tests can shrink it to keep runtime fast without
// touching production behavior -- same as liveUpdateInvalidateJitter.
var liveSwitchoverDelay = 30 * time.Second

// liveRetiredRetention bounds how long a superseded live generation's files
// remain fetchable after being retired (see retireLiveEntryLocked). This is
// what makes Acquire-By-Hash (see internal/publish) actually safe for the
// dynamically-regenerated /live view: a client that already fetched Release
// (or a by-hash path) from the generation about to be retired must still be
// able to fetch everything that Release referenced, even though /live keeps
// rebuilding out from under it -- otherwise every rebuild would 404 any
// client mid-flight between its Release fetch and its Packages/Sources
// fetch, which is the exact "File has unexpected size" race Acquire-By-Hash
// exists to prevent in the first place.
//
// Must be at least as long as /live's own HTTP Cache-Control max-age (see
// httpCacheControl, which derives its value from liveMaxAge so the two can
// never drift apart): a client -- or an intermediate cache/CDN -- is
// entitled to keep using a Release it fetched for that *entire* window
// before revalidating, and the worst case is a rebuild retiring that exact
// generation moments after the client fetched it, not moments before the
// window closes. An earlier, much shorter 1-minute value let exactly this
// happen in production: a client held a ~3-minute-old Release, its by-hash
// fetch 404'd against the too-short window, and it fell back to the
// plain-named path -- straight back into the race Acquire-By-Hash exists to
// prevent. The 5-minute margin on top of liveMaxAge covers network/
// processing delay and more than one rebuild landing inside the window
// under heavier-than-normal churn.
//
// This bounds only the window AFTER a generation stops being current.
// The mirror-image window, before it becomes current, is covered by
// staging instead -- see stageLiveEntry/liveSwitchoverDelay.
const liveRetiredRetention = liveMaxAge + 5*time.Minute

var errUnknownSelector = errors.New("unknown snapshot selector")

type liveEntry struct {
	av     *avail.Available
	files  map[string][]byte
	hashes map[string]string // plain file key -> sha256 from Release; O(1) ETag lookup
	built  time.Time
	// expiry is when this entry stops being considered fresh, at which
	// point the next request for it serves it anyway and kicks off a
	// background rebuild (see getLive). Derived from schedule.refresh --
	// see Server.liveExpiry -- so the live view re-checks upstream on the
	// same cadence the background refresher does, rather than on a second
	// independent timer of its own.
	//
	// The zero value means "no timer at all", which is what
	// schedule.refresh being disabled resolves to: nothing then rebuilds
	// this layout except a peer's live-updated notice or a cold start.
	// Always test it with stale(), never with a bare Before/After -- a
	// zero expiry is infinitely far in the past to time.After and would
	// otherwise read as permanently stale, the exact inverse of what it
	// means.
	expiry time.Time
	// fingerprint is avail.QuickFingerprint's result as of this entry's
	// build, or empty when the build had a fetch failure, a stale mismatch
	// or a stale fallback, or the files were adopted from a peer whose
	// notice does not mark its build clean (see liveUpdatedMsg.Clean), so
	// the next rebuildLive always does a full build. Lets the next rebuild
	// (see rebuildLive) tell "upstreams reported no real change" apart
	// from "something is actually different" for the cost of one cheap
	// Release-digest read per upstream, before ever paying for a full
	// avail.Build -- see QuickFingerprint's own doc comment.
	fingerprint string
}

// stale reports whether this entry is past its expiry and a background
// rebuild should be started for it. A zero expiry is never stale -- see
// the field's own doc comment.
func (e *liveEntry) stale(now time.Time) bool {
	return !e.expiry.IsZero() && now.After(e.expiry)
}

// liveExpiry dates a live entry built at builtAt, from schedule.refresh
// plus up to liveExpiryJitter of spread. Returns the zero time when
// schedule.refresh is disabled, meaning the entry never expires on a timer
// -- see liveEntry.expiry.
func (s *Server) liveExpiry(builtAt time.Time) time.Time {
	refresh := s.cfg.Schedule.RefreshInterval()
	if refresh <= 0 {
		return time.Time{}
	}
	return builtAt.Add(refresh + valkeycache.RandDuration(liveExpiryJitter))
}

// lookupByHash finds the plain-named file whose hash (from Release, see
// hashes' own doc comment) matches hash, and returns its bytes. by-hash
// requests are resolved this way rather than by storing a literal
// by-hash-named entry in files: generateLiveFiles sets
// publish.SuiteInput.SkipByHash, so a by-hash sibling is never written to
// this cache in the first place, which would otherwise be an exact
// duplicate of a plain-named entry's bytes -- doubling /live's in-memory
// footprint, and (via publishLiveUpdate enumerating every key in files)
// doubling every peer replica's adoption fetch traffic and memory too, for
// files that can just as well be served by deriving which plain key a
// given hash belongs to. e.hashes is small (bounded by the number of
// Packages/Sources compressed variants for one layout, typically a few
// dozen at most), so a linear scan here is cheap relative to either an
// HTTP round trip or a re-hash of a multi-MB file.
func (e *liveEntry) lookupByHash(hash string) (data []byte, plainKey string, ok bool) {
	for key, h := range e.hashes {
		if h == hash {
			if d, ok := e.files[key]; ok {
				return d, key, true
			}
		}
	}
	return nil, "", false
}

// retiredLiveEntry is a liveEntry that was superseded by a newer one, kept
// around for liveRetiredRetention so its files stay fetchable by hash. See
// retireLiveEntryLocked/resolveByHash.
type retiredLiveEntry struct {
	entry     *liveEntry
	retiredAt time.Time
}

// stagedLiveEntry is a fully-assembled generation that is not yet the one
// this replica serves. Its files answer by-hash requests from the moment
// it is staged (see resolveByHash), but nothing reaches it by a plain
// name, and the InRelease clients get still belongs to the current
// generation.
//
// This is the mirror image of retiredLiveEntry, and exists for the same
// reason. Retirement keeps a generation fetchable for a while after it
// stops being advertised; staging makes the next one fetchable for a
// while before it starts being advertised. Together they mean that at
// every instant, on every replica, both the outgoing and incoming
// generations answer by-hash -- so it no longer matters whether the
// replica that served a client its InRelease is the same one that serves
// the Packages files that InRelease names. Without staging, a replica
// that published a new generation started advertising hashes its peers
// had never heard of, and an apt client load-balanced onto a peer got a
// 404 on its by-hash fetch, fell back to the plain-named path, and hit
// "File has unexpected size (X != Y). Mirror sync in progress?".
type stagedLiveEntry struct {
	entry *liveEntry
	// promoteAt is when this replica installs entry as current. Every
	// replica derives it from the same event (the publisher's own
	// build, or its receipt of the notice announcing one) plus the same
	// liveSwitchoverDelay, so they all flip within a pub/sub fanout of
	// each other rather than whenever each happens to finish fetching.
	promoteAt time.Time
	// complete is false while entry still only holds part of the
	// generation, which is the normal state during a peer fetch: each
	// file is published into the staging slot the moment it arrives (see
	// stagePartialLiveEntry) rather than the whole set being withheld
	// until the last one lands. A partial entry answers by-hash for
	// exactly the files it already has, and must never be promoted --
	// promoting it would serve a Release naming files this replica has
	// not fetched yet.
	complete bool
}

// New creates a Server. notifier and exists may be nil.
// exists should be the same ExistsCache used by the Syncer so that pull-through
// re-indexing and update operations share a consistent view of indexed files.
func New(cfg *config.Config, store storage.Storage, index metadata.MetadataIndex, key *signing.Key, client *http.Client, indexCache *upstream.IndexCache, notifier *webhook.Notifier, exists *ingest.ExistsCache) *Server {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	if indexCache == nil {
		indexCache = upstream.NewIndexCache()
	}
	validOS := map[string]bool{}
	validOSCodename := map[string]bool{}
	validTriple := map[string]bool{}
	for _, l := range cfg.ResolvedLayouts {
		validOS[l.OS] = true
		validOSCodename[l.OS+"/"+l.Codename] = true
		for _, u := range l.Upstreams {
			validTriple[l.OS+"/"+l.Codename+"/"+u.Name] = true
		}
	}

	return &Server{
		cfg:              cfg,
		validOS:          validOS,
		store:            store,
		index:            index,
		key:              key,
		client:           client,
		indexCache:       indexCache,
		notifier:         notifier,
		exists:           exists,
		liveCache:        map[string]*liveEntry{},
		stagedLive:       map[string]*stagedLiveEntry{},
		liveBuilding:     map[string]chan struct{}{},
		retryCancel:      map[string]context.CancelFunc{},
		retiredLive:      map[string][]*retiredLiveEntry{},
		pendingPeerAdopt: map[string]context.CancelFunc{},
		validOSCodename:  validOSCodename,
		validTriple:      validTriple,
	}
}

// isKnownTriple reports whether (os, codename, upstream) matches a configured
// layout. Used at the routing layer to reject requests for combinations that
// could never be served, before any real work (pull-through, live-index
// generation) is attempted for them.
func (s *Server) isKnownTriple(osName, codename, upstream string) bool {
	return s.validTriple[osName+"/"+codename+"/"+upstream]
}

// isKnownOSCodename is the (os, codename)-only analog of isKnownTriple.
func (s *Server) isKnownOSCodename(osName, codename string) bool {
	return s.validOSCodename[osName+"/"+codename]
}

// metricTriple returns (os, codename, upstream) unchanged if they match a
// configured layout, otherwise a single constant sentinel for all three so
// that requests for made-up os/codename/upstream values can't grow the
// PoolHitsTotal/PullThroughsTotal label set without bound.
func (s *Server) metricTriple(osName, codename, upstream string) (string, string, string) {
	if s.validTriple[osName+"/"+codename+"/"+upstream] {
		return osName, codename, upstream
	}
	return "_invalid", "_invalid", "_invalid"
}

// metricOSCodename is the (os, codename)-only analog of metricTriple, for
// metrics that don't carry an upstream label (e.g. SourcePullThroughsTotal).
func (s *Server) metricOSCodename(osName, codename string) (string, string) {
	if s.validOSCodename[osName+"/"+codename] {
		return osName, codename
	}
	return "_invalid", "_invalid"
}

// sweepExpiredLiveCache removes entries for os/codename combinations that are
// no longer configured at all (removed from cfg since the entry was built)
// and that have also aged past liveRetiredRetention, so a layout dropped
// from config doesn't hold its last-built index byte slices indefinitely.
//
// Deliberately does NOT delete an entry just because it's past its own
// expiry while still a currently-configured layout (see isKnownOSCodename)
// -- that's exactly what getLive's own stale-entry branch is designed to
// handle gracefully (serve the stale entry immediately, refresh in the
// background). This function used to delete any expired entry outright,
// for every layout, on every single generation swap (i.e. on every
// successful build for ANY layout) -- so a layout that simply hadn't been
// requested inside its own TTL window could get swept out from under it by
// a completely unrelated layout's routine refresh. The next request for
// that quiet-but-valid layout then found no entry at all instead of a
// stale one, falling all the way through to getLive's synchronous
// cold-start path and blocking that client on a full rebuild -- confirmed
// in production via repeated "building live cache"/"live cache built"
// pairs for the same os/codename, arbitrarily long after startup, with no
// cold start actually warranted.
//
// Ages off built rather than expiry because expiry is now schedule.refresh
// -derived and is the zero value outright when refreshing is disabled (see
// liveEntry.expiry). A dropped layout has to be reclaimable on a bounded
// timeline either way, and it must not depend on a refresh interval that
// may be hours long or absent.
// Must be called with s.mu held.
func (s *Server) sweepExpiredLiveCache(now time.Time) {
	cutoff := now.Add(-liveRetiredRetention)
	for k, e := range s.liveCache {
		if !s.validOSCodename[k] && e.built.Before(cutoff) {
			delete(s.liveCache, k)
		}
	}
	for k, st := range s.stagedLive {
		if !s.validOSCodename[k] && st.entry.built.Before(cutoff) {
			delete(s.stagedLive, k)
		}
	}
}

// retireLiveEntryLocked moves old into s.retiredLive[cacheKey] so its files
// (including by-hash-named entries -- see internal/publish's Acquire-By-Hash
// support) remain fetchable for liveRetiredRetention after being superseded,
// pruning any previously-retired entries for this cacheKey that have already
// aged out. Must be called with s.mu held, before old is replaced in
// s.liveCache.
func (s *Server) retireLiveEntryLocked(cacheKey string, old *liveEntry) {
	now := time.Now()
	cutoff := now.Add(-liveRetiredRetention)
	var kept []*retiredLiveEntry
	for _, r := range s.retiredLive[cacheKey] {
		if r.retiredAt.After(cutoff) {
			kept = append(kept, r)
		}
	}
	s.retiredLive[cacheKey] = append(kept, &retiredLiveEntry{entry: old, retiredAt: now})
}

// resolveByHash finds the bytes matching hash for osName/codename across
// every generation this replica can still answer for: the current one, the
// staged one not yet promoted (see stagedLiveEntry), and recently retired
// ones (newest first, see retireLiveEntryLocked) still within
// liveRetiredRetention.
//
// Those three together are what make Acquire-By-Hash (see internal/publish)
// actually safe for the dynamically-regenerated /live view. A client that
// already fetched Release from a generation about to be retired must still
// be able to fetch everything that Release referenced, even though /live
// keeps rebuilding out from under it. A client that fetched Release from a
// generation some *other* replica has already promoted, but this one has
// not, must be served just the same. Otherwise a rebuild 404s any client
// mid-flight between its Release fetch and its Packages/Sources fetch, and
// apt falls back to the plain-named path -- the exact "File has unexpected
// size" race Acquire-By-Hash exists to prevent in the first place.
func (s *Server) resolveByHash(osName, codename string, current *liveEntry, hash string) (data []byte, builtAt time.Time, ok bool) {
	if data, _, ok := current.lookupByHash(hash); ok {
		return data, current.built, true
	}

	cacheKey := osName + "/" + codename
	cutoff := time.Now().Add(-liveRetiredRetention)
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.stagedLive[cacheKey]; ok {
		if data, _, ok := st.entry.lookupByHash(hash); ok {
			return data, st.entry.built, true
		}
	}
	retained := s.retiredLive[cacheKey]
	for i := len(retained) - 1; i >= 0; i-- {
		r := retained[i]
		if r.retiredAt.Before(cutoff) {
			continue
		}
		if data, _, ok := r.entry.lookupByHash(hash); ok {
			return data, r.entry.built, true
		}
	}
	return nil, time.Time{}, false
}

// swapLiveEntry installs newEntry for osName/codename and -- only when
// fresh is true, meaning newEntry was just generated locally rather than
// adopted from a peer that already published its own notice (see
// buildOrAdoptLiveFiles) -- announces it to other replicas.
//
// Installation is not immediate. newEntry is staged first, answering
// by-hash requests but reaching no plain-named path, and only becomes the
// generation this replica actually advertises liveSwitchoverDelay later
// (see stageLiveEntry and stagedLiveEntry's own doc comment for why).
// Announcing before promoting is the point rather than an accident: peers
// need that window to fetch the new files and stage them too, so that when
// the deadline arrives every replica flips to a generation all of them can
// already serve.
//
// The one exception is a cold start, where there is no current generation
// to keep serving in the meantime; stageLiveEntry promotes immediately in
// that case rather than leave the layout unservable.
//
// The announcement is fired via safego.Go rather than awaited, so a slow
// or unreachable Valkey never adds latency to a request that's just trying
// to install a build it already has in hand.
func (s *Server) swapLiveEntry(osName, codename string, newEntry *liveEntry, fresh bool) {
	if fresh && s.valkey != nil {
		safego.Go("publish live update", func() {
			s.publishLiveUpdate(osName, codename, newEntry)
		})
	}
	s.stageLiveEntry(osName, codename, newEntry, time.Now().Add(liveSwitchoverDelay))
}

// stageLiveEntry makes newEntry resolvable by hash right away and schedules
// it to become the served generation at promoteAt. A promoteAt that has
// already passed, or a layout with nothing currently cached at all (a cold
// start, where staging would leave the client with nothing to read),
// promotes synchronously instead.
//
// A newer staged generation replaces an older one that has not been
// promoted yet: the older one never became current, so nothing is
// advertising its hashes and it has no claim on being retired. Its
// promotion timer finds it gone and does nothing (see promoteStagedEntry's
// identity check).
func (s *Server) stageLiveEntry(osName, codename string, newEntry *liveEntry, promoteAt time.Time) {
	cacheKey := osName + "/" + codename

	s.mu.Lock()
	_, hasCurrent := s.liveCache[cacheKey]
	if !hasCurrent || !time.Now().Before(promoteAt) {
		s.mu.Unlock()
		s.promoteLiveEntry(cacheKey, newEntry)
		return
	}
	s.stagedLive[cacheKey] = &stagedLiveEntry{entry: newEntry, promoteAt: promoteAt, complete: true}
	s.mu.Unlock()

	slog.Debug("live generation staged, serving by hash until switchover",
		"os", osName, "codename", codename, "promote_in", time.Until(promoteAt))

	safego.Go("promote staged live entry", func() {
		time.Sleep(time.Until(promoteAt))
		s.promoteStagedEntry(cacheKey, newEntry)
	})
}

// stagePartialLiveEntry publishes a generation that is still being fetched,
// so every file already in hand answers by-hash immediately instead of
// waiting behind the ones that haven't arrived yet.
//
// This is what makes by-hash availability independent of the switchover
// clock. A peer pulling a large layout can take most of the window; if its
// files only became resolvable at the end of that, a client whose Release
// came from the publisher would 404 here for the entire fetch and fall back
// to the plain-named path -- the failure staging exists to prevent, merely
// moved earlier. Publishing incrementally means each file is servable the
// moment it exists locally, and the deadline governs only when this replica
// starts ADVERTISING the new generation.
//
// entry must be a fresh snapshot each call, never a mutation of one already
// staged: a promoted entry is read outside s.mu, and liveEntry values are
// treated as immutable throughout (see extendExpiry). The byte slices are
// shared between snapshots, so a snapshot costs one small map copy, not a
// copy of the data.
func (s *Server) stagePartialLiveEntry(cacheKey string, entry *liveEntry, promoteAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stagedLive[cacheKey] = &stagedLiveEntry{entry: entry, promoteAt: promoteAt}
}

// promoteStagedEntry promotes want only if it is still the entry staged for
// cacheKey, and only if that staging slot is complete. A newer generation
// staged in the meantime has already replaced it, and promoting want then
// would install an older generation over a newer one.
func (s *Server) promoteStagedEntry(cacheKey string, want *liveEntry) {
	s.mu.Lock()
	st, ok := s.stagedLive[cacheKey]
	if !ok || st.entry != want || !st.complete {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.promoteLiveEntry(cacheKey, want)
}

// promoteLiveEntry retires whatever was current for cacheKey (see
// retireLiveEntryLocked, which keeps its files fetchable by hash for
// liveRetiredRetention) and installs newEntry in its place, clearing the
// staging slot if newEntry was what was staged there.
func (s *Server) promoteLiveEntry(cacheKey string, newEntry *liveEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.liveCache[cacheKey]; ok {
		s.retireLiveEntryLocked(cacheKey, old)
	}
	if st, ok := s.stagedLive[cacheKey]; ok && st.entry == newEntry {
		delete(s.stagedLive, cacheKey)
	}
	s.sweepExpiredLiveCache(time.Now())
	s.liveCache[cacheKey] = newEntry
}

// hashFromByHashKey extracts the sha256 hex digest from a by-hash key of the
// form ".../by-hash/SHA256/<hex>", or "" if key doesn't match that shape.
// Used to avoid re-hashing a file that's already named by its own hash just
// to compute its ETag (see serveBytes's callers below) -- without this,
// every by-hash request (which is what apt uses for nearly every
// Packages/Sources fetch once Acquire-By-Hash is advertised, see
// internal/publish) would re-hash a potentially multi-MB file on every
// single request, even though the answer is right there in the URL.
func hashFromByHashKey(key string) string {
	const marker = "/by-hash/SHA256/"
	i := strings.LastIndex(key, marker)
	if i < 0 {
		return ""
	}
	return key[i+len(marker):]
}

// internalErrorBody is the only text a client ever sees for a server-side
// failure. The real error goes to the log: err.Error() from a storage
// backend names buckets, object keys and internal hosts, none of which an
// apt client has any business reading.
const internalErrorBody = "internal error"

// TopHandler is the process's root handler: api serves everything under
// /api/ and Handler() everything else, with the access log around both.
// net/http's ServeMux picks the more specific pattern, so /api/ wins there.
func (s *Server) TopHandler(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", logging(api))
	mux.Handle("/", s.Handler())
	return mux
}

// Handler returns the HTTP handler with logging, response compression, and metrics.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/", s.route)

	var h http.Handler = mux
	h = compress(h)
	h = logging(h)
	h = metricsMiddleware(h)
	return h
}

// selectorType returns "live", "current", or "snapshot" from the first URL path segment.
// r.URL.Path is already cleaned by net/http before reaching ServeHTTP.
func selectorType(urlPath string) string {
	s := strings.TrimPrefix(urlPath, "/")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	switch s {
	case "live":
		return "live"
	case "current":
		return "current"
	default:
		return "snapshot"
	}
}

// metricsMiddleware records per-request counters and latency histograms.
// It skips /healthz to avoid polluting metrics with health-check noise.
func metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		sel := selectorType(r.URL.Path)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(sw, r)
		elapsed := time.Since(start).Seconds()
		metrics.HTTPRequestsTotal.WithLabelValues(sel, strconv.Itoa(sw.status)).Inc()
		metrics.HTTPRequestDuration.WithLabelValues(sel).Observe(elapsed)
	})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ua := r.UserAgent(); ua != "" {
		r = r.WithContext(upstream.WithUserAgent(r.Context(), ua))
	}
	clean := strings.Trim(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		http.Error(w, "debproxy", http.StatusOK)
		return
	}
	parts := strings.Split(clean, "/")
	switch parts[0] {
	case "keys":
		// Answered from memory, never from the storage backend: the
		// public key is derived from the in-memory signing key, it is
		// static for the life of the process, and it sits on the hot
		// path for every apt client. A backend round trip here made a
		// constant, tiny file hostage to storage latency.
		if s.serveKeyFromMemory(w, r, clean) {
			return
		}
		s.servePublished(w, r, clean)
	case "live":
		s.handleLive(w, r, parts[1:])
	default:
		s.handleSnapshot(w, r, parts)
	}
}

// handleSnapshot serves /{selector}/{os}/{remainder...}.
func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) < 3 {
		http.NotFound(w, r)
		return
	}
	selector, osName := parts[0], parts[1]
	remainder := parts[2:]

	snapshotID, err := s.resolveSnapshot(r.Context(), osName, selector)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, errUnknownSelector) {
			http.NotFound(w, r)
			return
		}
		slog.Warn("resolve snapshot failed", "os", osName, "selector", selector, "err", err)
		http.Error(w, "upstream snapshot unavailable", http.StatusBadGateway)
		return
	}

	if remainder[0] == "pool" {
		// remainder: [pool, os, codename, upstream, ...]
		cn, up := segAt(remainder, 2), segAt(remainder, 3)
		s.servePool(w, r, strings.Join(remainder, "/"), false, osName, cn, up)
		return
	}
	if remainder[0] == "src" {
		// Source files under snapshots are served directly from storage (no pull-through).
		// remainder: [src, os, codename, upstream, ...] -- src storage paths embed
		// os as their own segment (model.SourceDir), same as pool paths do, so it
		// appears a second time here alongside the osName already split off above.
		cn, up := segAt(remainder, 2), segAt(remainder, 3)
		s.servePool(w, r, strings.Join(remainder, "/"), false, osName, cn, up)
		return
	}
	rel := path.Join(snapshotID, osName, path.Join(remainder...))
	s.servePublished(w, r, rel)
}

// handleLive serves /live/{os}/{remainder...} with dynamic generation and
// pull-through.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) < 2 {
		http.NotFound(w, r)
		return
	}
	osName := rest[0]
	remainder := rest[1:]

	if remainder[0] == "pool" {
		// remainder: [pool, os, codename, upstream, ...]
		// The pool path carries its own os segment, and resolvePoolPackage
		// builds a live index for whatever it says. It has to match the os
		// the URL was validated under, or any string in that slot becomes
		// a layout this server will build, sign and cache on request.
		cn, up := segAt(remainder, 2), segAt(remainder, 3)
		if segAt(remainder, 1) != osName || !s.isKnownTriple(osName, cn, up) {
			// Reject before any real work (pull-through, live-index build) is
			// attempted for a combination that could never be served -- not
			// just relabeled to a metrics sentinel after the fact.
			http.NotFound(w, r)
			return
		}
		s.servePool(w, r, strings.Join(remainder, "/"), true, osName, cn, up)
		return
	}
	if remainder[0] == "src" {
		// remainder: [src, os, codename, upstream, ...] -- see the comment on the
		// analogous branch in handleSnapshot for why os appears twice here.
		codename := segAt(remainder, 2)
		if segAt(remainder, 1) != osName || !s.isKnownOSCodename(osName, codename) {
			http.NotFound(w, r)
			return
		}
		s.serveSrc(w, r, osName, codename, strings.Join(remainder, "/"))
		return
	}
	if remainder[0] == "dists" {
		if len(remainder) < 3 {
			http.NotFound(w, r)
			return
		}
		codename := remainder[1]
		if !s.isKnownOSCodename(osName, codename) {
			http.NotFound(w, r)
			return
		}
		entry, err := s.getLive(r.Context(), osName, codename)
		if err != nil {
			if r.Context().Err() != nil {
				slog.Debug("client disconnected waiting for live build",
					"os", osName, "codename", codename, "path", path.Join(remainder...))
				return
			}
			slog.Error("live generation failed", "os", osName, "codename", codename,
				"path", path.Join(remainder...), "err", err)
			http.Error(w, "live generation failed", http.StatusBadGateway)
			return
		}
		key := path.Join(remainder...)
		if hash := hashFromByHashKey(key); hash != "" {
			// by-hash paths are resolved virtually, not by a literal key
			// lookup (see liveEntry.lookupByHash for why), across the
			// current generation, the staged one, and recently retired
			// ones (see resolveByHash): a client that fetched Release
			// just before -- or just after -- a generation change may be
			// fetching Packages/Sources by a hash from either side of it,
			// possibly one this replica never published itself.
			//
			// A local miss falls through to the publishing peer before
			// giving up (see resolveByHashWithPeer). There's no
			// decompression-fallback equivalent for a by-hash request (it
			// always names one exact stored variant), and a 404 here is
			// worse than it looks: apt responds by retrying the
			// plain-named path, which is precisely the unsynchronized
			// fetch that Acquire-By-Hash exists to avoid and that
			// surfaces to the user as "File has unexpected size".
			if data, builtAt, ok := s.resolveByHashWithPeer(r.Context(), osName, codename, entry, hash); ok {
				serveBytes(w, r, key, data, builtAt, hash)
				return
			}
			slog.Warn("live by-hash miss, client will fall back to the plain path",
				"os", osName, "codename", codename, "path", key)
			http.NotFound(w, r)
			return
		}
		data, ok := entry.files[key]
		if !ok {
			// Plain index file (Packages/Sources) is never stored  -- serve from
			// a compressed variant, transparently decoding if the client can't
			// accept any of our compressed formats.
			s.servePlainFromLive(w, r, key, entry)
			return
		}
		serveBytes(w, r, key, data, entry.built, entry.hashes[key])
		return
	}
	http.NotFound(w, r)
}

func (s *Server) resolveSnapshot(ctx context.Context, osName, selector string) (string, error) {
	if selector == "current" {
		return "current", nil
	}
	// An OS no layout defines cannot have snapshots, and the check costs
	// nothing. Without it every scanner probe shaped like /a/b/c paid for
	// a storage listing before being told no.
	if !s.validOS[osName] {
		return "", errUnknownSelector
	}
	refs, err := s.cachedSnapshots(ctx, osName)
	if err != nil {
		return "", err
	}
	for _, ref := range refs {
		if ref.ID == selector {
			return selector, nil
		}
	}
	var at time.Time
	if t, err := time.Parse("2006-01-02", selector); err == nil {
		at = t.Add(24*time.Hour - time.Second)
	} else if t, err := time.Parse("2006-01-02T15-04-05", selector); err == nil {
		at = t
	} else {
		return "", errUnknownSelector
	}
	// Resolved from the cached listing rather than a second storage call:
	// the newest snapshot created at or before the requested instant.
	var chosen storage.SnapshotRef
	for _, ref := range refs {
		if !ref.CreatedAt.After(at) && ref.CreatedAt.After(chosen.CreatedAt) {
			chosen = ref
		}
	}
	if chosen.ID == "" {
		// A date before the first snapshot is a client asking for
		// something that does not exist, not a backend failure.
		return "", os.ErrNotExist
	}
	return chosen.ID, nil
}

// snapListTTL is how long one OS's snapshot listing is reused. Snapshots
// are created on a schedule measured in hours and pruned weekly, so a
// listing that is a few seconds stale changes nothing a client can see;
// without it every request under a dated selector cost one storage LIST
// per retained snapshot.
const snapListTTL = 30 * time.Second

type snapListEntry struct {
	refs []storage.SnapshotRef
	at   time.Time
}

func (s *Server) cachedSnapshots(ctx context.Context, osName string) ([]storage.SnapshotRef, error) {
	s.snapListMu.Lock()
	if e, ok := s.snapList[osName]; ok && time.Since(e.at) < snapListTTL {
		s.snapListMu.Unlock()
		return e.refs, nil
	}
	s.snapListMu.Unlock()

	refs, err := s.store.ListSnapshots(ctx, osName)
	if err != nil {
		return nil, err
	}
	s.snapListMu.Lock()
	if s.snapList == nil {
		s.snapList = map[string]snapListEntry{}
	}
	s.snapList[osName] = snapListEntry{refs: refs, at: time.Now()}
	s.snapListMu.Unlock()
	return refs, nil
}

func (s *Server) servePublished(w http.ResponseWriter, r *http.Request, relPath string) {
	info, err := s.store.StatPublished(r.Context(), relPath)
	if err != nil {
		if os.IsNotExist(err) {
			// Plain index files are not stored  -- serve from a compressed variant.
			s.servePublishedFromCompressed(w, r, relPath)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during published stat",
				"path", relPath, "err", err)
			return
		}
		slog.Error("stat published file", "path", relPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	rc, err := s.store.OpenPublished(r.Context(), relPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during published open",
				"path", relPath, "err", err)
			return
		}
		slog.Error("open published file", "path", relPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	serveSeekable(w, r, relPath, rc, info.Size, info.ModTime)
}

// servePublishedFromCompressed serves a plain (unencoded) file by reading a
// compressed variant from storage. Plain Packages/Sources files are never
// stored  -- only compressed variants exist.
//
// The ETag is the sha256 of the plain file as recorded in the Release document
// stored alongside the snapshot. Because it is the content hash (not a hash of
// a particular encoding), it is consistent across gzip/zstd passthrough and
// decompressed responses, making If-None-Match work regardless of encoding.
func (s *Server) servePublishedFromCompressed(w http.ResponseWriter, r *http.Request, relPath string) {
	accept := r.Header.Get("Accept-Encoding")

	// Always read from a fixed canonical order so the ETag (sha256 of the bytes
	// we read) is stable regardless of what encoding the client accepts.
	var compBytes []byte
	var compSfx string
	for _, sfx := range []string{".zst", ".gz", ".xz"} {
		rc, err := s.store.OpenPublished(r.Context(), relPath+sfx)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			// A missing variant means try the next one. Anything else
			// means the backend failed, and reporting that as 404 told
			// apt the index does not exist when the real problem was an
			// S3 timeout or a denied read, with nothing in the log.
			if clientGone(r.Context(), err) {
				slog.Debug("client gone reading published index", "path", relPath+sfx, "err", err)
				return
			}
			slog.Error("open compressed published index", "path", relPath+sfx, "err", err)
			http.Error(w, internalErrorBody, http.StatusInternalServerError)
			return
		}
		b, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			slog.Warn("read compressed published index", "path", relPath+sfx, "err", rerr)
			continue
		}
		compBytes = b
		compSfx = sfx
		break
	}
	if compBytes == nil {
		http.NotFound(w, r)
		return
	}

	// ETag: sha256 of the canonical compressed bytes we already have in memory.
	// Using a fixed read order (zst -> gz -> xz) ensures the same variant is
	// always chosen, so the ETag is stable across requests regardless of what
	// encoding the client accepts.
	compHash := sha256.Sum256(compBytes)
	etag := fmt.Sprintf(`%x`, compHash)

	// Decide whether to pass through compressed or decompress.
	var body []byte
	var encoding string
	switch {
	case compSfx == ".zst" && strings.Contains(accept, "zstd"):
		encoding, body = "zstd", compBytes
	case compSfx == ".gz" && strings.Contains(accept, "gzip"):
		encoding, body = "gzip", compBytes
	case strings.Contains(accept, "gzip"):
		// Canonical was .zst but client only accepts gzip  -- try a second read
		// for the .gz variant so we avoid sending plain bytes unnecessarily.
		if rc, err := s.store.OpenPublished(r.Context(), relPath+".gz"); err == nil {
			if b, rerr := io.ReadAll(rc); rerr == nil {
				encoding, body = "gzip", b
			} else {
				slog.Warn("read gz published index for passthrough", "path", relPath+".gz", "err", rerr)
			}
			rc.Close()
		}
		if body == nil {
			plain, err := decompressBytes(compSfx, compBytes)
			if err != nil {
				slog.Warn("decompress published index for plain serve", "path", relPath, "suffix", compSfx, "err", err)
				http.Error(w, "decompress failed", http.StatusInternalServerError)
				return
			}
			body = plain
		}
	default:
		plain, err := decompressBytes(compSfx, compBytes)
		if err != nil {
			slog.Warn("decompress published index for plain serve", "path", relPath, "suffix", compSfx, "err", err)
			http.Error(w, "decompress failed", http.StatusInternalServerError)
			return
		}
		body = plain
	}

	w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Content-Type", contentType(relPath))
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	// http.ServeContent reads the ETag we set above, handles If-None-Match and
	// range requests, and does not override the ETag header.
	http.ServeContent(w, r, path.Base(relPath), time.Time{}, bytes.NewReader(body))
}

// segAt returns segs[i] or "" if i is out of range.
func segAt(segs []string, i int) string {
	if i < len(segs) {
		return segs[i]
	}
	return ""
}

// servePool serves a pool .deb, pulling it (and its dependency closure) through
// from upstream on first request when allowPullThrough is set.
// osLabel, cnLabel, upLabel are the metric label values passed by the caller
// from already-parsed URL segments  -- no re-parsing needed.
func (s *Server) servePool(w http.ResponseWriter, r *http.Request, poolPath string, allowPullThrough bool, osLabel, cnLabel, upLabel string) {
	osLabel, cnLabel, upLabel = s.metricTriple(osLabel, cnLabel, upLabel)
	exists, err := s.store.Exists(r.Context(), poolPath)
	if err != nil {
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during pool exists check", "path", poolPath, "err", err)
			return
		}
		slog.Error("pool exists check", "path", poolPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	if !exists {
		if !allowPullThrough {
			http.NotFound(w, r)
			return
		}
		// HEAD needs no body, and we already know the package's size and
		// name from the resolved upstream availability data without ever
		// contacting upstream or writing anything to the pool -- answer it
		// directly rather than triggering (and discarding the body of) a
		// full fetch just to describe a file nobody asked to download yet.
		if r.Method == http.MethodHead {
			_, _, p, err := s.resolvePoolPackage(r.Context(), poolPath)
			if err != nil {
				slog.Error("pull-through", "path", poolPath, "err", err)
				http.Error(w, "pull-through failed", http.StatusBadGateway)
				metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "error").Inc()
				return
			}
			w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
			w.Header().Set("Content-Type", contentType(poolPath))
			w.Header().Set("Content-Length", strconv.FormatInt(p.Size, 10))
			w.WriteHeader(http.StatusOK)
			metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "success").Inc()
			return
		}
		// A plain GET with no Range header streams the pull-through straight
		// to the client as bytes arrive from upstream, instead of buffering
		// the whole file server-side and only then serving it -- see
		// pullThroughStream's doc comment. A Range request falls back to the
		// buffered path below: honoring a byte range during a still-in-
		// progress download would mean teeing only part of the stream to the
		// client while still fetching and caching the whole file regardless
		// (storage only ever holds the complete file) -- real added
		// complexity for a case that's rare in practice, since a client only
		// sends Range for a file it already has some bytes of, which
		// normally means it's already fully cached server-side too (served
		// by the unchanged, Range-capable serveSeekable path below).
		if r.Method == http.MethodGet && r.Header.Get("Range") == "" {
			headersSent, err := s.pullThroughStream(w, r, poolPath)
			if err != nil {
				if headersSent {
					// Response headers (and possibly some body bytes) are
					// already on the wire -- the status code can't change
					// anymore. The client sees a truncated/incomplete
					// transfer, which it's already equipped to detect (via
					// Content-Length or its own checksum verification) and
					// retry, the same as a real upstream mirror dropping a
					// connection mid-transfer.
					slog.Error("pull-through failed mid-stream", "path", poolPath, "err", err)
				} else {
					slog.Error("pull-through", "path", poolPath, "err", err)
					http.Error(w, "pull-through failed", http.StatusBadGateway)
				}
				metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "error").Inc()
				return
			}
			metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "success").Inc()
			return
		}
		if err := s.pullThrough(r.Context(), poolPath); err != nil {
			slog.Error("pull-through", "path", poolPath, "err", err)
			http.Error(w, "pull-through failed", http.StatusBadGateway)
			metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "error").Inc()
			return
		}
		metrics.PullThroughsTotal.WithLabelValues(osLabel, cnLabel, upLabel, "success").Inc()
	} else {
		metrics.PoolHitsTotal.WithLabelValues(osLabel, cnLabel, upLabel).Inc()
		// File is in the pool but absent from the metadata index  -- e.g. a
		// prior `debproxy prime` or `debproxy update` downloaded it without
		// flushing, so the pool file outlived the process that wrote it.
		// Re-establish the metadata entry so the next snapshot includes it.
		if allowPullThrough && s.exists != nil && !s.exists.Has(poolPath) {
			if err := s.pullThrough(r.Context(), poolPath); err != nil {
				slog.Warn("re-index pull-through", "path", poolPath, "err", err)
				// Non-fatal: the file exists and will be served; metadata will
				// be repaired by `debproxy rebuild` if this keeps failing.
			}
		}
	}

	info, err := s.store.Stat(r.Context(), poolPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during pool stat",
				"path", poolPath, "err", err)
			return
		}
		slog.Error("pool stat", "path", poolPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	rc, err := s.store.Open(r.Context(), poolPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during pool open",
				"path", poolPath, "err", err)
			return
		}
		slog.Error("pool open", "path", poolPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	serveSeekable(w, r, poolPath, rc, info.Size, info.ModTime)
}

// serveSrc serves a source package file from src/, pulling it through from
// upstream on first request when called from the live path.
func (s *Server) serveSrc(w http.ResponseWriter, r *http.Request, osName, codename, srcPath string) {
	// Ensure the file exists locally, pulling through from upstream if needed.
	exists, err := s.store.Exists(r.Context(), srcPath)
	if err != nil {
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during src exists check", "path", srcPath, "err", err)
			return
		}
		slog.Error("src exists check", "path", srcPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	if !exists {
		slog.Debug("source pull-through", "path", srcPath)
		mOS, mCodename := s.metricOSCodename(osName, codename)
		if err := s.pullThroughSource(r.Context(), osName, srcPath); err != nil {
			slog.Error("source pull-through failed", "path", srcPath, "err", err)
			http.Error(w, "source pull-through failed", http.StatusBadGateway)
			metrics.SourcePullThroughsTotal.WithLabelValues(mOS, mCodename, "error").Inc()
			return
		}
		metrics.SourcePullThroughsTotal.WithLabelValues(mOS, mCodename, "success").Inc()
	}

	info, err := s.store.Stat(r.Context(), srcPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during src stat", "path", srcPath, "err", err)
			return
		}
		slog.Error("src file access", "path", srcPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	rc, err := s.store.Open(r.Context(), srcPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if clientGone(r.Context(), err) {
			slog.Debug("client gone during src open", "path", srcPath, "err", err)
			return
		}
		slog.Error("src file access", "path", srcPath, "err", err)
		http.Error(w, internalErrorBody, http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	serveSeekable(w, r, srcPath, rc, info.Size, info.ModTime)
}

// pullThroughSource fetches one source file from the upstream and stores it.
// srcPath has the form src/{os}/{codename}/{upstream}/{component}/{letter}/{name}/{filename}.
func (s *Server) pullThroughSource(ctx context.Context, osName, srcPath string) error {
	// src/{os}/{codename}/{upstream}/{component}/{letter}/{name}/{filename}
	segs := strings.Split(srcPath, "/")
	if len(segs) < 8 || segs[0] != "src" {
		return errors.New("invalid src path")
	}
	codename, upstreamName, component, pkgName, filename :=
		segs[2], segs[3], segs[4], segs[6], segs[7]

	// Try the metadata index first (populated by update job), scoped to the
	// specific upstream srcPath names: two upstreams can independently carry
	// a source package at the same name (even the same version), each with
	// its own SourceEntry now that the index keys on Upstream too -- without
	// scoping here, an unscoped "latest regardless of upstream" lookup could
	// return a different upstream's entry than the one requested, pairing
	// its Directory/Version metadata with the requested upstream's base URL.
	entry, err := s.index.FindSourceEntry(ctx,
		model.Selector{OS: osName, Codename: codename, Component: component, Upstream: upstreamName},
		pkgName, "")
	if err != nil {
		return err
	}
	if entry != nil {
		if err := s.downloadAndCacheSourceFile(ctx, *entry, upstreamName, filename); err != nil {
			return err
		}
		entry.FilesDownloaded = true
		if err := s.index.UpsertSourceEntry(ctx, *entry); err != nil {
			slog.Warn("upsert source entry after pull-through", "package", entry.Package, "err", err)
		}
		return nil
	}

	// Fall back to fetching live Sources from upstream.
	var us *model.UpstreamSource
	for _, layout := range s.cfg.ResolvedLayouts {
		if layout.OS != osName || layout.Codename != codename || layout.Component != component {
			continue
		}
		for i := range layout.Upstreams {
			if layout.Upstreams[i].Name == upstreamName && layout.Upstreams[i].FetchSources {
				us = &layout.Upstreams[i]
				break
			}
		}
		if us != nil {
			break
		}
	}
	if us == nil {
		return fmt.Errorf("upstream %q not found or sources not enabled for %s/%s/%s", upstreamName, osName, codename, component)
	}

	f := upstream.NewFetcher(*us, s.client)
	srcs, err := f.FetchSources(ctx)
	if err != nil {
		return fmt.Errorf("fetch Sources: %w", err)
	}
	for _, raw := range srcs {
		if raw.Package != pkgName {
			continue
		}
		for _, sf := range raw.Files {
			if sf.Filename != filename {
				continue
			}
			// Reuses downloadAndCacheSourceFile (-> Ingestor.CacheSourceFile)
			// rather than fetching+storing directly here: this used to call
			// f.DownloadSourceFile and buffer the whole file into a []byte
			// before writing it to storage, the same fully-buffered pattern
			// fixed elsewhere in CacheSourceFile this session -- reusing that
			// fix here instead of duplicating it gets streaming for free.
			entry := model.SourceEntry{
				OS:          osName,
				Codename:    codename,
				Component:   component,
				Package:     raw.Package,
				Version:     raw.Version,
				Upstream:    upstreamName,
				UpstreamDir: raw.Directory,
				Files:       []model.SourceFile{model.SourceFileFromRaw(sf)},
			}
			return s.downloadAndCacheSourceFile(ctx, entry, upstreamName, filename)
		}
		return fmt.Errorf("file %s not listed in source package %s", filename, pkgName)
	}
	return fmt.Errorf("source package %s not found upstream", pkgName)
}

// downloadAndCacheSourceFile downloads one file using a stored SourceEntry.
func (s *Server) downloadAndCacheSourceFile(ctx context.Context, entry model.SourceEntry, upstreamName, filename string) error {
	var us *model.UpstreamSource
	for _, layout := range s.cfg.ResolvedLayouts {
		if layout.OS != entry.OS || layout.Codename != entry.Codename || layout.Component != entry.Component {
			continue
		}
		for i := range layout.Upstreams {
			if layout.Upstreams[i].Name == upstreamName {
				us = &layout.Upstreams[i]
				break
			}
		}
		if us != nil {
			break
		}
	}
	if us == nil {
		return fmt.Errorf("upstream %q not found in config", upstreamName)
	}
	in := ingest.New(s.store, s.index, s.client, s.notifier, nil)
	return in.CacheSourceFile(ctx, entry, *us, filename)
}

// resolvePoolPackage parses poolPath's os/codename and looks it up in that
// layout's current upstream availability data. Shared by pullThrough,
// pullThroughStream, and servePool's HEAD branch (which needs the package's
// metadata -- size, name -- without triggering a fetch or caching anything).
//
// A miss against the live av falls back to avail.ResolvePoolPath, a targeted
// re-check of just the one upstream poolPath names, before giving up: this
// is the live path, and the layout's cached av can be incomplete for
// reasons that have nothing to do with the package actually being
// unavailable (a slow/degraded rebuild, a transient read failure limited to
// one upstream -- see this session's ubuntu-security incident, where every
// affected package resolved fine when checked directly moments later).
// Rejecting outright just because this replica's last rebuild happened to
// miss it would turn a self-healing hiccup into a hard, unnecessary 502.
func (s *Server) resolvePoolPackage(ctx context.Context, poolPath string) (osName, codename string, p avail.Pkg, err error) {
	segs := strings.Split(poolPath, "/")
	if len(segs) < 4 || segs[0] != "pool" {
		return "", "", avail.Pkg{}, errors.New("invalid pool path")
	}
	osName, codename = segs[1], segs[2]
	if !s.isKnownOSCodename(osName, codename) {
		return "", "", avail.Pkg{}, errors.New("unknown os/codename in pool path")
	}

	entry, err := s.getLive(ctx, osName, codename)
	if err != nil {
		return "", "", avail.Pkg{}, err
	}
	p, ok := entry.av.ByPoolPath[poolPath]
	if ok {
		return osName, codename, p, nil
	}

	// A miss past this point costs a full index fetch for the upstream the
	// path names (see avail.ResolvePoolPath), so two things bound it. A
	// confirmed miss is answered from memory for resolveMissTTL, and
	// concurrent requests for one path share a single re-resolve instead of
	// each running their own. Without both, an apt fleet holding stale
	// package lists, or anyone requesting made-up names, drives one upstream
	// index download per request with nothing in between.
	if s.recentMiss(poolPath) {
		return "", "", avail.Pkg{}, errNotUpstream
	}
	fl, leader := s.beginResolve(poolPath)
	if !leader {
		select {
		case <-fl.done:
		case <-ctx.Done():
			return "", "", avail.Pkg{}, ctx.Err()
		}
		if fl.err != nil {
			return "", "", avail.Pkg{}, errNotUpstream
		}
		return osName, codename, fl.pkg, nil
	}

	slog.Warn("package not in current live index, re-resolving directly against its upstream", "path", poolPath)
	ferr := errors.New("resolve aborted")
	func() {
		// finishResolve must run even if the resolve panics, or every
		// follower parked on fl.done waits until its own context ends.
		defer func() { s.finishResolve(poolPath, fl, p, ferr) }()
		p, ferr = avail.ResolvePoolPath(ctx, s.cfg, s.client, s.indexCache, osName, codename, poolPath)
	}()
	if ferr != nil {
		slog.Error("package not available upstream", "path", poolPath, "err", ferr)
		return "", "", avail.Pkg{}, errNotUpstream
	}
	return osName, codename, p, nil
}

// resolveMissTTL is how long a confirmed upstream miss for one pool path is
// answered from memory before the next request re-checks upstream.
const resolveMissTTL = time.Minute

var errNotUpstream = errors.New("package not available upstream")

// resolveFlight is one in-flight re-resolve that concurrent requests for the
// same pool path share. pkg and err are written before done is closed and
// read only after it, so the channel orders them.
type resolveFlight struct {
	done chan struct{}
	pkg  avail.Pkg
	err  error
}

func (s *Server) recentMiss(poolPath string) bool {
	s.resolveMu.Lock()
	defer s.resolveMu.Unlock()
	until, ok := s.resolveMiss[poolPath]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(s.resolveMiss, poolPath)
		return false
	}
	return true
}

// beginResolve joins the in-flight resolve for poolPath, or starts one and
// reports that the caller leads it. A leader must call finishResolve.
func (s *Server) beginResolve(poolPath string) (*resolveFlight, bool) {
	s.resolveMu.Lock()
	defer s.resolveMu.Unlock()
	if fl, ok := s.resolveInflight[poolPath]; ok {
		return fl, false
	}
	if s.resolveInflight == nil {
		s.resolveInflight = map[string]*resolveFlight{}
	}
	fl := &resolveFlight{done: make(chan struct{})}
	s.resolveInflight[poolPath] = fl
	return fl, true
}

func (s *Server) finishResolve(poolPath string, fl *resolveFlight, p avail.Pkg, err error) {
	fl.pkg, fl.err = p, err
	s.resolveMu.Lock()
	delete(s.resolveInflight, poolPath)
	if err != nil {
		if s.resolveMiss == nil {
			s.resolveMiss = map[string]time.Time{}
		}
		s.resolveMiss[poolPath] = time.Now().Add(resolveMissTTL)
	}
	s.resolveMu.Unlock()
	close(fl.done)
}

// pullThrough resolves poolPath to an available upstream package and caches it
// together with its dependency closure.
func (s *Server) pullThrough(ctx context.Context, poolPath string) error {
	osName, codename, p, err := s.resolvePoolPackage(ctx, poolPath)
	if err != nil {
		return err
	}

	slog.Debug("pull-through", "path", poolPath, "package", p.Name, "version", p.Version, "upstream", p.Upstream.Name)
	if s.exists != nil {
		// pullThrough is only ever called after servePool/serveSrc's own real
		// store.Exists check -- either it just found poolPath missing, or (the
		// re-index branch) found it present but unknown to the exists-cache.
		// Either way, any stale positive entry ExistsCache holds for this
		// exact path (e.g. surviving an out-of-band deletion, see
		// pruneMissingEntries) is proven wrong right now: clear it so Cache
		// re-verifies against real storage instead of trusting it and
		// silently skipping the download.
		s.exists.Remove(poolPath)
	}
	// Detached from the client's own request context: if the client gives up
	// partway (see fetchCtx's identical comment on pullThroughStream), the
	// fetch and the write into storage must keep running regardless --
	// otherwise every retry against a slow upstream restarts from scratch and
	// loses the same race again, rather than the file ever actually landing
	// in the cache.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), retryTimeout)
	defer cancel()
	in := ingest.New(s.store, s.index, s.client, s.notifier, s.exists)
	return in.Cache(fetchCtx, osName, codename, p, true)
}

// pullThroughStream is pullThrough's streaming counterpart: instead of fully
// downloading the package into memory and only then serving it from storage
// (the old behavior every branch above still uses), it fetches from upstream
// and tees the response directly into both storage and w as bytes arrive.
// This fixes two real problems with the buffered approach: large files no
// longer sit fully resident in memory server-side, and -- the more pressing
// one -- the client is no longer left holding a connection with zero bytes
// (not even response headers) for the entire duration of a slow upstream
// fetch, which is exactly what was causing client-side idle timeouts and
// spurious 502s under normal, if slow, upstream conditions.
//
// headersSent reports whether response headers were written before err
// occurred, so the caller (servePool) knows whether a clean error status is
// still possible: nothing is written to w until the upstream fetch has
// already confirmed a 200 response, so a failure to even reach/resolve
// upstream still gets a normal 502, while a failure partway through an
// in-progress stream (network drop, digest mismatch) can only truncate the
// response -- the status line already went out.
func (s *Server) pullThroughStream(w http.ResponseWriter, r *http.Request, poolPath string) (headersSent bool, err error) {
	osName, codename, p, err := s.resolvePoolPackage(r.Context(), poolPath)
	if err != nil {
		return false, err
	}

	if s.exists != nil {
		// See pullThrough's identical comment: this path is only ever
		// reached after servePool's own real store.Exists check just found
		// poolPath missing, so any stale positive ExistsCache entry for it
		// is proven wrong right now.
		s.exists.Remove(poolPath)
	}

	// Detached from the client's own request context for the fetch and the
	// write into storage: a client that gives up partway through a slow
	// upstream fetch (see this session's investigation -- a client sitting
	// at zero bytes for 30s, or upstream itself taking that long just to
	// respond) must not also kill the in-flight download. Without this, every
	// retry against a slow upstream independently restarts and re-loses the
	// same race, and the file never actually lands in the cache -- exactly
	// the repeat-failure pattern observed against ports.ubuntu.com. Bounded
	// by retryTimeout (10m, the same ceiling already used for the mismatch-
	// retry background process) rather than left unbounded, since nothing
	// else bounds a stalled upstream body read once headers arrive. Writes to
	// w itself are unaffected by this -- they still go out over the real
	// client connection and simply stop mattering (see
	// digestVerifyingReader's best-effort client write) once that connection
	// is gone; only the fetch/cache-write side needed to survive it.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), retryTimeout)
	defer cancel()

	slog.Debug("pull-through", "path", poolPath, "package", p.Name, "version", p.Version, "upstream", p.Upstream.Name)
	f := upstream.NewFetcher(p.Upstream, s.client)
	body, err := f.FetchDebStream(fetchCtx, p.Filename)
	if err != nil {
		return false, err
	}
	defer body.Close()

	w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
	w.Header().Set("Content-Type", contentType(poolPath))
	w.Header().Set("Content-Length", strconv.FormatInt(p.Size, 10))
	w.WriteHeader(http.StatusOK)

	in := ingest.New(s.store, s.index, s.client, s.notifier, s.exists)
	return true, in.CacheStreamingBody(fetchCtx, osName, codename, p, body, true, w)
}

// buildAvail runs avail.Build under s.indexCache's build lock, shared with
// cmd/debproxy's periodic background refresher (both build through the same
// IndexCache) -- so this build never runs concurrently with the refresher's
// own build for some other layout, each of which could otherwise
// independently hold a Valkey fetch lock and resident merge memory at the
// same time.
//
// Only call this from a path that does NOT block a live client request:
// rebuildLive and startMismatchRetry both run in a background goroutine
// after a stale response has already been served, so waiting on this lock
// costs nothing user-facing. getLive's cold-start build is different -- it
// runs synchronously in front of the client, so it calls avail.Build
// directly instead, trading the (rare, small) chance of a memory-overlap
// with a background build for guaranteed low latency on every cold start.
func (s *Server) buildAvail(ctx context.Context, osName, codename string) *avail.Available {
	s.indexCache.Lock()
	defer s.indexCache.Unlock()
	return avail.Build(ctx, s.cfg, s.client, s.indexCache, osName, codename)
}

// buildAvailBestEffort behaves like buildAvail, but never blocks: it takes
// s.indexCache's build lock only if it's immediately free, and builds
// unlocked otherwise. Used by getLive's cold-start path, which runs
// synchronously in front of a live client request -- waiting on an
// unrelated layout's in-progress build would add real, guaranteed latency
// to every cold start, the wrong side of the tradeoff buildAvail's other
// callers accept. Taking the lock whenever it's free still closes the
// common case of the cross-layout memory overlap buildMu exists to
// prevent, without the latency cost of ever waiting for it.
func (s *Server) buildAvailBestEffort(ctx context.Context, osName, codename string) *avail.Available {
	if s.indexCache.TryLock() {
		defer s.indexCache.Unlock()
	}
	return avail.Build(ctx, s.cfg, s.client, s.indexCache, osName, codename)
}

func (s *Server) getLive(ctx context.Context, osName, codename string) (*liveEntry, error) {
	cacheKey := osName + "/" + codename

	s.mu.Lock()
	entry, ok := s.liveCache[cacheKey]
	_, building := s.liveBuilding[cacheKey]

	// Fast path: fresh cache entry.
	if ok && !entry.stale(time.Now()) {
		s.mu.Unlock()
		return entry, nil
	}

	// Stale entry exists: return it immediately and refresh in the background.
	//
	// A peer adopt already in flight for this layout counts as that
	// refresh, and this request defers to it rather than starting a local
	// rebuild alongside. Adoption is both the cheaper path (fetching
	// already-compressed bytes instead of recompressing them) and the one
	// that keeps this replica byte-identical to the rest of the cluster,
	// which is the whole reason Acquire-By-Hash survives a load balancer
	// here. Earlier this branch cancelled the pending adopt in favour of
	// its own rebuild, on the grounds that they were duplicate work; they
	// are not interchangeable, and doing so is what let replicas drift
	// onto their own generations under steady request traffic.
	if ok {
		_, adopting := s.pendingPeerAdopt[cacheKey]
		if !building && !adopting {
			wait := make(chan struct{})
			s.liveBuilding[cacheKey] = wait
			safego.Go("rebuild live cache", func() { s.rebuildLive(osName, codename, cacheKey, wait) })
		}
		s.mu.Unlock()
		return entry, nil
	}

	// No entry at all (cold start). If another goroutine is already building
	// (concurrent first request), wait for it to finish.
	if building {
		wait := s.liveBuilding[cacheKey]
		s.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return s.getLive(ctx, osName, codename)
	}

	// First request with no cached data: build synchronously so the caller
	// gets a real response rather than a stale one.
	wait := make(chan struct{})
	s.liveBuilding[cacheKey] = wait
	s.mu.Unlock()
	// Cleared and closed on every exit, a panic unwinding through here
	// included. Leaving the marker set parks every later request for this
	// layout on a channel nobody will ever close.
	defer func() {
		s.mu.Lock()
		delete(s.liveBuilding, cacheKey)
		s.mu.Unlock()
		close(wait)
	}()

	// Detach from the client context so a disconnect doesn't abort a build
	// that will populate the cache for subsequent requests. Marked
	// WithClientWaiting since this is the one genuine case where a real
	// client HTTP request is synchronously blocked on the result -- see
	// fastFallbackTimeout's doc comment (internal/upstream/fetch.go) for why
	// that marking matters: it's what lets FetchIndex/FetchSources degrade
	// early to stale data here, while background rebuilds and the periodic
	// refresher (neither marked) always spend the full retry budget instead.
	// Bounded by retryTimeout, the same ceiling rebuildLive uses: an
	// upstream that sends headers and then stops sending body bytes would
	// otherwise hold this build, and every request queued behind it, for
	// as long as the TCP connection survives.
	buildCtx, cancelBuild := context.WithTimeout(upstream.WithClientWaiting(context.WithoutCancel(ctx)), retryTimeout)
	defer cancelBuild()
	slog.Info("building live cache", "os", osName, "codename", codename)
	buildStart := time.Now()
	// Deliberately s.buildAvailBestEffort, not s.buildAvail: this is the
	// cold-start, no-cached-data path, and it runs synchronously in front of
	// a live client request (see the comment above). Blocking on the
	// periodic refresher's unrelated-layout build would trade a rare, small
	// memory-overlap risk for real, guaranteed client-facing latency on
	// every cold start -- the wrong side of that tradeoff -- but taking the
	// lock whenever it's already free costs nothing and closes that overlap
	// window in the common case. rebuildLive and startMismatchRetry below
	// are both background, non-blocking paths and always take the lock.
	av := s.buildAvailBestEffort(buildCtx, osName, codename)
	files, hashes, builtAt, expiry, fresh, peerClean, err := s.buildOrAdoptLiveFiles(buildCtx, osName, codename, av)
	elapsed := time.Since(buildStart)

	if err == nil {
		var fingerprint string
		if (fresh || peerClean) && !av.HasFetchFailure && !av.HasStaleMismatch && !av.HasStaleFallback {
			fingerprint, _ = avail.QuickFingerprint(buildCtx, s.cfg, s.client, s.indexCache, osName, codename)
		}
		entry = &liveEntry{av: av, files: files, hashes: hashes, built: builtAt, expiry: expiry, fingerprint: fingerprint}
		s.swapLiveEntry(osName, codename, entry, fresh)
		slog.Info("live cache built", "os", osName, "codename", codename, "elapsed", elapsed)
	} else {
		slog.Error("live file generation failed, no stale data available",
			"os", osName, "codename", codename, "elapsed", elapsed, "err", err)
	}

	if err != nil {
		return nil, err
	}
	if av.HasStaleMismatch {
		s.startMismatchRetry(osName, codename)
	}
	return entry, nil
}

// rebuildLive runs avail.Build + generateLiveFiles in the background, updating
// the live cache on success. It is launched when a stale entry is served to
// avoid blocking the client on re-generation.
// liveBuildLockTTL bounds how long a replica may hold LiveBuildLock for a
// single rebuild -- generous relative to any real build observed in
// production (worst case seen: ~48s for a large multi-upstream layout under
// load) so a slow-but-healthy build is never preempted, while still well
// short of rebuildLive's own 10-minute retryTimeout bound in case a holder
// crashes or hangs without releasing it.
const liveBuildLockTTL = 5 * time.Minute

// extendExpiry returns a copy of existing with a freshly-computed
// built/expiry, for a rebuildLive cycle that decided there's no reason (or
// no safe way -- see HasFetchFailure below) to actually publish a new
// generation. Never mutates existing itself: getLive's fast path hands out
// *liveEntry pointers to callers outside s.mu, so another goroutine may
// already be reading this exact one concurrently.
func (s *Server) extendExpiry(existing *liveEntry) *liveEntry {
	extended := *existing
	extended.built = time.Now()
	extended.expiry = s.liveExpiry(extended.built)
	return &extended
}

func (s *Server) rebuildLive(osName, codename, cacheKey string, wait chan struct{}) {
	defer close(wait)
	// Registered after close(wait), so it runs first: the marker is gone
	// before any waiter wakes, and it goes on a panic too. Left set, getLive
	// never starts another rebuild for this layout and the stale entry is
	// served until restart.
	defer func() {
		s.mu.Lock()
		delete(s.liveBuilding, cacheKey)
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), retryTimeout)
	defer cancel()

	// Cheap check first, before taking the build lock or touching any real
	// package data at all: if every upstream's Release file digests are
	// identical to what produced the entry we already have, there is
	// nothing to rebuild -- just extend its expiry in place. See
	// avail.QuickFingerprint's own doc comment for why this is safe to call
	// unlocked and uncoordinated (a handful of replicas independently
	// reading the same small Valkey keys is not the "hammering" problem the
	// build lock below exists for).
	if quickFP, ok := avail.QuickFingerprint(ctx, s.cfg, s.client, s.indexCache, osName, codename); ok {
		s.mu.Lock()
		existing, hasExisting := s.liveCache[cacheKey]
		s.mu.Unlock()
		if hasExisting && existing.fingerprint == quickFP {
			s.mu.Lock()
			s.liveCache[cacheKey] = s.extendExpiry(existing)
			s.mu.Unlock()
			slog.Debug("live cache content unchanged, extending expiry without rebuilding", "os", osName, "codename", codename)
			return
		}
	}

	if s.valkey != nil {
		lock, acquired, err := valkeycache.AcquireLock(ctx, s.valkey.client, s.valkey.keys.LiveBuildLock(osName, codename), liveBuildLockTTL)
		if err != nil {
			slog.Warn("live build lock unavailable, rebuilding directly", "os", osName, "codename", codename, "err", err)
		} else if !acquired {
			// Another replica is already rebuilding this exact layout --
			// don't duplicate the (possibly expensive) local build. Don't
			// try to adopt from it either: it hasn't published anything
			// yet while it's still building. Its notice, once published,
			// reaches this replica via handleLiveUpdatedMessage (already
			// jittered -- see liveUpdateInvalidateJitter -- so peers don't
			// all fetch from the winner at once either); failing that, the
			// next client request re-checks this lock fresh.
			slog.Debug("live build already in progress on another replica, skipping redundant rebuild", "os", osName, "codename", codename)
			return
		} else {
			defer func() {
				if err := lock.Release(context.WithoutCancel(ctx)); err != nil {
					slog.Warn("live build lock release failed", "os", osName, "codename", codename, "err", err)
				}
			}()
		}
	}

	buildStart := time.Now()
	av := s.buildAvail(ctx, osName, codename)

	if av.HasFetchFailure {
		// At least one upstream's real fetch failed outright this cycle --
		// not one arch out of several (see the archsComplete-based guards
		// upstream.FetchIndex/AdoptFromValkeyOutright already have for
		// that), but the whole upstream, with no stale fallback available
		// for it at all. av is missing that upstream's packages entirely.
		// Publishing it would replace complete, correct data with
		// incomplete data -- strictly worse than just serving what's
		// already cached for one more cycle. (The pull-through fallback,
		// resolvePoolPackage -> avail.ResolvePoolPath, already covers any
		// request landing in a gap like this; the point here is to avoid
		// manufacturing the gap in the first place when it's easy not to.)
		// No existing entry at all (cold start) leaves no better option --
		// av.HasFetchFailure or not, it's the only data there is to serve.
		s.mu.Lock()
		existing, hasExisting := s.liveCache[cacheKey]
		s.mu.Unlock()
		if hasExisting {
			s.mu.Lock()
			s.liveCache[cacheKey] = s.extendExpiry(existing)
			s.mu.Unlock()
			slog.Warn("upstream fetch failed this cycle, keeping previous live cache instead of publishing an incomplete one", "os", osName, "codename", codename)
			return
		}
	}

	files, hashes, builtAt, expiry, fresh, peerClean, err := s.buildOrAdoptLiveFiles(ctx, osName, codename, av)
	elapsed := time.Since(buildStart)

	swapped := err == nil
	if err == nil {
		var fingerprint string
		if (fresh || peerClean) && !av.HasFetchFailure && !av.HasStaleMismatch && !av.HasStaleFallback {
			fingerprint, _ = avail.QuickFingerprint(ctx, s.cfg, s.client, s.indexCache, osName, codename)
		}
		newEntry := &liveEntry{av: av, files: files, hashes: hashes, built: builtAt, expiry: expiry, fingerprint: fingerprint}
		s.swapLiveEntry(osName, codename, newEntry, fresh)
		slog.Debug("live cache refreshed in background", "os", osName, "codename", codename, "elapsed", elapsed)
	} else {
		slog.Error("background live rebuild failed, retaining stale cache",
			"os", osName, "codename", codename, "elapsed", elapsed, "err", err)
	}

	if swapped {
		debug.FreeOSMemory()
	}

	if av.HasStaleMismatch {
		s.startMismatchRetry(osName, codename)
	}
}

var retryDelays = []time.Duration{
	30 * time.Second,
	1 * time.Minute,
	2 * time.Minute,
	4 * time.Minute,
}

const retryTimeout = 10 * time.Minute

// startMismatchRetry launches a background goroutine that retries the live
// build with exponential backoff until a mismatch-free result is obtained or
// the 10-minute deadline is reached. Only one retry runs per os/codename at a
// time; duplicate calls are no-ops.
func (s *Server) startMismatchRetry(osName, codename string) {
	key := osName + "/" + codename
	s.mu.Lock()
	if _, running := s.retryCancel[key]; running {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), retryTimeout)
	s.retryCancel[key] = cancel
	s.mu.Unlock()

	go func() {
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.retryCancel, key)
			s.mu.Unlock()
		}()
		for i, delay := range retryDelays {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			// Each attempt runs inside safego.Run so a panic during one
			// attempt's build is logged and contained -- the next attempt
			// still runs on schedule -- instead of silently ending the whole
			// retry sequence (or crashing the process). succeeded, set only
			// on the success path below, signals the outer loop to stop
			// after the wrapped closure returns, since a bare `return` inside
			// it would only exit this one attempt, not the loop.
			succeeded := false
			safego.Run(fmt.Sprintf("mismatch retry %s/%s attempt %d", osName, codename, i+1), func() {
				// Close idle connections so the retry opens fresh TCP connections,
				// potentially landing on a different CDN node with consistent state.
				s.client.CloseIdleConnections()
				slog.Info("retrying live build after digest mismatch",
					"os", osName, "codename", codename, "attempt", i+1, "delay", delay)
				av := s.buildAvail(ctx, osName, codename)
				if av.HasStaleMismatch {
					slog.Warn("mismatch retry: upstream still mid-sync",
						"os", osName, "codename", codename, "attempt", i+1)
					return
				}
				if av.HasFetchFailure {
					slog.Warn("mismatch retry: upstream fetch failed, keeping current live cache",
						"os", osName, "codename", codename, "attempt", i+1)
					return
				}
				files, hashes, builtAt, expiry, fresh, _, err := s.buildOrAdoptLiveFiles(ctx, osName, codename, av)
				if err != nil {
					slog.Error("mismatch retry: live file generation failed", "os", osName, "codename", codename, "err", err)
					return
				}
				entry := &liveEntry{av: av, files: files, hashes: hashes, built: builtAt, expiry: expiry}
				s.swapLiveEntry(osName, codename, entry, fresh)
				slog.Info("mismatch retry succeeded, live cache updated",
					"os", osName, "codename", codename, "attempt", i+1)
				succeeded = true
			})
			if succeeded {
				return
			}
		}
		slog.Error("mismatch retry exhausted, upstream digest mismatch persists",
			"os", osName, "codename", codename)
	}()
}

func (s *Server) generateLiveFiles(ctx context.Context, av *avail.Available) (map[string][]byte, map[string]string, error) {
	components, arches := s.cfg.ComponentsAndArches(av.OS, av.Codename)

	type comboKey struct{ comp, arch string }
	type comboResult struct {
		key  comboKey
		list []string
	}
	var combos []comboKey
	for _, comp := range components {
		for _, arch := range arches {
			combos = append(combos, comboKey{comp, arch})
		}
	}

	results := make([]comboResult, len(combos))
	var wg sync.WaitGroup
	for i, ck := range combos {
		wg.Add(1)
		i, ck := i, ck
		go func() {
			defer wg.Done()
			var list []string
			if compMap := av.Pkgs[ck.comp]; compMap != nil {
				if archMap := compMap[ck.arch]; archMap != nil {
					names := make([]string, 0, len(archMap))
					for name := range archMap {
						names = append(names, name)
					}
					sort.Strings(names)
					for _, name := range names {
						list = append(list, stanzaString(archMap[name]))
					}
				}
			}
			results[i] = comboResult{ck, list}
		}()
	}
	wg.Wait()

	stanzas := map[string]map[string][]string{}
	for _, comp := range components {
		stanzas[comp] = map[string][]string{}
	}
	for _, r := range results {
		stanzas[r.key.comp][r.key.arch] = r.list
	}

	// Build source stanzas for components that have upstream Sources data.
	var sourceStanzas map[string][]string
	if av.Srcs != nil {
		sourceStanzas = make(map[string][]string, len(av.Srcs))
		for comp, srcMap := range av.Srcs {
			stanzaList := make([]string, 0, len(srcMap))
			// Sort by package name for deterministic output.
			names := make([]string, 0, len(srcMap))
			for name := range srcMap {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				stanzaList = append(stanzaList, srcMap[name].StanzaStr)
			}
			sourceStanzas[comp] = stanzaList
		}
	}

	sink := newMemSink()
	in := publish.SuiteInput{
		OS:            av.OS,
		Codename:      av.Codename,
		Suite:         av.Codename,
		Origin:        "debproxy",
		Label:         "debproxy-live",
		Description:   "debproxy live view of " + av.OS + "/" + av.Codename,
		Architectures: arches,
		Components:    components,
		Stanzas:       stanzas,
		SourceStanzas: sourceStanzas,
		Date:          time.Now(),
		Compression:   s.cfg.Storage.Compression.ResolveLive(),
		HashTypes:     s.cfg.HashTypesFor(av.OS, av.Codename),
		// /live is purely in-memory and rebuilt every schedule.refresh cycle
		// -- a literal by-hash sibling here would just be a second,
		// throwaway copy of a plain-named entry's exact bytes, doubling
		// this cache's memory footprint (and, via publishLiveUpdate, every
		// peer's fetch traffic and memory too) for no benefit. by-hash
		// requests are served virtually instead -- see
		// liveEntry.lookupByHash below, which derives the plain path from
		// the hashes index built right below this call.
		SkipByHash: true,
	}
	if err := publish.GenerateSuite(ctx, sink, "", in, s.key); err != nil {
		return nil, nil, err
	}

	// Parse each Release file in the sink once to build a path->sha256 index.
	// This is used by servePlainFromLive for O(1) ETag lookups without
	// re-hashing, and by liveEntry.lookupByHash to resolve by-hash requests.
	hashes := make(map[string]string, len(sink.files))
	for key, data := range sink.files {
		if !strings.HasSuffix(key, "/Release") {
			continue
		}
		rel, err := apt.ParseRelease(bytes.NewReader(data))
		if err != nil {
			continue
		}
		// The key is "dists/<codename>/Release"; file paths in Release are relative
		// to "dists/<codename>/", so we reconstruct the full in-memory key.
		prefix := strings.TrimSuffix(key, "Release") // "dists/<codename>/"
		for _, fe := range rel.Files {
			hashes[prefix+fe.Path] = fe.SHA256
		}
	}
	return sink.files, hashes, nil
}

type memSink struct {
	files map[string][]byte
}

func newMemSink() *memSink { return &memSink{files: map[string][]byte{}} }

func (m *memSink) WriteFile(_ context.Context, relPath string, r io.Reader, _ int64) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[relPath] = data
	return nil
}

// serveSeekable serves a file with conditional-request and range support via
// http.ServeContent, attaching a weak ETag derived from size and mtime.
func serveSeekable(w http.ResponseWriter, r *http.Request, name string, rc io.ReadCloser, size int64, modtime time.Time) {
	w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
	w.Header().Set("Content-Type", contentType(name))
	rs, ok := rc.(io.ReadSeeker)
	if !ok {
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, rc)
		return
	}
	if !modtime.IsZero() {
		w.Header().Set("ETag", fmt.Sprintf(`"%x-%x"`, size, modtime.UnixNano()))
	}
	http.ServeContent(w, r, path.Base(name), modtime, rs)
}

// servePlainFromLive serves a plain (unencoded) index file by finding a
// compressed variant in entry.files. Plain index files are never stored  --
// their bytes are streamed through compressors during generation.
//
// The ETag is the sha256 of the plain file as recorded in the Release file,
// which was computed once during generation. This is consistent across
// gzip/zstd passthrough and decompressed responses, making If-None-Match work
// regardless of what encoding the client requested.
func (s *Server) servePlainFromLive(w http.ResponseWriter, r *http.Request, key string, entry *liveEntry) {
	accept := r.Header.Get("Accept-Encoding")

	// Decide what to serve.
	var body []byte
	var encoding string
	if strings.Contains(accept, "zstd") {
		if data, ok := entry.files[key+".zst"]; ok {
			encoding, body = "zstd", data
		}
	}
	if body == nil && strings.Contains(accept, "gzip") {
		if data, ok := entry.files[key+".gz"]; ok {
			encoding, body = "gzip", data
		}
	}
	if body == nil {
		for _, sfx := range []string{".zst", ".gz", ".xz"} {
			if data, ok := entry.files[key+sfx]; ok {
				plain, err := decompressBytes(sfx, data)
				if err != nil {
					slog.Warn("decompress live index for plain serve", "key", key, "suffix", sfx, "err", err)
					continue
				}
				body = plain
				break
			}
		}
	}
	if body == nil {
		http.NotFound(w, r)
		return
	}

	// ETag: O(1) lookup in the pre-built hash index (populated once per cache
	// build from the Release data). Encoding-independent so If-None-Match works
	// regardless of whether we serve compressed or plain bytes.
	etag := entry.hashes[key]
	w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
	if etag != "" {
		w.Header().Set("ETag", `"`+etag+`"`)
	}
	w.Header().Set("Content-Type", contentType(key))
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	http.ServeContent(w, r, path.Base(key), entry.built, bytes.NewReader(body))
}

// decompressBytes inflates a compressed buffer into plain bytes.
func decompressBytes(suffix string, data []byte) ([]byte, error) {
	r := bytes.NewReader(data)
	switch suffix {
	case ".zst":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(zr)
	case ".gz":
		gr, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		return io.ReadAll(gr)
	case ".xz":
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, err
		}
		return io.ReadAll(xr)
	default:
		return nil, fmt.Errorf("unknown suffix %q", suffix)
	}
}

// serveBytes serves data as-is, ETagged with etag if the caller already has
// one (see entry.hashes -- populated once per live cache build rather than
// re-hashing potentially several MB of compressed data on every request).
// Falls back to hashing data itself only when the caller has nothing
// precomputed (e.g. Release/InRelease, which aren't listed in their own
// Release document and so have no entry in entry.hashes).
func serveBytes(w http.ResponseWriter, r *http.Request, name string, data []byte, modtime time.Time, etag string) {
	if etag == "" {
		sum := sha256.Sum256(data)
		etag = fmt.Sprintf("%x", sum)
	}
	w.Header().Set("Cache-Control", httpCacheControl(r.URL.Path))
	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Content-Type", contentType(name))
	http.ServeContent(w, r, path.Base(name), modtime, bytes.NewReader(data))
}

func stanzaString(p avail.Pkg) string {
	return p.StanzaStr
}

// liveHTTPCacheControl is /live's and /current's own Cache-Control value,
// derived from liveMaxAge rather than a second, independent literal -- see
// liveRetiredRetention's own doc comment for why these two must never be
// allowed to drift apart (retention must always cover at least this much
// client-side caching allowance).
var liveHTTPCacheControl = fmt.Sprintf("public, max-age=%d", int(liveMaxAge.Seconds()))

// httpCacheControl returns the Cache-Control header value for a request URL
// path. It is keyed on the first path segment (the "selector"):
//   - live/**          -> public cache for liveMaxAge
//   - current/**       -> same as live/** (current alias changes on snapshot)
//   - keys/debproxy.*  -> 1-day cache (rotates on key change)
//   - everything else  -> 1-year immutable (pool files and pinned snapshot files)
func httpCacheControl(urlPath string) string {
	parts := strings.SplitN(strings.TrimPrefix(path.Clean("/"+urlPath), "/"), "/", 3)
	if len(parts) == 0 {
		return ""
	}
	switch parts[0] {
	case "live", "current":
		return liveHTTPCacheControl
	case "keys":
		if len(parts) >= 2 && strings.HasPrefix(parts[1], "debproxy.") {
			return "public, max-age=86400"
		}
		return "public, max-age=31536000, immutable"
	default:
		// pool/, src/, and pinned snapshot paths are all immutable.
		return "public, max-age=31536000, immutable"
	}
}

func contentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".deb"):
		return "application/vnd.debian.binary-package"
	case strings.HasSuffix(name, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(name, ".xz"):
		return "application/x-xz"
	case strings.HasSuffix(name, ".zst"):
		return "application/zstd"
	case strings.HasSuffix(name, ".bz2"):
		return "application/x-bzip2"
	case strings.HasSuffix(name, "Release.gpg"):
		return "application/pgp-signature"
	case strings.HasSuffix(name, ".gpg"):
		return "application/pgp-keys"
	case strings.HasSuffix(name, ".asc"):
		return "text/plain; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}
