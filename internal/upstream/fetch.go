// Package upstream fetches and verifies Debian repository metadata and packages
// from configured upstream sources.
package upstream

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/ulikunitz/xz"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/model"
	"github.com/debproxy/debproxy/internal/signing"
	"github.com/debproxy/debproxy/internal/storage"
)

// Fetcher retrieves and verifies content from a single upstream source.
type Fetcher struct {
	src    model.UpstreamSource
	client *http.Client
	cache  *IndexCache // optional; nil disables caching
}

// NewFetcher creates a fetcher for src.
func NewFetcher(src model.UpstreamSource, client *http.Client) *Fetcher {
	return NewFetcherWithCache(src, client, nil)
}

// NewFetcherWithCache creates a fetcher that uses cache for upstream index data.
func NewFetcherWithCache(src model.UpstreamSource, client *http.Client, cache *IndexCache) *Fetcher {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	return &Fetcher{src: src, client: client, cache: cache}
}

// Index is the verified, parsed upstream metadata for a suite.
type Index struct {
	Release          *apt.Release
	ByArch           map[string][]apt.RawPkg
	HasStaleMismatch bool // true if any arch fell back to stale due to a digest mismatch
	// Stale is true when the index is not the upstream's current data: a
	// cached copy served after a failed fetch or while another replica
	// holds the fetch lock, one with at least one arch served from a
	// cached copy after its download failed or did not match the
	// Release's digest, or with at least one served arch missing because
	// its data could not be fetched or did not match that digest.
	Stale bool
}

func (f *Fetcher) base() string {
	return strings.TrimRight(f.src.URL, "/")
}

func (f *Fetcher) distsURL(rel string) string {
	return fmt.Sprintf("%s/dists/%s/%s", f.base(), f.src.Suite, rel)
}

// inReleaseURL is the InRelease URL this fetcher's cache entry is keyed by
// (paired with componentKey and the S3 connection identity).
func (f *Fetcher) inReleaseURL() string {
	return f.distsURL("InRelease")
}

// componentKey joins f.src.Component into the single opaque string used
// everywhere a component identifies a cache entry or Valkey key namespace --
// see model.UpstreamSource.ComponentKey.
func (f *Fetcher) componentKey() string {
	return f.src.ComponentKey()
}

// cacheKey is the IndexCache key for this fetcher's upstream+suite+
// component -- the single source of this formula so FetchIndex,
// FetchSources, and the AdoptFromValkeyOutright family never drift apart.
// For an s3 upstream the connection identity is part of it: the same
// s3://bucket/prefix on two endpoints is two repositories.
func (f *Fetcher) cacheKey() string {
	return f.inReleaseURL() + "\x00" + f.componentKey() + "\x00" + f.src.S3.Identity()
}

// CacheKey returns this fetcher's IndexCache key, for a caller holding the
// *Fetcher that wants to evict the entry once done with it (see
// IndexCache.EvictUpstream).
func (f *Fetcher) CacheKey() string {
	return f.cacheKey()
}

// acquireByHash reports whether the upstream release advertises by-hash index
// downloads (Acquire-By-Hash: yes in InRelease/Release).
func acquireByHash(rel *apt.Release) bool {
	return strings.EqualFold(rel.Get("Acquire-By-Hash"), "yes")
}

// indexURL returns the URL to use for fetching an index file. When byHash
// is true and the Release lists a digest for it, that is the by-hash path
// under the strongest listed algorithm ({dir}/by-hash/{algo}/{digest});
// otherwise the conventional dists path.
func (f *Fetcher) indexURL(relPath string, h apt.Hashes, byHash bool) string {
	algo, digest := h.Best()
	if byHash && digest != "" {
		dir := relPath[:strings.LastIndexByte(relPath, '/')+1]
		return f.distsURL(dir + "by-hash/" + string(algo) + "/" + digest)
	}
	return f.distsURL(relPath)
}

// sameDigest reports whether two Release entries name the same content by
// their strongest digest.
func sameDigest(a, b apt.FileEntry) bool {
	aa, ad := a.Hashes().Best()
	ba, bd := b.Hashes().Best()
	return ad != "" && aa == ba && strings.EqualFold(ad, bd)
}

// releaseServedArchs returns the union, across every component in
// components, of the subset of srcArchs (plus "all", if served) that rel
// actually lists a Packages file for -- the authoritative way to know which
// architectures an upstream serves, used by both FetchIndex (to decide what
// to fetch) and AdoptFromValkeyOutright (to tell "not yet confirmed" apart
// from "confirmed to serve nothing"). components mirrors apt's own
// Components: field, which has always accepted more than one (e.g. "main
// contrib"): each is checked independently, and one not being listed for a
// given arch is not an error, just nothing to contribute from it -- matching
// how a real "Components: main contrib" upstream can serve some
// architectures from only one of the two. The Architectures field itself is
// not used: upstreams like archive.ubuntu.com list every architecture there
// even though arm64 Packages are only served from ports.ubuntu.com. Checking
// rel.Files is authoritative: if no Packages variant is listed for a given
// (component, arch), that component does not serve it there -- and that
// fact never changes for a given (immutable, digest-addressed) Release, so
// it's safe to trust from a cached copy without re-fetching to confirm.
func releaseServedArchs(rel *apt.Release, components []string, srcArchs []string) []string {
	seen := map[string]bool{}
	var archs []string
	add := func(arch string) {
		if !seen[arch] {
			seen[arch] = true
			archs = append(archs, arch)
		}
	}
	for _, component := range components {
		for _, arch := range srcArchs {
			prefix := component + "/binary-" + arch + "/Packages"
			for path := range rel.Files {
				if strings.HasPrefix(path, prefix) {
					add(arch)
					break
				}
			}
		}
		// Always include binary-all/Packages when the upstream serves it,
		// regardless of configured architectures. avail.Build fans these
		// packages into every binary arch index, capturing packages that
		// only appear in the dedicated all-packages file (e.g. some Debian
		// packages absent from per-arch Packages files).
		allPrefix := component + "/binary-all/Packages"
		for path := range rel.Files {
			if strings.HasPrefix(path, allPrefix) {
				add("all")
				break
			}
		}
	}
	return archs
}

// releaseListsSources reports whether rel lists a Sources file variant under
// any of components -- the same file-existence check fetchSourcesFile makes
// before ever issuing a request, so a cached Release can confirm "none of
// these upstream components has Sources at all" without a network round
// trip, the Sources counterpart to releaseServedArchs.
func releaseListsSources(rel *apt.Release, components []string) bool {
	for _, component := range components {
		base := component + "/source/"
		for _, v := range srcVariants {
			if _, ok := rel.Files[base+v.ext]; ok {
				return true
			}
		}
	}
	return false
}

// sourcesUnchanged reports whether every component's Sources index in rel
// has the digest it has in srcsRel, the Release a cached Sources list was
// fetched under. A component that lists Sources in neither is unchanged.
func sourcesUnchanged(srcsRel, rel *apt.Release, components []string) bool {
	if srcsRel == nil || rel == nil {
		return false
	}
	for _, component := range components {
		base := component + "/source/"
		listed, same := false, false
		for _, v := range srcVariants {
			newEntry, inNew := rel.Files[base+v.ext]
			oldEntry, inOld := srcsRel.Files[base+v.ext]
			listed = listed || inNew || inOld
			if inNew && inOld && sameDigest(newEntry, oldEntry) {
				same = true
				break
			}
		}
		if listed && !same {
			return false
		}
	}
	return true
}

// fastFallbackTimeout bounds a single fetch attempt when BOTH a stale-but-
// usable comparison entry is already in hand (see cachedForComparison/
// srcsCachedForComparison) AND a real client HTTP request is synchronously
// blocked waiting on the result (see WithClientWaiting) -- rather than
// making that client wait through NewHTTPClient's full retry budget (up to
// ~4 attempts x 30s ResponseHeaderTimeout each, plus escalating delays --
// worst case around two minutes) against a mirror that's currently slow or
// down, it degrades to "serve what we already have" in seconds. retryTransport
// treats context cancellation as non-retryable, so this cleanly aborts after
// one bounded attempt rather than exhausting retries first.
//
// This must NOT apply just because a fallback exists: it originally did
// (gated on haveFallback alone), which meant the periodic refresher and every
// background /live rebuild -- neither of which has any client waiting on
// them at all -- also got downgraded to this budget on every single fetch
// after the first successful one for a given upstream+arch (cachedEntry,
// once populated, never goes away). Any upstream/arch that was merely slow
// (not down) -- e.g. a lower-capacity ports/legacy-arch mirror under normal
// internet latency -- lost that race essentially every time and silently
// kept re-serving stale data forever, with only a WARN log to show for it.
// Confirmed in production via repeated "fetch failed, serving stale
// packages" / "context deadline exceeded" log lines against real
// archive/ports mirrors across multiple arches and days, never a real
// outage. Gating on clientIsWaiting too means background refreshes now
// always get the full retry budget for a real answer, and only a genuine
// cold-start client request degrades early -- which is also why the bound
// itself was raised from 5s to 30s: matching NewHTTPClient's own per-attempt
// ResponseHeaderTimeout gives even that narrowed case a realistic chance to
// succeed instead of failing over prematurely.
const fastFallbackTimeout = 30 * time.Second

// withFallbackTimeout returns ctx bounded by fastFallbackTimeout when
// useFastFallback is true, and ctx unchanged (with a no-op cancel) otherwise.
// Callers must pass haveFallback && clientIsWaiting(ctx), never haveFallback
// alone -- see fastFallbackTimeout's own doc comment.
func withFallbackTimeout(ctx context.Context, useFastFallback bool) (context.Context, context.CancelFunc) {
	if !useFastFallback {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, fastFallbackTimeout)
}

// FetchIndex downloads, signature-verifies, and parses the suite Release plus
// the Packages indices for the configured component and architectures.
// When a cache is configured it sends conditional requests (ETag/304) and
// reuses previously-parsed Packages data if the Release hash is unchanged.
// Packages the upstream's filter rejects are dropped from the result on
// every path, cached or fetched, so no caller sees them.
func (f *Fetcher) FetchIndex(ctx context.Context) (*Index, error) {
	idx, err := f.fetchIndex(ctx)
	if err != nil {
		return nil, err
	}
	return filterIndex(idx, f.src.Filter), nil
}

func (f *Fetcher) fetchIndex(ctx context.Context) (*Index, error) {
	// The cache key includes the component because the same upstream URL+suite
	// may be used across multiple component layouts (e.g. ubuntu-main is listed
	// in main, universe, restricted, and multiverse). Without the component, the
	// first layout's Packages data would be returned for all others.
	cacheKey := f.cacheKey()

	// Fast path: cache entry still fresh per Cache-Control.
	if f.cache != nil {
		if cached, ok := f.cache.get(cacheKey); ok && time.Now().Before(cached.expires) {
			return &Index{Release: cached.release, ByArch: cached.archPkgs, Stale: !cached.archsComplete}, nil
		}
		// Shared-cache fast path: another replica may have already refreshed
		// Valkey more recently than our local copy (or we have no local copy
		// at all). Adopt it and skip the network entirely.
		if f.cache.valkey != nil {
			archs := append(append([]string{}, f.src.Archs...), "all")
			if cached, ok := f.cache.adoptFromValkey(ctx, cacheKey, f.src.Name, f.src.Suite, f.componentKey(), archs); ok {
				slog.Debug("upstream index adopted from valkey (FetchIndex fast path)", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey())
				return &Index{Release: cached.release, ByArch: cached.archPkgs}, nil
			}
		}
	}

	// Resolve the conditional-GET/PDiff comparison basis once, here, and reuse
	// it at every point below that needs it (lock-contention fallback,
	// fetchVerifiedRelease's etag/lastMod, the 304 branch, and the
	// SHA256-reuse/PDiff logic) -- rather than re-resolving it independently
	// at each one, which previously cost a repeat Valkey round trip per call
	// site whenever the local cache had nothing (e.g. right after this
	// upstream's entry was evicted -- see IndexCache.EvictUpstream -- every
	// one of those redundant round trips added up across a whole layout's
	// worth of upstreams and measurably slowed down the next live rebuild).
	archsSuperset := append(append([]string{}, f.src.Archs...), "all")
	cachedEntry, _ := f.cachedForComparison(ctx, cacheKey, archsSuperset)

	// Nothing fresh anywhere. When Valkey coordination is enabled, only one
	// replica should hit the network for this upstream at a time.
	if f.cache != nil && f.cache.valkey != nil {
		acquired, stopLock, err := f.cache.acquireFetchLock(ctx, f.src.Name, f.src.Suite, f.componentKey())
		if err != nil {
			slog.Warn("valkey fetch lock unavailable, fetching directly", "upstream", f.src.Name, "err", err)
		} else if !acquired {
			// Another replica is already fetching. Don't duplicate the
			// upstream request if we have anything to serve meanwhile -- the
			// next refresh cycle picks up the fresh result via pub/sub or the
			// last_fetched reconciliation poll. With nothing to serve, fall
			// through and fetch anyway: availability wins over strict
			// single-fetcher exclusivity on a cold-start race.
			if cachedEntry != nil {
				slog.Debug("upstream index: another replica is fetching, serving stale comparison basis", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey())
				return &Index{Release: cachedEntry.release, ByArch: cachedEntry.archPkgs, Stale: true}, nil
			}
		} else {
			defer stopLock()
		}
	}

	// Bound this attempt when we already have per-arch data to fall back to
	// AND a real client is synchronously waiting on it (see
	// fastFallbackTimeout) -- a cachedEntry with no archPkgs at all (e.g. a
	// first-ever adopt that only got meta) has nothing to fall back to for
	// Packages specifically, so the full retry budget is worth spending then;
	// so is a background caller (periodic refresher, background /live
	// rebuild) with no client waiting on the outcome at all.
	haveArchFallback := cachedEntry != nil && len(cachedEntry.archPkgs) > 0
	fetchCtx, cancel := withFallbackTimeout(ctx, haveArchFallback && clientIsWaiting(ctx))
	defer cancel()

	slog.Debug("upstream index: performing real network fetch", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(), "have_arch_fallback", haveArchFallback)
	releaseBody, resp, err := f.fetchVerifiedRelease(fetchCtx, cachedEntry)
	if err != nil {
		// All retries exhausted  --  serve stale cached data rather than failing hard.
		if cachedEntry != nil {
			return &Index{Release: cachedEntry.release, ByArch: cachedEntry.archPkgs, Stale: true}, nil
		}
		return nil, err
	}

	// 304: upstream says nothing changed  --  return cached index and extend expiry.
	if resp != nil && resp.StatusCode == http.StatusNotModified {
		if cachedEntry != nil && cachedEntry.archsComplete {
			updated := *cachedEntry
			updated.expires = parseExpiry(resp)
			if f.cache != nil {
				f.cache.store(cacheKey, &updated)
			}
			return &Index{Release: cachedEntry.release, ByArch: cachedEntry.archPkgs}, nil
		}
		// Cache miss despite 304 (shouldn't happen), or the cached per-arch
		// data we have is known incomplete (see indexCacheEntry.archsComplete)
		// -- a 304 only confirms the Release itself is unchanged, not that our
		// own copy of its Packages data is complete, so this must not
		// shortcut past a real per-arch fetch below.
		releaseBody, _, err = f.fetchVerifiedReleaseFull(ctx)
		if err != nil {
			return nil, err
		}
		resp = nil
	}

	rel, err := apt.ParseRelease(bytes.NewReader(releaseBody))
	if err != nil {
		return nil, fmt.Errorf("parse Release: %w", err)
	}

	// Restrict to architectures that the upstream actually lists in the Release.
	archs := releaseServedArchs(rel, f.src.Component, f.src.Archs)
	if len(archs) < len(f.src.Archs) {
		slog.Debug("upstream does not serve all configured arches for component",
			"upstream", f.src.Name, "component", f.componentKey(),
			"configured", f.src.Archs, "available", archs)
	}

	archPkgs := make(map[string][]apt.RawPkg, len(archs))
	var hasStaleMismatch, hasStaleFallback bool
	var cachedArchs []string
	archsComplete := true
	for _, arch := range archs {
		// fetchCtx: bounded when a stale fallback exists for this upstream at
		// all (see above) so a hung Packages download degrades fast into the
		// per-arch stale fallback right below, same reasoning as
		// fetchVerifiedRelease's own use of it.
		paras, err := f.fetchPackagesForArch(fetchCtx, rel, arch, cachedEntry)
		if err != nil {
			if cachedEntry != nil {
				if stale, ok := cachedEntry.archPkgs[arch]; ok {
					if errors.Is(err, ErrDigestMismatch) {
						slog.Warn("transient digest mismatch (CDN/mirror inconsistency), serving stale packages",
							"upstream", f.src.Name, "suite", f.src.Suite, "arch", arch, "err", err)
						hasStaleMismatch = true
					} else {
						slog.Warn("fetch failed, serving stale packages",
							"upstream", f.src.Name, "suite", f.src.Suite, "arch", arch, "err", err)
						hasStaleFallback = true
					}
					archPkgs[arch] = stale
					cachedArchs = append(cachedArchs, arch)
					continue
				}
			}
			if errors.Is(err, ErrDigestMismatch) {
				slog.Error("transient digest mismatch (CDN/mirror inconsistency), no stale data available",
					"upstream", f.src.Name, "suite", f.src.Suite, "arch", arch, "err", err)
			} else {
				slog.Error("fetch failed, no stale data available",
					"upstream", f.src.Name, "suite", f.src.Suite, "arch", arch, "err", err)
			}
			// This arch is now silently absent from archPkgs -- not a stale
			// duplicate of what we had, not a confirmed "nothing here" (see
			// releaseServedArchs, which already restricted archs to only
			// what the Release itself claims exists), but a genuine unknown.
			// archsComplete must reflect that, or a caller trusting this
			// entry as confirmed-complete (AdoptFromValkeyOutright, the
			// Valkey-adopt fast path, the 304 shortcut) would silently drop
			// this arch's packages from the live index the moment this
			// entry gets published/adopted -- exactly what happened in
			// production: a periodic refresh's real fetch hit a transient
			// per-arch failure with no stale data yet cached for it, still
			// marked the result complete, and every subsequent build
			// adopted it outright with that arch's packages simply gone.
			archsComplete = false
			continue
		}
		archPkgs[arch] = paras
	}

	// An arch served from the cached copy was not downloaded under rel, so
	// the entry pairs that copy with the Packages digests of the Release
	// it was downloaded under: fetchPackagesMaybeReuse then finds that
	// arch changed against the next Release and downloads it again, and
	// reuses the arches that were downloaded. Such an entry, like an
	// incomplete one, carries no etag, lastMod or expires, so the next call
	// fetches InRelease in full rather than serving or revalidating it. An
	// incomplete entry is kept
	// locally but not published: Valkey's meta does not record
	// completeness, so a peer would adopt it as complete.
	if f.cache != nil {
		entry := &indexCacheEntry{
			release:       rel,
			archPkgs:      archPkgs,
			archsComplete: archsComplete,
		}
		if hasStaleMismatch || hasStaleFallback {
			entry.release = releaseWithCachedPackages(rel, cachedEntry.release, f.src.Component, cachedArchs)
		} else if archsComplete && resp != nil {
			entry.etag = resp.Header.Get("ETag")
			entry.lastMod = resp.Header.Get("Last-Modified")
			entry.expires = parseExpiry(resp)
		} else if archsComplete {
			entry.expires = time.Now().Add(5 * time.Minute)
		}
		f.cache.store(cacheKey, entry)
		if f.cache.valkey != nil && archsComplete {
			f.cache.publishToValkey(ctx, f.src.Name, f.src.Suite, f.componentKey(), entry)
		}
	}

	return &Index{Release: rel, ByArch: archPkgs, HasStaleMismatch: hasStaleMismatch, Stale: hasStaleFallback || hasStaleMismatch || !archsComplete}, nil
}

func releaseWithCachedPackages(rel, cached *apt.Release, components, archs []string) *apt.Release {
	out := *rel
	out.Files = make(map[string]apt.FileEntry, len(rel.Files))
	for path, entry := range rel.Files {
		out.Files[path] = entry
	}
	for _, component := range components {
		for _, arch := range archs {
			for _, v := range pkgVariants {
				path := component + "/binary-" + arch + "/" + v.ext
				if cached != nil {
					if entry, ok := cached.Files[path]; ok {
						out.Files[path] = entry
						continue
					}
				}
				delete(out.Files, path)
			}
		}
	}
	return &out
}

// AdoptFromValkeyOutright serves this upstream's index straight from the
// local cache or Valkey's last-published copy, ignoring Expires entirely --
// unlike FetchIndex, which only serves outright when the data is still
// fresh per the upstream's own (often absent, defaulting to a bare 5
// minutes) Cache-Control. Intended for a caller that already knows, by some
// other means, that Valkey can be trusted right now regardless of that
// per-upstream freshness window -- see IndexCache.LayoutDataFresh: some
// replica refreshed this upstream's layout within the last
// schedule.refresh interval, which is the real staleness bound this system
// cares about, not the upstream mirror's own HTTP cache hint. Returns
// ok=false if neither local nor Valkey has anything at all, or what's cached
// is known incomplete (see indexCacheEntry.archsComplete -- e.g. a transient
// per-arch Valkey read error, not a confirmed "this upstream serves
// nothing"); the caller should fall back to FetchIndex in that case. The
// upstream's package filter applies here as it does in FetchIndex.
func (f *Fetcher) AdoptFromValkeyOutright(ctx context.Context) (*Index, bool) {
	cacheKey := f.cacheKey()
	archs := append(append([]string{}, f.src.Archs...), "all")
	cached, ok := f.cachedForComparison(ctx, cacheKey, archs)
	if !ok || cached.release == nil {
		return nil, false
	}
	if !cached.archsComplete {
		return nil, false
	}
	if f.cache != nil {
		f.cache.store(cacheKey, cached)
	}
	return filterIndex(&Index{Release: cached.release, ByArch: cached.archPkgs}, f.src.Filter), true
}

// AdoptSourcesFromValkeyOutright is AdoptFromValkeyOutright's Sources
// counterpart -- see its doc comment for the full reasoning.
func (f *Fetcher) AdoptSourcesFromValkeyOutright(ctx context.Context) ([]apt.RawSrc, bool) {
	cacheKey := f.cacheKey()
	cached, ok := f.srcsCachedForComparison(ctx, cacheKey)
	if !ok || cached.srcsRelease == nil {
		return nil, false
	}
	if current, ok := f.ReleaseOnly(ctx); !ok || !sourcesUnchanged(cached.srcsRelease, current, f.src.Component) {
		return nil, false
	}
	// A nil srcs is only a real miss when the cached Release itself lists a
	// Sources index for this component but that data just hasn't been
	// cached (yet). When the Release confirms there's no Sources index at
	// all (see releaseListsSources), nil is already the correct, confirmed
	// answer -- not a sign nobody's checked, so there's nothing to gain by
	// re-fetching over the network to re-derive the same "nothing here"
	// conclusion.
	if cached.srcs == nil && releaseListsSources(cached.srcsRelease, f.src.Component) {
		return nil, false
	}
	if f.cache != nil {
		f.cache.updateSrcs(cacheKey, cached.srcsRelease, cached.srcs)
	}
	return filterSources(cached.srcs, f.src.Filter), true
}

// ReleaseOnly returns this upstream's cached/adopted Release -- via the
// local cache if present, otherwise a single lightweight Valkey meta read
// -- without loading any per-arch Packages data at all, unlike
// AdoptFromValkeyOutright/FetchIndex's fast paths, which both do (Valkey: a
// paginated SSCAN plus chunked MGET per arch; a real fetch: an actual
// Packages.gz download). Meant for a caller that only needs the Release's
// own file digests (see avail.QuickFingerprint) to cheaply tell "has
// anything really changed" apart from "definitely hasn't," before ever
// paying for the much more expensive full load a real check would
// otherwise require unconditionally. ok is false if neither the local
// cache nor Valkey (if enabled) has anything cached at all yet.
func (f *Fetcher) ReleaseOnly(ctx context.Context) (rel *apt.Release, ok bool) {
	if f.cache == nil {
		return nil, false
	}
	if cached, ok := f.cache.get(f.cacheKey()); ok && cached.release != nil {
		return cached.release, true
	}
	if f.cache.valkey == nil {
		return nil, false
	}
	meta, ok := f.cache.valkey.getMetaRaw(ctx, f.src.Name, f.src.Suite, f.componentKey())
	if !ok {
		return nil, false
	}
	return meta.Release, true
}

// cachedForComparison returns the best available entry to use as a
// conditional-GET (ETag/If-None-Match) and PDiff comparison basis for this
// fetcher's upstream+suite+component: the local cache if present, otherwise
// -- when Valkey backs the cache -- Valkey's last-published copy regardless
// of freshness (see IndexCache.adoptFromValkeyForComparison). This is what
// lets refreshLayoutGroup evict the local entry once it's done with a cycle
// (see IndexCache.EvictUpstream) without losing conditional-GET/PDiff
// efficiency on the next cycle: the comparison basis comes from Valkey
// instead, at the cost of one extra read when the local cache has nothing.
// Returns ok=false if neither has anything.
func (f *Fetcher) cachedForComparison(ctx context.Context, cacheKey string, archs []string) (*indexCacheEntry, bool) {
	if f.cache == nil {
		return nil, false
	}
	// cached.release == nil means this entry was stored by the Sources side
	// only (see IndexCache.store's merge -- a fresh entry created by
	// AdoptSourcesFromValkeyOutright/FetchSources carries no Index fields at
	// all). Treating that as an Index hit would wrongly skip the Valkey
	// check below and report no comparison basis even though Valkey has one.
	if cached, ok := f.cache.get(cacheKey); ok && cached.release != nil {
		return cached, true
	}
	if f.cache.valkey == nil {
		return nil, false
	}
	return f.cache.adoptFromValkeyForComparison(ctx, f.src.Name, f.src.Suite, f.componentKey(), archs)
}

// fetchVerifiedRelease sends a conditional GET (ETag/Last-Modified) for
// InRelease and returns (verifiedBody, *http.Response, error). The response is
// nil when there was no network request (e.g. served from in-flight cache).
// The caller must check response.StatusCode for 304. cached is the caller's
// already-resolved comparison basis (see cachedForComparison) -- reused here
// rather than re-resolved, so a cache miss costs at most one Valkey round
// trip for the whole call, not one per place that needs it.
func (f *Fetcher) fetchVerifiedRelease(ctx context.Context, cached *indexCacheEntry) ([]byte, *http.Response, error) {
	url := f.distsURL("InRelease")
	var etag, lastMod string
	if cached != nil {
		etag = cached.etag
		lastMod = cached.lastMod
	}

	raw, resp, err := f.getConditional(ctx, url, etag, lastMod)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return nil, resp, nil
	}
	if resp.StatusCode == http.StatusOK {
		body, signerIDs, verr := signing.VerifyClearsigned(raw, f.src.VerifyKeys)
		if verr != nil {
			fps := make([]string, 0, len(f.src.VerifyKeys))
			for _, e := range f.src.VerifyKeys {
				fps = append(fps, hex.EncodeToString(e.PrimaryKey.Fingerprint[:]))
			}
			slog.Error("InRelease signature verification failed, falling back to Release.gpg",
				"upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(),
				"err", verr, "trusted_key_fingerprints", fps, "actual_signer_key_ids", signerIDs)
			return f.fetchDetachedRelease(ctx)
		}
		return body, resp, nil
	}

	if resp.StatusCode != http.StatusNotFound {
		return nil, nil, fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
	}
	// InRelease not found  --  fall back to detached.
	return f.fetchDetachedRelease(ctx)
}

// fetchVerifiedReleaseFull is a non-conditional full fetch, used when a 304
// arrived but we have no cached body (shouldn't happen in normal operation).
func (f *Fetcher) fetchVerifiedReleaseFull(ctx context.Context) ([]byte, *http.Response, error) {
	raw, resp, err := f.getConditional(ctx, f.distsURL("InRelease"), "", "")
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode == http.StatusOK {
		body, signerIDs, verr := signing.VerifyClearsigned(raw, f.src.VerifyKeys)
		if verr != nil {
			fps := make([]string, 0, len(f.src.VerifyKeys))
			for _, e := range f.src.VerifyKeys {
				fps = append(fps, hex.EncodeToString(e.PrimaryKey.Fingerprint[:]))
			}
			slog.Error("InRelease signature verification failed, falling back to Release.gpg",
				"upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(),
				"err", verr, "trusted_key_fingerprints", fps, "actual_signer_key_ids", signerIDs)
			return f.fetchDetachedRelease(ctx)
		}
		return body, resp, nil
	}
	return f.fetchDetachedRelease(ctx)
}

func (f *Fetcher) fetchDetachedRelease(ctx context.Context) ([]byte, *http.Response, error) {
	releaseURL := f.distsURL("Release")
	release, resp, err := f.getConditional(ctx, releaseURL, "", "")
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetch %s: status %d", releaseURL, resp.StatusCode)
	}
	gpgURL := f.distsURL("Release.gpg")
	sig, sigResp, err := f.getConditional(ctx, gpgURL, "", "")
	if err != nil {
		return nil, nil, err
	}
	if sigResp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetch %s: status %d", gpgURL, sigResp.StatusCode)
	}
	signerIDs, err := signing.VerifyDetached(release, sig, f.src.VerifyKeys)
	if err != nil {
		fps := make([]string, 0, len(f.src.VerifyKeys))
		for _, e := range f.src.VerifyKeys {
			fps = append(fps, hex.EncodeToString(e.PrimaryKey.Fingerprint[:]))
		}
		slog.Error("Release.gpg signature verification failed",
			"upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(),
			"err", err, "trusted_key_fingerprints", fps, "actual_signer_key_ids", signerIDs)
		return nil, nil, err
	}
	return release, resp, nil
}

// maxDecompressedIndexBytes caps how much decompressed index data a single
// fetch will materialize. The compressed bytes are hash-verified against
// the signed Release before any of this runs, so exceeding it means the
// upstream really published something this large, not that a stranger
// slipped in a bomb. The largest real-world Packages files run to a few
// hundred megabytes decompressed; a gigabyte is well clear of that and
// still stops a single response from exhausting the process.
const maxDecompressedIndexBytes = 1 << 30

// errIndexTooLarge is returned through the reader when the cap is hit, so
// the parser fails loudly instead of silently working on a truncated
// prefix.
var errIndexTooLarge = errors.New("decompressed index exceeds size limit")

// boundedReader wraps r so that reading past maxDecompressedIndexBytes
// returns errIndexTooLarge rather than EOF. io.LimitReader alone is not
// enough: it reports a clean EOF at the limit, and a deb822 parser handed
// a clean EOF mid-stanza would happily return whatever it had parsed so
// far as if that were the whole index.
func boundedReader(r io.Reader) io.Reader {
	return &sizeBoundedReader{r: r, remaining: maxDecompressedIndexBytes}
}

type sizeBoundedReader struct {
	r         io.Reader
	remaining int64
}

func (b *sizeBoundedReader) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, errIndexTooLarge
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Read at most one byte past the cap. A stream of exactly cap bytes
	// then sees its own EOF on the next call (remaining is 0, the probe
	// read returns nothing), while a stream of cap+1 bytes consumes the
	// probe byte, drives remaining negative, and errors. Checking
	// remaining <= 0 up front, as this once did, refused the EOF probe and
	// mis-reported an exactly-at-cap index as too large.
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return n, errIndexTooLarge
	}
	return n, err
}

// pkgVariant describes one compressed (or plain) Packages file variant.
type pkgVariant struct {
	ext    string
	decomp func([]byte) (io.Reader, error)
}

var pkgVariants = []pkgVariant{
	{"Packages.zst", func(d []byte) (io.Reader, error) {
		// apt.OpenCompressed wraps the decoder in an io.Closer so the
		// caller's closer check below actually fires; the bare
		// *zstd.Decoder is not one, and its worker goroutines leaked
		// on every parse that was abandoned partway.
		return apt.OpenCompressed("Packages.zst", bytes.NewReader(d))
	}},
	{"Packages.gz", func(d []byte) (io.Reader, error) {
		return gzip.NewReader(bytes.NewReader(d))
	}},
	{"Packages.xz", func(d []byte) (io.Reader, error) {
		return xz.NewReader(bytes.NewReader(d))
	}},
	{"Packages.bz2", func(d []byte) (io.Reader, error) {
		return bzip2.NewReader(bytes.NewReader(d)), nil
	}},
	{"Packages", func(d []byte) (io.Reader, error) {
		return bytes.NewReader(d), nil
	}},
}

// fetchPackagesForArch fetches and merges Packages for arch across every
// component in f.src.Component (see model.UpstreamSource.Component -- apt's
// own Components: field has always accepted more than one, e.g. "main
// contrib"). Each is tried independently: fetchPackagesMaybeReuse already
// returns (nil, nil) for a component that simply lists no Packages file for
// this arch at all (nothing to contribute, not an error), so those are
// silently skipped while merged results still come back from whichever
// components do have something -- matching how a real multi-component
// upstream can serve some architectures from only one of its components.
//
// A real fetch error (network failure, not "not listed") on any one
// component fails the whole arch rather than just that component: there is
// no cache-per-component granularity to preserve a partial merge across
// calls, so this makes the same call FetchIndex already makes at the arch
// level (fall back to whatever's cached for the whole arch, or mark it
// incomplete) rather than inventing a new partial-failure state.
//
// The SHA-reuse and PDiff shortcuts inside fetchPackagesMaybeReuse are only
// safe when there is exactly one component: cached.archPkgs[arch] holds the
// *merged* result across every configured component, so comparing it
// against a single component's own SHA and returning it outright would
// silently include other components' packages in a check that only
// verified this one component didn't change. With more than one component,
// those shortcuts are skipped (allowCacheReuse=false); each component's own
// conditional GET (ETag/If-None-Match, see getConditional) still avoids
// re-downloading unchanged content over the wire either way.
func (f *Fetcher) fetchPackagesForArch(ctx context.Context, rel *apt.Release, arch string, cached *indexCacheEntry) ([]apt.RawPkg, error) {
	allowCacheReuse := len(f.src.Component) == 1
	var merged []apt.RawPkg
	for _, component := range f.src.Component {
		paras, err := f.fetchPackagesMaybeReuse(ctx, rel, component, arch, cached, allowCacheReuse)
		if err != nil {
			return nil, err
		}
		merged = append(merged, paras...)
	}
	return merged, nil
}

// fetchPackagesMaybeReuse fetches Packages for component+arch, reusing the
// cached paragraphs when the SHA256 in rel matches what was cached
// previously and allowCacheReuse is true (see fetchPackagesForArch for why
// that's only safe with exactly one component).
func (f *Fetcher) fetchPackagesMaybeReuse(ctx context.Context, rel *apt.Release, component, arch string, cached *indexCacheEntry, allowCacheReuse bool) ([]apt.RawPkg, error) {
	base := fmt.Sprintf("%s/binary-%s/", component, arch)
	byHash := acquireByHash(rel)
	if byHash {
		slog.Debug("upstream supports by-hash index fetching", "upstream", f.src.Name, "arch", arch)
	}

	// Check if the Release hash matches the cached version  --  if so, skip the fetch.
	if allowCacheReuse && cached != nil && cached.release != nil {
		for _, v := range pkgVariants {
			relPath := base + v.ext
			newEntry, inNew := rel.Files[relPath]
			oldEntry, inOld := cached.release.Files[relPath]
			if inNew && inOld && sameDigest(newEntry, oldEntry) {
				if paras, ok := cached.archPkgs[arch]; ok {
					return paras, nil
				}
			}
		}
	}

	// SHA256 changed  -- try PDiff before falling back to a full download.
	if allowCacheReuse && cached != nil && cached.release != nil {
		if cachedSHA256 := cached.release.Files[base+"Packages"].SHA256; cachedSHA256 != "" {
			if updated, ok := f.tryPDiff(ctx, rel, base, arch, cachedSHA256, cached.archPkgs[arch]); ok {
				return updated, nil
			}
		}
	}

	digestFailed := false
	for _, v := range pkgVariants {
		relPath := base + v.ext
		entry, ok := rel.Files[relPath]
		if !ok {
			continue
		}
		data, resp, err := f.getConditional(ctx, f.indexURL(relPath, entry.Hashes(), byHash), "", "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNotFound && byHash {
			// by-hash not served for this variant; fall back to conventional path.
			data, resp, err = f.getConditional(ctx, f.distsURL(relPath), "", "")
			if err != nil {
				return nil, err
			}
		}
		if resp.StatusCode == http.StatusNotFound {
			slog.Warn("Packages variant not found, trying next", "url", f.distsURL(relPath), "arch", arch)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			slog.Warn("Packages variant bad status, trying next", "url", f.distsURL(relPath), "status", resp.StatusCode, "arch", arch)
			continue
		}
		if err := entry.Hashes().Verify(data); err != nil {
			slog.Warn("Packages variant hash mismatch, trying next", "url", f.distsURL(relPath), "err", err, "arch", arch)
			digestFailed = true
			continue
		}
		r, err := v.decomp(data)
		if err != nil {
			slog.Warn("Packages variant decompress failed, trying next", "url", f.distsURL(relPath), "err", err, "arch", arch)
			continue
		}
		if rc, ok := r.(io.Closer); ok {
			defer rc.Close()
		}
		return apt.ParsePackageRaws(boundedReader(r))
	}

	if digestFailed {
		return nil, fmt.Errorf("%w: no usable Packages variant under %s", ErrDigestMismatch, f.distsURL(base))
	}
	return nil, nil
}

// tryPDiff attempts to update cachedPkgs using PDiff patches from upstream.
// Returns (updatedPkgs, true) on success, (nil, false) if PDiff is unavailable
// or the patch chain cannot be applied (caller should fall back to full fetch).
func (f *Fetcher) tryPDiff(ctx context.Context, rel *apt.Release, base, arch, cachedSHA256 string, cachedPkgs []apt.RawPkg) ([]apt.RawPkg, bool) {
	diffRelPath := base + "Packages.diff/Index"
	relEntry, ok := rel.Files[diffRelPath]
	if !ok {
		return nil, false
	}

	data, resp, err := f.getConditional(ctx, f.distsURL(diffRelPath), "", "")
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, false
	}
	if err := relEntry.Hashes().Verify(data); err != nil {
		slog.Warn("pdiff: index digest mismatch", "upstream", f.src.Name, "arch", arch, "err", err)
		return nil, false
	}

	idx, err := apt.ParsePDiffIndex(bytes.NewReader(data))
	if err != nil {
		slog.Warn("pdiff: parse index failed", "upstream", f.src.Name, "arch", arch, "err", err)
		return nil, false
	}

	chain := idx.PatchChain(cachedSHA256)
	if chain == nil {
		return nil, false // cached version not in history; need full fetch
	}
	if len(chain) == 0 {
		return cachedPkgs, true // already current
	}

	pkgs := make([]apt.RawPkg, len(cachedPkgs))
	copy(pkgs, cachedPkgs)

	for _, name := range chain {
		patchRelPath := base + "Packages.diff/" + name + ".gz"
		pdata, presp, perr := f.getConditional(ctx, f.distsURL(patchRelPath), "", "")
		if perr != nil || presp.StatusCode != http.StatusOK {
			slog.Warn("pdiff: fetch patch failed", "upstream", f.src.Name, "name", name)
			return nil, false
		}
		entry, ok := rel.Files[patchRelPath]
		if !ok {
			slog.Warn("pdiff: patch not listed in Release", "upstream", f.src.Name, "name", name)
			return nil, false
		}
		if err := entry.Hashes().Verify(pdata); err != nil {
			slog.Warn("pdiff: patch digest mismatch", "name", name, "err", err)
			return nil, false
		}
		gr, gerr := gzip.NewReader(bytes.NewReader(pdata))
		if gerr != nil {
			return nil, false
		}
		decompressed, derr := io.ReadAll(boundedReader(gr))
		gr.Close()
		if derr != nil {
			return nil, false
		}
		pkgs, err = apt.ApplyEdPatch(pkgs, decompressed)
		if err != nil {
			slog.Warn("pdiff: apply failed", "upstream", f.src.Name, "name", name, "err", err)
			return nil, false
		}
	}

	// Verify the final result matches the expected SHA256 from the PDiff Index.
	// This catches bugs in patch application, wrong patch sequences, or any
	// other corruption that slipped past per-patch verification.
	if err := verifyDigest(apt.SerializeRawPkgs(pkgs), idx.CurrentSHA256); err != nil {
		slog.Warn("pdiff: final Packages SHA256 mismatch after applying patches  -- falling back to full fetch",
			"upstream", f.src.Name, "arch", arch, "err", err)
		return nil, false
	}

	slog.Debug("pdiff: updated Packages index incrementally", "upstream", f.src.Name, "arch", arch, "patches", len(chain))
	return pkgs, true
}

var srcVariants = []pkgVariant{
	{"Sources.zst", func(d []byte) (io.Reader, error) {
		return apt.OpenCompressed("Sources.zst", bytes.NewReader(d))
	}},
	{"Sources.gz", func(d []byte) (io.Reader, error) {
		return gzip.NewReader(bytes.NewReader(d))
	}},
	{"Sources.xz", func(d []byte) (io.Reader, error) {
		return xz.NewReader(bytes.NewReader(d))
	}},
	{"Sources.bz2", func(d []byte) (io.Reader, error) {
		return bzip2.NewReader(bytes.NewReader(d)), nil
	}},
	{"Sources", func(d []byte) (io.Reader, error) {
		return bytes.NewReader(d), nil
	}},
}

// tryPDiffSrc attempts to update cachedSrcs using PDiff patches from upstream.
// Returns (updatedSrcs, true) on success, (nil, false) if PDiff is unavailable
// or the patch chain cannot be applied (caller should fall back to full fetch).
func (f *Fetcher) tryPDiffSrc(ctx context.Context, rel *apt.Release, base, cachedSHA256 string, cachedSrcs []apt.RawSrc) ([]apt.RawSrc, bool) {
	diffRelPath := base + "Sources.diff/Index"
	relEntry, ok := rel.Files[diffRelPath]
	if !ok {
		return nil, false
	}

	data, resp, err := f.getConditional(ctx, f.distsURL(diffRelPath), "", "")
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, false
	}
	if err := relEntry.Hashes().Verify(data); err != nil {
		slog.Warn("pdiff: sources index digest mismatch", "upstream", f.src.Name, "component", f.componentKey(), "err", err)
		return nil, false
	}

	idx, err := apt.ParsePDiffIndex(bytes.NewReader(data))
	if err != nil {
		slog.Warn("pdiff: parse sources index failed", "upstream", f.src.Name, "component", f.componentKey(), "err", err)
		return nil, false
	}

	chain := idx.PatchChain(cachedSHA256)
	if chain == nil {
		return nil, false // cached version not in history; need full fetch
	}
	if len(chain) == 0 {
		return cachedSrcs, true // already current
	}

	srcs := make([]apt.RawSrc, len(cachedSrcs))
	copy(srcs, cachedSrcs)

	for _, name := range chain {
		patchRelPath := base + "Sources.diff/" + name + ".gz"
		pdata, presp, perr := f.getConditional(ctx, f.distsURL(patchRelPath), "", "")
		if perr != nil || presp.StatusCode != http.StatusOK {
			slog.Warn("pdiff: fetch sources patch failed", "upstream", f.src.Name, "component", f.componentKey(), "name", name)
			return nil, false
		}
		entry, ok := rel.Files[patchRelPath]
		if !ok {
			slog.Warn("pdiff: sources patch not listed in Release", "upstream", f.src.Name, "component", f.componentKey(), "name", name)
			return nil, false
		}
		if err := entry.Hashes().Verify(pdata); err != nil {
			slog.Warn("pdiff: sources patch digest mismatch", "upstream", f.src.Name, "component", f.componentKey(), "name", name, "err", err)
			return nil, false
		}
		gr, gerr := gzip.NewReader(bytes.NewReader(pdata))
		if gerr != nil {
			return nil, false
		}
		decompressed, derr := io.ReadAll(boundedReader(gr))
		gr.Close()
		if derr != nil {
			return nil, false
		}
		srcs, err = apt.ApplyEdPatchSrc(srcs, decompressed)
		if err != nil {
			slog.Warn("pdiff: apply sources patch failed", "upstream", f.src.Name, "component", f.componentKey(), "name", name, "err", err)
			return nil, false
		}
	}

	// Verify final result matches expected SHA256 from the PDiff Index.
	if err := verifyDigest(apt.SerializeRawSrcs(srcs), idx.CurrentSHA256); err != nil {
		slog.Warn("pdiff: final Sources SHA256 mismatch after applying patches  -- falling back to full fetch",
			"upstream", f.src.Name, "component", f.componentKey(), "err", err)
		return nil, false
	}

	slog.Debug("pdiff: updated Sources index incrementally", "upstream", f.src.Name, "component", f.componentKey(), "patches", len(chain))
	return srcs, true
}

// srcsCachedForComparison is FetchSources' counterpart to
// cachedForComparison: the local cache if present, otherwise (when Valkey
// backs the cache) Valkey's last-published release+srcs regardless of
// freshness. See cachedForComparison's doc comment for why this exists.
func (f *Fetcher) srcsCachedForComparison(ctx context.Context, cacheKey string) (*indexCacheEntry, bool) {
	if f.cache == nil {
		return nil, false
	}
	// cached.srcsRelease == nil means this entry was stored by the Index
	// side only (see IndexCache.store's merge -- a fresh entry created by
	// AdoptFromValkeyOutright/FetchIndex carries no Sources fields at all,
	// since avail.Build always fetches every upstream's Index before it
	// starts any Sources fetch, so the Index side's store() always runs
	// first on a cold process). Treating that as a Sources hit would wrongly
	// skip the Valkey check below and report no comparison basis every
	// single time, even though Valkey has one. srcsRelease (not srcs) is
	// the right signal: it's set whenever the Sources side has actually
	// resolved this upstream, including a confirmed-empty result (a
	// component with no Sources index at all -- see releaseListsSources),
	// which leaves srcs nil but is still a fully resolved answer worth
	// trusting locally rather than re-checking Valkey every time.
	if cached, ok := f.cache.get(cacheKey); ok && cached.srcsRelease != nil {
		return cached, true
	}
	if f.cache.valkey == nil {
		return nil, false
	}
	return f.cache.adoptSrcsFromValkeyForComparison(ctx, f.src.Name, f.src.Suite, f.componentKey(), f.src.Component)
}

// FetchSources downloads and parses the upstream Sources index for the configured
// component. Returns nil, nil when no Sources index is listed in the Release.
// Source packages the upstream's filter rejects are dropped from the result.
func (f *Fetcher) FetchSources(ctx context.Context) ([]apt.RawSrc, error) {
	srcs, _, err := f.FetchSourcesStale(ctx)
	return srcs, err
}

// FetchSourcesStale is FetchSources plus whether srcs is not the upstream's
// current Sources. stale is true for a cached list served after the
// InRelease fetch or the Sources download failed, and for a list missing a
// component whose listed Sources could not be used.
func (f *Fetcher) FetchSourcesStale(ctx context.Context) (srcs []apt.RawSrc, stale bool, err error) {
	srcs, stale, err = f.fetchSources(ctx)
	if err != nil {
		return nil, false, err
	}
	return filterSources(srcs, f.src.Filter), stale, nil
}

func (f *Fetcher) fetchSources(ctx context.Context) ([]apt.RawSrc, bool, error) {
	cacheKey := f.cacheKey()

	// Shared-cache fast path: another replica may have already refreshed
	// Valkey's Sources data more recently than our local copy. Adopt it and
	// skip the network entirely, mirroring FetchIndex's fast path.
	if f.cache != nil && f.cache.valkey != nil {
		if srcs, ok := f.cache.adoptSrcsFromValkey(ctx, cacheKey, f.src.Name, f.src.Suite, f.componentKey(), f.src.Component); ok {
			slog.Debug("upstream Sources adopted from valkey (FetchSources fast path)", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey())
			return srcs, false, nil
		}
	}

	// Resolve the comparison basis once and reuse it below (lock-contention
	// fallback, fetchVerifiedRelease's etag/lastMod, and the SHA256-reuse/
	// PDiff logic) -- see FetchIndex's own cachedEntry resolution for why
	// this must happen exactly once, not once per call site.
	cachedEntry, _ := f.srcsCachedForComparison(ctx, cacheKey)

	// Nothing fresh anywhere. When Valkey coordination is enabled, only one
	// replica should hit the network for this upstream at a time.
	if f.cache != nil && f.cache.valkey != nil {
		acquired, stopLock, err := f.cache.acquireFetchLock(ctx, f.src.Name, f.src.Suite, f.componentKey())
		if err != nil {
			slog.Warn("valkey fetch lock unavailable, fetching directly", "upstream", f.src.Name, "err", err)
		} else if !acquired {
			// Another replica is already fetching -- serve local stale srcs
			// if we have any rather than duplicate the request.
			if current, ok := f.ReleaseOnly(ctx); ok && cachedEntry != nil && cachedEntry.srcs != nil && sourcesUnchanged(cachedEntry.srcsRelease, current, f.src.Component) {
				slog.Debug("upstream Sources: another replica is fetching, serving stale comparison basis", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey())
				return cachedEntry.srcs, false, nil
			}
		} else {
			defer stopLock()
		}
	}

	// Bound this attempt (InRelease plus, below, the Sources file itself) when
	// we already have srcs to fall back to AND a real client is synchronously
	// waiting on it -- see fastFallbackTimeout.
	haveSrcsFallback := cachedEntry != nil && cachedEntry.srcs != nil
	fetchCtx, cancel := withFallbackTimeout(ctx, haveSrcsFallback && clientIsWaiting(ctx))
	defer cancel()

	slog.Debug("upstream Sources: performing real network fetch", "upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(), "have_srcs_fallback", haveSrcsFallback)
	releaseBody, resp, err := f.fetchVerifiedRelease(fetchCtx, cachedEntry)
	if err != nil {
		// All retries exhausted  --  serve stale cached data rather than failing
		// hard, mirroring FetchIndex's own fallback. Without this, a slow/down
		// upstream mirror would discard a perfectly usable (if slightly stale)
		// Valkey- or locally-cached copy just because the InRelease
		// conditional-GET itself timed out, even though nothing about that
		// copy's own content is actually in question.
		if haveSrcsFallback {
			return cachedEntry.srcs, true, nil
		}
		return nil, false, err
	}

	var rel *apt.Release
	if resp != nil && resp.StatusCode == http.StatusNotModified {
		if cachedEntry != nil && cachedEntry.release != nil {
			rel = cachedEntry.release
		} else if releaseBody, _, err = f.fetchVerifiedReleaseFull(fetchCtx); err != nil {
			return nil, false, err
		}
	}
	if rel == nil && releaseBody != nil {
		rel, err = apt.ParseRelease(bytes.NewReader(releaseBody))
		if err != nil {
			return nil, false, fmt.Errorf("parse Release for sources: %w", err)
		}
	}
	if rel == nil {
		return nil, false, nil
	}

	if cachedEntry != nil && cachedEntry.srcs != nil && sourcesUnchanged(cachedEntry.srcsRelease, rel, f.src.Component) {
		return cachedEntry.srcs, false, nil
	}

	// PDiff patches one component's Sources, and cachedEntry.srcs holds the
	// merged result across every configured component (see
	// fetchSourcesForComponents), so it only applies to a single component.
	if len(f.src.Component) == 1 && cachedEntry != nil && cachedEntry.srcsRelease != nil && cachedEntry.srcs != nil {
		base := f.src.Component[0] + "/source/"
		// SHA256 changed  -- try PDiff.
		if cachedSHA256 := cachedEntry.srcsRelease.Files[base+"Sources"].SHA256; cachedSHA256 != "" {
			if updated, ok := f.tryPDiffSrc(ctx, rel, base, cachedSHA256, cachedEntry.srcs); ok {
				if f.cache != nil {
					f.cache.updateSrcs(cacheKey, rel, updated)
					if f.cache.valkey != nil {
						f.cache.publishSrcsToValkey(ctx, f.src.Name, f.src.Suite, f.componentKey(), rel, updated)
					}
				}
				return updated, false, nil
			}
		}
	}

	srcs, complete, err := f.fetchSourcesForComponents(fetchCtx, rel)
	if err != nil {
		// Network/transport failure downloading the Sources file itself (as
		// opposed to a missing/bad-status variant, which fetchSourcesFile
		// already handles by trying the next one) -- serve stale cached data
		// rather than failing hard, mirroring FetchIndex's per-arch stale
		// fallback in its own caller of fetchPackagesMaybeReuse. Without this,
		// a slow/down upstream mirror would drop Sources for this upstream
		// entirely from a live rebuild, even with a perfectly usable (if
		// slightly stale) copy already in hand from cachedForComparison above.
		if haveSrcsFallback {
			slog.Warn("fetch failed, serving stale sources",
				"upstream", f.src.Name, "suite", f.src.Suite, "component", f.componentKey(), "err", err)
			return cachedEntry.srcs, true, nil
		}
		return nil, false, err
	}
	if complete && srcs != nil && f.cache != nil {
		f.cache.updateSrcs(cacheKey, rel, srcs)
		if f.cache.valkey != nil {
			f.cache.publishSrcsToValkey(ctx, f.src.Name, f.src.Suite, f.componentKey(), rel, srcs)
		}
	}
	return srcs, !complete, nil
}

// fetchSourcesForComponents fetches and merges the Sources file across every
// component in f.src.Component (see model.UpstreamSource.Component -- apt's
// own Components: field has always accepted more than one). Each is tried
// independently: fetchSourcesFile already returns (nil, nil) for a component
// that lists no Sources variant at all (nothing to contribute, not an
// error), so those are silently skipped while merged entries still come
// back from whichever components do have one. A component that lists
// Sources none of which could be used is skipped too, but complete is then
// false, so the merged result is not cached as the upstream's list. A real
// fetch error on any one component fails the whole call, the same tradeoff
// fetchPackagesForArch makes for Packages.
func (f *Fetcher) fetchSourcesForComponents(ctx context.Context, rel *apt.Release) (merged []apt.RawSrc, complete bool, err error) {
	complete = true
	for _, component := range f.src.Component {
		base := component + "/source/"
		srcs, err := f.fetchSourcesFile(ctx, rel, base)
		if errors.Is(err, errNoUsableSources) {
			complete = false
			continue
		}
		if err != nil {
			return nil, false, err
		}
		merged = append(merged, srcs...)
	}
	return merged, complete, nil
}

// errNoUsableSources is fetchSourcesFile's error for a component whose
// Release lists Sources variants none of which could be used.
var errNoUsableSources = errors.New("no listed Sources variant could be used")

// fetchSourcesFile downloads and parses the Sources file for one component,
// trying compressed variants in the same order as srcVariants before giving
// up. Returns (nil, nil) if the Release lists no Sources variant for the
// component, and errNoUsableSources if it lists one but none could be used.
func (f *Fetcher) fetchSourcesFile(ctx context.Context, rel *apt.Release, base string) ([]apt.RawSrc, error) {
	byHash := acquireByHash(rel)
	listed := false
	for _, v := range srcVariants {
		relPath := base + v.ext
		entry, ok := rel.Files[relPath]
		if !ok {
			continue
		}
		listed = true
		data, resp, err := f.getConditional(ctx, f.indexURL(relPath, entry.Hashes(), byHash), "", "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNotFound && byHash {
			data, resp, err = f.getConditional(ctx, f.distsURL(relPath), "", "")
			if err != nil {
				return nil, err
			}
		}
		if resp.StatusCode == http.StatusNotFound {
			slog.Warn("Sources variant not found, trying next", "url", f.distsURL(relPath))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			slog.Warn("Sources variant bad status, trying next", "url", f.distsURL(relPath), "status", resp.StatusCode)
			continue
		}
		if err := entry.Hashes().Verify(data); err != nil {
			slog.Warn("Sources variant hash mismatch, trying next", "url", f.distsURL(relPath), "err", err)
			continue
		}
		r, err := v.decomp(data)
		if err != nil {
			slog.Warn("Sources variant decompress failed, trying next", "url", f.distsURL(relPath), "err", err)
			continue
		}
		if rc, ok := r.(io.Closer); ok {
			defer rc.Close()
		}
		return apt.ParseSourceRaws(boundedReader(r))
	}
	if listed {
		return nil, errNoUsableSources
	}
	return nil, nil
}

// FetchDebStream issues a GET for filename and returns the raw response body
// stream without reading it into memory, for callers that want to tee it
// directly into storage (and, when a live client request is waiting on it,
// the client's own response) as bytes arrive rather than buffering the whole
// file first. The caller must Close the returned body. Digest verification
// isn't done here -- it can only be done against the fully-streamed content,
// so it's the caller's responsibility (see ingest.digestVerifyingReader).
func (f *Fetcher) FetchDebStream(ctx context.Context, filename string) (io.ReadCloser, error) {
	rel, err := upstreamRelPath(filename)
	if err != nil {
		return nil, err
	}
	req, err := f.newRequest(ctx, f.base()+"/"+rel)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download %s: status %d", filename, resp.StatusCode)
	}
	return resp.Body, nil
}

// upstreamRelPath validates a path taken from an upstream index before it
// is joined onto the configured base URL. The index is signed, so a bad
// value here means a compromised or broken upstream rather than a hostile
// client, but the URL is still built from it: "?" or "#" would turn the
// rest of the path into a query or fragment, and ".." would walk out of
// the mirror's dists tree. Rejecting those keeps the request shaped like
// the mirror layout the signature vouched for.
func upstreamRelPath(p string) (string, error) {
	if strings.ContainsAny(p, "?#") {
		return "", fmt.Errorf("upstream path %q: contains query or fragment delimiter", p)
	}
	clean, err := storage.CleanRelPath(p)
	if err != nil {
		return "", fmt.Errorf("upstream path: %w", err)
	}
	if clean == "" {
		return "", fmt.Errorf("upstream path %q: empty after cleaning", p)
	}
	return clean, nil
}

// FetchSourceFileStream is FetchDebStream's source-file counterpart: issues
// a GET for directory/filename and returns the raw response body stream
// without reading it into memory. directory is the upstream's Directory:
// field (e.g. "pool/main/a/apt"); filename is the bare filename (e.g.
// "apt_2.6.1.dsc"). The caller must Close the returned body; digest
// verification is the caller's responsibility (see ingest.digestVerifyingReader).
func (f *Fetcher) FetchSourceFileStream(ctx context.Context, directory, filename string) (io.ReadCloser, error) {
	rel, err := upstreamRelPath(strings.TrimLeft(directory, "/") + "/" + filename)
	if err != nil {
		return nil, err
	}
	req, err := f.newRequest(ctx, f.base()+"/"+rel)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download source %s: status %d", filename, resp.StatusCode)
	}
	return resp.Body, nil
}

// newRequest builds a GET for url carrying everything the transport needs
// to know about this upstream: the forced IP family (see withNetwork), the
// S3 connection settings for an s3:// URL (see withS3), and Basic Auth
// credentials, which the S3 transport reads back as the access key pair.
func (f *Fetcher) newRequest(ctx context.Context, url string) (*http.Request, error) {
	if f.src.Network != "" {
		ctx = withNetwork(ctx, f.src.Network)
	}
	if strings.HasPrefix(url, "s3://") {
		ctx = withS3(ctx, f.src.S3)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if f.src.Username != "" {
		req.SetBasicAuth(f.src.Username, f.src.Password)
	}
	return req, nil
}

// getConditional issues a GET with optional ETag/Last-Modified validators.
// On 304 the body is empty. The response is always non-nil on nil error.
func (f *Fetcher) getConditional(ctx context.Context, url, etag, lastMod string) ([]byte, *http.Response, error) {
	req, err := f.newRequest(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, resp, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, resp, nil
	}
	// Bounded before any digest or signature check can run on it: every
	// caller verifies these bytes afterwards, so a truncated read fails
	// that check rather than being used, and the bound only has to stop
	// the allocation. The largest real index bodies are tens of MB.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRawIndexBytes+1))
	if err != nil {
		return nil, resp, err
	}
	if int64(len(data)) > maxRawIndexBytes {
		return nil, resp, fmt.Errorf("%s: response exceeds %d byte limit", url, maxRawIndexBytes)
	}
	return data, resp, nil
}

// maxRawIndexBytes caps one fetched index or Release body as received,
// before decompression (which boundedReader bounds separately).
const maxRawIndexBytes = 256 << 20

// ErrDigestMismatch is returned when a fetched file's digest does not match
// the strongest value the Release file lists for it. It typically indicates
// the mirror is mid-sync and the Packages file has not yet been pushed after
// InRelease.
var ErrDigestMismatch = apt.ErrDigestMismatch

func verifyDigest(data []byte, expected string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, expected) {
		return fmt.Errorf("%w: got %s want %s", ErrDigestMismatch, got, expected)
	}
	return nil
}
