package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/klauspost/compress/gzip"
	"github.com/valkey-io/valkey-go"

	"github.com/debproxy/debproxy/internal/avail"
	"github.com/debproxy/debproxy/internal/config"
	"github.com/debproxy/debproxy/internal/model"
	"github.com/debproxy/debproxy/internal/signing"
	"github.com/debproxy/debproxy/internal/testsupport"
	"github.com/debproxy/debproxy/internal/upstream"
	"github.com/debproxy/debproxy/internal/valkeycache"
)

// testSigningKey generates an in-memory OpenPGP key pair for signing a fake
// upstream's InRelease, mirroring internal/avail's own testKey helper (not
// importable directly -- test files aren't part of either package's
// importable API).
func testSigningKey(t *testing.T) (*signing.Key, openpgp.EntityList) {
	t.Helper()
	dir := t.TempDir()
	privPath := filepath.Join(dir, "test.asc")

	entity, err := openpgp.NewEntity("test", "", "test@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(privPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w, err := armor.Encode(f, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.SerializePrivate(w, nil); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	_ = f.Close()

	key, err := signing.Load(privPath)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := key.PublicKeyring()
	if err != nil {
		t.Fatal(err)
	}
	return key, keyring
}

// buildRebuildLiveTestUpstream serves a minimal signed repo (one package,
// "hello" 1.0) for suite "trixie", component "main", arch "amd64", and
// counts every request it receives.
func buildRebuildLiveTestUpstream(t *testing.T, key *signing.Key) (srvURL string, calls *atomic.Int32) {
	t.Helper()
	calls = &atomic.Int32{}

	packagesContent := []byte("Package: hello\nVersion: 1.0\nArchitecture: amd64\n")
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(packagesContent); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	gzSum := sha256.Sum256(gzBuf.Bytes())

	releaseBytes := []byte(fmt.Sprintf(
		"Origin: Test\nCodename: trixie\nSuite: trixie\nComponents: main\nArchitectures: amd64\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n",
		hex.EncodeToString(gzSum[:]), gzBuf.Len(),
	))
	inRelease, err := key.SignInline(releaseBytes)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/dists/trixie/InRelease", func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(inRelease)
	})
	mux.HandleFunc("/dists/trixie/main/binary-amd64/Packages.gz", func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBuf.Bytes())
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, calls
}

// TestRebuildLiveSkipsExpensiveWorkWhenUpstreamUnchanged is the direct
// regression test for the "why does it redo everything anyway" fix:
// rebuildLive must not call avail.Build (let alone generateLiveFiles) at
// all on a cycle where every upstream's Release file digests are identical
// to what produced the entry already cached -- checked here via the
// upstream's own request counter, which must not move at all on the second
// call, not even for a lightweight conditional-GET-style re-check.
func TestRebuildLiveSkipsExpensiveWorkWhenUpstreamUnchanged(t *testing.T) {
	key, keyring := testSigningKey(t)
	srvURL, calls := buildRebuildLiveTestUpstream(t, key)

	cfg := &config.Config{
		ResolvedLayouts: []model.Layout{{
			OS: "debian", Codename: "trixie", Component: "main", Archs: []string{"amd64"},
			Upstreams: []model.UpstreamSource{{
				Name: "test-upstream", URL: srvURL, Suite: "trixie", Component: []string{"main"},
				Archs: []string{"amd64"}, VerifyKeys: keyring,
			}},
		}},
	}
	s := New(cfg, nil, nil, nil, http.DefaultClient, upstream.NewIndexCache(), nil, nil)

	cacheKey := "debian/trixie"
	wait1 := make(chan struct{})
	s.liveBuilding[cacheKey] = wait1
	s.rebuildLive("debian", "trixie", cacheKey, wait1)

	s.mu.Lock()
	first, ok := s.liveCache[cacheKey]
	s.mu.Unlock()
	if !ok {
		t.Fatal("expected an entry after the first rebuildLive call")
	}
	if first.fingerprint == "" {
		t.Fatal("expected the first build to record a non-empty fingerprint")
	}
	callsAfterFirst := calls.Load()
	if callsAfterFirst == 0 {
		t.Fatal("expected the first rebuildLive call to have made at least one real request")
	}
	firstBuilt := first.built

	wait2 := make(chan struct{})
	s.liveBuilding[cacheKey] = wait2
	s.rebuildLive("debian", "trixie", cacheKey, wait2)

	if calls.Load() != callsAfterFirst {
		t.Fatalf("second rebuildLive call made %d additional upstream request(s), want 0 -- it should never have called avail.Build at all", calls.Load()-callsAfterFirst)
	}

	s.mu.Lock()
	second, ok := s.liveCache[cacheKey]
	_, stillBuilding := s.liveBuilding[cacheKey]
	s.mu.Unlock()
	if !ok {
		t.Fatal("expected an entry to still be present after the second rebuildLive call")
	}
	if stillBuilding {
		t.Fatal("expected liveBuilding to be cleared on the unchanged fast path")
	}
	if second.fingerprint != first.fingerprint {
		t.Fatal("fingerprint changed even though the upstream never did")
	}
	if !second.built.After(firstBuilt) {
		t.Fatal("expected the second call to still record a later built time, even though it skipped rebuilding")
	}
}

// TestRebuildLiveKeepsExistingEntryOnUpstreamFetchFailure is the direct
// regression test for avail.Available.HasFetchFailure: when the configured
// upstream is entirely unreachable (not a partial per-arch hiccup -- the
// whole fetch fails, with nothing cached locally yet for this fresh
// IndexCache, so QuickFingerprint's fast path can't apply either) and a
// good entry is already cached, rebuildLive must keep serving that good
// entry (with a freshly extended expiry) rather than swap in whatever
// avail.Build produced -- which, with the only upstream unreachable, would
// have no packages in it at all.
func TestRebuildLiveKeepsExistingEntryOnUpstreamFetchFailure(t *testing.T) {
	cfg := &config.Config{
		// A real refresh interval, so the expiry extension below is the
		// one a configured deployment actually gets rather than the
		// no-timer zero value refresh: "" resolves to.
		Schedule: config.ScheduleConfig{Refresh: "6h"},
		ResolvedLayouts: []model.Layout{{
			OS: "debian", Codename: "trixie", Component: "main", Archs: []string{"amd64"},
			Upstreams: []model.UpstreamSource{{
				// Nothing listens here -- guaranteed connection failure.
				Name: "test-upstream", URL: "http://127.0.0.1:1", Suite: "trixie", Component: []string{"main"},
				Archs: []string{"amd64"},
			}},
		}},
	}
	s := New(cfg, nil, nil, nil, http.DefaultClient, upstream.NewIndexCache(), nil, nil)

	cacheKey := "debian/trixie"
	goodEntry := &liveEntry{
		files:       map[string][]byte{"dists/trixie/main/binary-amd64/Packages": []byte("Package: hello\nVersion: 1.0\n")},
		hashes:      map[string]string{"dists/trixie/main/binary-amd64/Packages": "deadbeef"},
		built:       time.Now().Add(-time.Hour),
		expiry:      time.Now().Add(-time.Minute), // stale, deliberately -- this is what triggers a rebuild attempt
		fingerprint: "arbitrary-fingerprint-that-nothing-will-match",
	}
	s.liveCache[cacheKey] = goodEntry

	wait := make(chan struct{})
	s.liveBuilding[cacheKey] = wait
	s.rebuildLive("debian", "trixie", cacheKey, wait)

	s.mu.Lock()
	after, ok := s.liveCache[cacheKey]
	_, stillBuilding := s.liveBuilding[cacheKey]
	s.mu.Unlock()

	if !ok {
		t.Fatal("expected an entry to still be present")
	}
	if stillBuilding {
		t.Fatal("expected liveBuilding to be cleared")
	}
	if string(after.files["dists/trixie/main/binary-amd64/Packages"]) != "Package: hello\nVersion: 1.0\n" {
		t.Fatal("expected the previous good entry's files to still be served, not replaced by an incomplete build")
	}
	if !after.built.After(goodEntry.built) {
		t.Fatal("expected built to still be refreshed even though the content was kept")
	}
	if !after.expiry.After(time.Now()) {
		t.Fatal("expected expiry to be extended into the future, not left in the past")
	}
	if after.stale(time.Now()) {
		t.Fatal("expected the kept entry to read as fresh, so the very next request doesn't immediately retrigger the rebuild that just failed")
	}
}

// buildBreakableRebuildLiveTestUpstream serves buildRebuildLiveTestUpstream's
// repo through a front that answers every request with 503 while down is
// set, counting those requests in calls too.
func buildBreakableRebuildLiveTestUpstream(t *testing.T, key *signing.Key) (srvURL string, calls *atomic.Int32, down *atomic.Bool) {
	t.Helper()
	backendURL, calls := buildRebuildLiveTestUpstream(t, key)
	down = &atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		resp, err := http.Get(backendURL + r.URL.Path)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv.URL, calls, down
}

// newStaleFallbackTestServer returns a Server whose one layout,
// debian/trixie, is fed by a buildBreakableRebuildLiveTestUpstream, and
// which serves each new generation as soon as it is built.
func newStaleFallbackTestServer(t *testing.T) (s *Server, calls *atomic.Int32, down *atomic.Bool) {
	t.Helper()
	origDelay := liveSwitchoverDelay
	liveSwitchoverDelay = 0
	t.Cleanup(func() { liveSwitchoverDelay = origDelay })
	key, keyring := testSigningKey(t)
	srvURL, calls, down := buildBreakableRebuildLiveTestUpstream(t, key)
	cfg := &config.Config{
		ResolvedLayouts: []model.Layout{{
			OS: "debian", Codename: "trixie", Component: "main", Archs: []string{"amd64"},
			Upstreams: []model.UpstreamSource{{
				Name: "test-upstream", URL: srvURL, Suite: "trixie", Component: []string{"main"},
				Archs: []string{"amd64"}, VerifyKeys: keyring,
			}},
		}},
	}
	return New(cfg, nil, nil, nil, http.DefaultClient, upstream.NewIndexCache(), nil, nil), calls, down
}

// rebuildLiveOnce runs one debian/trixie rebuildLive the way getLive starts
// it and returns the number of upstream requests it made.
func rebuildLiveOnce(s *Server, calls *atomic.Int32) int32 {
	cacheKey := "debian/trixie"
	before := calls.Load()
	wait := make(chan struct{})
	s.mu.Lock()
	s.liveBuilding[cacheKey] = wait
	s.mu.Unlock()
	s.rebuildLive("debian", "trixie", cacheKey, wait)
	return calls.Load() - before
}

// A rebuild whose build served a cached fallback records no fingerprint, so
// the next rebuild builds again instead of extending the stale entry. A
// clean rebuild records one, and the next rebuild skips the build.
func TestRebuildLiveRecordsNoFingerprintForStaleFallback(t *testing.T) {
	s, calls, down := newStaleFallbackTestServer(t)
	cacheKey := "debian/trixie"
	entry := func() *liveEntry {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.liveCache[cacheKey]
	}

	rebuildLiveOnce(s, calls)
	clean := entry()
	if clean == nil || clean.fingerprint == "" {
		t.Fatal("clean build recorded no fingerprint")
	}
	if n := rebuildLiveOnce(s, calls); n != 0 {
		t.Fatalf("rebuild after a clean build made %d upstream requests, want 0: it should extend the entry without building", n)
	}

	// The entry was built before the upstream moved, and the upstream is
	// down when the rebuild runs.
	moved := *clean
	moved.fingerprint = "built-before-the-upstream-moved"
	s.mu.Lock()
	s.liveCache[cacheKey] = &moved
	s.mu.Unlock()
	down.Store(true)
	if n := rebuildLiveOnce(s, calls); n == 0 {
		t.Fatal("rebuild of an entry built before the upstream moved made no upstream request")
	}
	stale := entry()
	if stale == &moved || stale.av == nil || !stale.av.HasStaleFallback {
		t.Fatal("rebuild did not publish a build from the cached fallback")
	}
	if stale.fingerprint != "" {
		t.Fatalf("build from a cached fallback recorded fingerprint %q, want none", stale.fingerprint)
	}
	if n := rebuildLiveOnce(s, calls); n == 0 {
		t.Fatal("rebuild after a build from a cached fallback made no upstream request: it extended the stale entry instead of building")
	}
}

// The same for the first build after a start, which getLive runs in front
// of the request: from a cached fallback it records no fingerprint and the
// next rebuild builds; clean, it records one and the next rebuild skips the
// build.
func TestLiveColdStartRecordsNoFingerprintForStaleFallback(t *testing.T) {
	for _, upstreamDown := range []bool{false, true} {
		t.Run(fmt.Sprintf("upstream down %v", upstreamDown), func(t *testing.T) {
			s, calls, down := newStaleFallbackTestServer(t)
			ctx := context.Background()
			// The periodic refresher fetched the upstream before the
			// first request.
			if av := avail.Build(ctx, s.cfg, s.client, s.indexCache, "debian", "trixie"); av.HasFetchFailure || av.HasStaleFallback {
				t.Fatal("refresher build failed")
			}
			down.Store(upstreamDown)
			entry, err := s.getLive(ctx, "debian", "trixie")
			if err != nil {
				t.Fatal(err)
			}
			if entry.av.HasStaleFallback != upstreamDown {
				t.Fatalf("cold-start build HasStaleFallback=%v, want %v", entry.av.HasStaleFallback, upstreamDown)
			}
			n := rebuildLiveOnce(s, calls)
			if upstreamDown {
				if entry.fingerprint != "" {
					t.Fatalf("cold-start build from a cached fallback recorded fingerprint %q, want none", entry.fingerprint)
				}
				if n == 0 {
					t.Fatal("rebuild after a cold-start build from a cached fallback made no upstream request: it extended the stale entry instead of building")
				}
				return
			}
			if entry.fingerprint == "" {
				t.Fatal("clean cold-start build recorded no fingerprint")
			}
			if n != 0 {
				t.Fatalf("rebuild after a clean cold-start build made %d upstream requests, want 0", n)
			}
		})
	}
}

// peerPkgKey is the one file of the generation peerGeneration serves.
const peerPkgKey = "dists/trixie/main/binary-amd64/Packages.gz"

// newPeerAdoptTestServer is newStaleFallbackTestServer with a Valkey
// backing that holds the build lock and records notices, but subscribes to
// nothing, so it sees only the notices the test hands it.
func newPeerAdoptTestServer(t *testing.T) (s *Server, calls *atomic.Int32) {
	t.Helper()
	s, calls, _ = newStaleFallbackTestServer(t)
	s.valkey = &serverValkeyBacking{
		client:     testsupport.NewTestClient(t, TestValkeyAddr),
		keys:       valkeycache.Keys{Prefix: "test-peer-clean:"},
		instanceID: "consumer-id",
		notices:    map[string]liveUpdatedMsg{},
		peerHTTP:   &http.Client{Timeout: 2 * time.Second},
	}
	return s, calls
}

// peerGeneration starts a replica serving one debian/trixie generation and
// returns its live-updated notice with Clean set to *clean, or, for a nil
// clean, without the field, as a replica that predates it sends it.
func peerGeneration(t *testing.T, clean *bool) (notice, pkgs []byte) {
	t.Helper()
	pkgs = []byte("the publisher's generation")
	hashes := map[string]string{peerPkgKey: sha(pkgs)}
	publisher := New(testLayoutConfig(), nil, nil, nil, nil, nil, nil, nil)
	publisher.liveCache["debian/trixie"] = &liveEntry{
		files: map[string][]byte{peerPkgKey: pkgs}, hashes: hashes,
		built: time.Now(), expiry: time.Now().Add(time.Hour),
	}
	srv := httptest.NewServer(publisher.Handler())
	t.Cleanup(srv.Close)
	msg := liveUpdatedMsg{
		OS: "debian", Codename: "trixie",
		Addrs:   []string{srv.Listener.Addr().String()},
		BuiltAt: time.Now(), Expiry: time.Now().Add(time.Hour),
		Hashes: hashes, Files: []string{peerPkgKey},
		SourceID: "publisher-id",
		Clean:    clean != nil && *clean,
	}
	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if clean == nil {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["clean"]; !ok {
			t.Fatal("notice has no clean field to remove")
		}
		delete(fields, "clean")
		if data, err = json.Marshal(fields); err != nil {
			t.Fatal(err)
		}
	}
	return data, pkgs
}

// peerNoticeCases are the notices a peer can send: its build clean, not
// clean, and from a replica that predates the Clean field.
var peerNoticeCases = []struct {
	name  string
	clean *bool
}{
	{"clean", func() *bool { b := true; return &b }()},
	{"not clean", func() *bool { b := false; return &b }()},
	{"older replica", nil},
}

// checkAdoptedFingerprint fails unless entry holds the peer's files with a
// fingerprint exactly when wantFingerprint is set, and the next rebuild
// extends the entry with no upstream request when it has one and builds
// when it has none.
func checkAdoptedFingerprint(t *testing.T, s *Server, calls *atomic.Int32, entry *liveEntry, pkgs []byte, wantFingerprint bool) {
	t.Helper()
	if entry == nil || string(entry.files[peerPkgKey]) != string(pkgs) {
		t.Fatal("the peer's files were not adopted")
	}
	if (entry.fingerprint != "") != wantFingerprint {
		t.Fatalf("adopted entry fingerprint %q; want one: %v", entry.fingerprint, wantFingerprint)
	}
	n := rebuildLiveOnce(s, calls)
	if wantFingerprint && n != 0 {
		t.Fatalf("rebuild after adopting a clean peer build made %d upstream requests, want 0", n)
	}
	if !wantFingerprint && n == 0 {
		t.Fatal("rebuild after adopting a peer build not marked clean made no upstream request: it extended the entry instead of building")
	}
}

// Files adopted from a peer in place of building them, on a cold start or
// in rebuildLive, carry a fingerprint only when the peer's notice marks
// its build clean.
func TestPeerAdoptedFilesRecordFingerprintOnlyWhenClean(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{"cold start", "rebuildLive"} {
		for _, tc := range peerNoticeCases {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				s, calls := newPeerAdoptTestServer(t)
				notice, pkgs := peerGeneration(t, tc.clean)
				// Nothing is cached here for the layout, so the notice is
				// only recorded, for the next build to adopt from.
				s.handleLiveUpdatedMessage(valkey.PubSubMessage{Message: string(notice)})
				var entry *liveEntry
				if path == "cold start" {
					var err error
					if entry, err = s.getLive(ctx, "debian", "trixie"); err != nil {
						t.Fatal(err)
					}
				} else {
					rebuildLiveOnce(s, calls)
					s.mu.Lock()
					entry = s.liveCache["debian/trixie"]
					s.mu.Unlock()
				}
				checkAdoptedFingerprint(t, s, calls, entry, pkgs, tc.clean != nil && *tc.clean)
			})
		}
	}
}

// A generation adopted from a peer's notice over this replica's own entry
// keeps that entry's fingerprint only when the notice marks the peer's
// build clean.
func TestHandleLiveUpdatedMessageKeepsFingerprintOnlyWhenClean(t *testing.T) {
	origJitter := liveUpdateInvalidateJitter
	liveUpdateInvalidateJitter = time.Millisecond
	t.Cleanup(func() { liveUpdateInvalidateJitter = origJitter })
	for _, tc := range peerNoticeCases {
		t.Run(tc.name, func(t *testing.T) {
			s, calls := newPeerAdoptTestServer(t)
			entry := func() *liveEntry {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.liveCache["debian/trixie"]
			}
			rebuildLiveOnce(s, calls)
			if own := entry(); own == nil || own.fingerprint == "" {
				t.Fatal("this replica's own clean build recorded no fingerprint")
			}
			notice, pkgs := peerGeneration(t, tc.clean)
			s.handleLiveUpdatedMessage(valkey.PubSubMessage{Message: string(notice)})
			var adopted *liveEntry
			for deadline := time.Now().Add(3 * time.Second); adopted == nil && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				if e := entry(); string(e.files[peerPkgKey]) == string(pkgs) {
					adopted = e
				}
			}
			if adopted == nil {
				t.Fatal("timed out waiting for the peer's generation to be adopted")
			}
			checkAdoptedFingerprint(t, s, calls, adopted, pkgs, tc.clean != nil && *tc.clean)
		})
	}
}

// The live-updated notice marks a generation clean only when the build
// that produced it had no fetch failure, stale mismatch or stale fallback.
func TestPublishLiveUpdateMarksOnlyCleanBuilds(t *testing.T) {
	client := testsupport.NewTestClient(t, TestValkeyAddr)
	s := New(testLayoutConfig(), nil, nil, nil, nil, nil, nil, nil)
	s.valkey = &serverValkeyBacking{client: client, peerAddrs: []string{"127.0.0.1:1"},
		instanceID: "publish-clean-test", notices: map[string]liveUpdatedMsg{}}

	received := make(chan liveUpdatedMsg, 8)
	subCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = client.Receive(subCtx, client.B().Subscribe().Channel(valkeycache.ChannelLiveUpdated).Build(),
			func(msg valkey.PubSubMessage) {
				var m liveUpdatedMsg
				if json.Unmarshal([]byte(msg.Message), &m) == nil && m.SourceID == "publish-clean-test" {
					received <- m
				}
			})
	}()
	time.Sleep(200 * time.Millisecond) // let the subscription establish

	for _, tc := range []struct {
		name string
		av   avail.Available
		want bool
	}{
		{"clean", avail.Available{}, true},
		{"fetch failure", avail.Available{HasFetchFailure: true}, false},
		{"stale mismatch", avail.Available{HasStaleMismatch: true}, false},
		{"stale fallback", avail.Available{HasStaleFallback: true}, false},
	} {
		av := tc.av
		s.publishLiveUpdate("debian", "trixie", &liveEntry{
			av:     &av,
			files:  map[string][]byte{peerPkgKey: []byte("v")},
			hashes: map[string]string{peerPkgKey: sha([]byte("v"))},
			built:  time.Now(),
			expiry: time.Now().Add(time.Hour),
		})
		select {
		case m := <-received:
			if m.Clean != tc.want {
				t.Errorf("%s build: notice Clean=%v, want %v", tc.name, m.Clean, tc.want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s build: no notice published", tc.name)
		}
	}
}

// A mismatch retry whose build had an upstream fetch fail keeps the current
// entry rather than swapping in the incomplete build.
func TestMismatchRetryKeepsExistingEntryOnUpstreamFetchFailure(t *testing.T) {
	origDelays, origSwitchover := retryDelays, liveSwitchoverDelay
	retryDelays, liveSwitchoverDelay = []time.Duration{0}, 0
	t.Cleanup(func() { retryDelays, liveSwitchoverDelay = origDelays, origSwitchover })
	cfg := &config.Config{
		ResolvedLayouts: []model.Layout{{
			OS: "debian", Codename: "trixie", Component: "main", Archs: []string{"amd64"},
			Upstreams: []model.UpstreamSource{{
				// Nothing listens here -- guaranteed connection failure.
				Name: "test-upstream", URL: "http://127.0.0.1:1", Suite: "trixie", Component: []string{"main"},
				Archs: []string{"amd64"},
			}},
		}},
	}
	s := New(cfg, nil, nil, nil, http.DefaultClient, upstream.NewIndexCache(), nil, nil)

	cacheKey := "debian/trixie"
	goodEntry := &liveEntry{
		files:  map[string][]byte{"dists/trixie/main/binary-amd64/Packages": []byte("Package: hello\nVersion: 1.0\n")},
		hashes: map[string]string{"dists/trixie/main/binary-amd64/Packages": "deadbeef"},
		built:  time.Now(),
		expiry: time.Now().Add(time.Hour),
	}
	s.liveCache[cacheKey] = goodEntry

	s.startMismatchRetry("debian", "trixie")
	deadline := time.Now().Add(time.Minute)
	for {
		s.mu.Lock()
		_, running := s.retryCancel[cacheKey]
		after, staged := s.liveCache[cacheKey], s.stagedLive[cacheKey]
		s.mu.Unlock()
		if !running {
			if after != goodEntry || staged != nil {
				t.Fatal("the mismatch retry replaced the live entry with a build missing an upstream")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the mismatch retry did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
