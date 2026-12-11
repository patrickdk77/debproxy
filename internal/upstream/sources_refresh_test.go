package upstream_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/model"
	"github.com/debproxy/debproxy/internal/signing"
	"github.com/debproxy/debproxy/internal/upstream"
	"github.com/debproxy/debproxy/internal/valkeycache"
)

// sourcesMirror is a signed upstream whose components each carry one
// source package, hello-<component>, at a version the test sets, and one
// binary package, hello, at the version pkgVersion, plus, when allVersion
// is set, one binary-all package, hello-all. It answers InRelease
// revalidation with 304, as real mirrors do, and counts Sources downloads
// and Packages requests.
type sourcesMirror struct {
	src           model.UpstreamSource
	sourcesGets   atomic.Int32
	inReleaseGets atomic.Int32
	pkgGets       atomic.Int32
	allGets       atomic.Int32

	key          *signing.Key
	mu           sync.Mutex
	components   []string
	versions     map[string]int  // component -> Sources version; absent: no Sources listed
	broken       map[string]bool // listed, but every download is a 404
	dropConn     map[string]bool // listed, but every download loses the connection
	cacheControl string
	releaseDown  bool // InRelease answers 503
	pkgDrop      bool // every Packages download loses the connection
	pkgVersion   int  // hello's version in the Packages the Release lists
	pkgBadDigest bool // every Packages download does not match the Release digest
	pkgMissing   bool // every Packages download is a 404
	allVersion   int  // hello-all's version; 0: no binary-all Packages listed
	allPlain     bool // the Release also lists an uncompressed binary-all Packages
	allDrop      bool // every binary-all Packages download loses the connection
}

func newSourcesMirror(t *testing.T, versions map[string]int, components ...string) *sourcesMirror {
	t.Helper()
	key, keyring := testKey(t)
	m := &sourcesMirror{key: key, components: components, pkgVersion: 1,
		versions: versions, broken: map[string]bool{}, dropConn: map[string]bool{}, cacheControl: "no-cache"}

	mux := http.NewServeMux()
	mux.HandleFunc("/dists/trixie/InRelease", func(w http.ResponseWriter, r *http.Request) {
		m.inReleaseGets.Add(1)
		m.mu.Lock()
		release := m.release()
		cc, down := m.cacheControl, m.releaseDown
		m.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		sum := sha256.Sum256(release)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		w.Header().Set("Cache-Control", cc)
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		signed, err := key.SignInline(release)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(signed)
	})
	for _, c := range components {
		mux.HandleFunc("/dists/trixie/"+c+"/binary-amd64/Packages.gz", func(w http.ResponseWriter, r *http.Request) {
			m.pkgGets.Add(1)
			m.mu.Lock()
			drop, v := m.pkgDrop, m.pkgVersion
			bad, missing := m.pkgBadDigest, m.pkgMissing
			m.mu.Unlock()
			if missing {
				http.NotFound(w, r)
				return
			}
			if bad {
				v += 100
			}
			if drop {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(packagesGZ(v))
		})
		for _, name := range []string{"Packages.gz", "Packages"} {
			mux.HandleFunc("/dists/trixie/"+c+"/binary-all/"+name, func(w http.ResponseWriter, r *http.Request) {
				m.allGets.Add(1)
				m.mu.Lock()
				drop, v := m.allDrop, m.allVersion
				m.mu.Unlock()
				if drop {
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							_ = conn.Close()
							return
						}
					}
					http.NotFound(w, r)
					return
				}
				body := allPackages(v)
				if name == "Packages.gz" {
					body = gzipped(body)
				}
				_, _ = w.Write(body)
			})
		}
		mux.HandleFunc("/dists/trixie/"+c+"/source/Sources", func(w http.ResponseWriter, r *http.Request) {
			m.mu.Lock()
			v, listed := m.versions[c]
			broken, drop := m.broken[c], m.dropConn[c]
			m.mu.Unlock()
			if drop {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			if !listed || broken || drop {
				http.NotFound(w, r)
				return
			}
			m.sourcesGets.Add(1)
			_, _ = w.Write(sourcesBody(c, v))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	m.src = makeSource(t, srv.URL, keyring)
	m.src.Component = components
	return m
}

// packagesGZ is the gzipped Packages index holding hello at version.
func packagesGZ(version int) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	fmt.Fprintf(w, "Package: hello\nVersion: %d.0\nArchitecture: amd64\n", version)
	_ = w.Close()
	return b.Bytes()
}

// allPackages is the binary-all Packages index holding hello-all at version.
func allPackages(version int) []byte {
	return []byte(fmt.Sprintf("Package: hello-all\nVersion: %d.0\nArchitecture: all\n", version))
}

func gzipped(data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(data)
	_ = w.Close()
	return b.Bytes()
}

func sourcesBody(component string, version int) []byte {
	return []byte(fmt.Sprintf("Package: hello-%s\nVersion: %d.0\nDirectory: pool/%s/h/hello\n", component, version, component))
}

// release renders the unsigned Release for the current state; m.mu held.
func (m *sourcesMirror) release() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "Origin: Test\nCodename: trixie\nSuite: trixie\nComponents: %s\nArchitectures: amd64\nSHA256:\n", strings.Join(m.components, " "))
	pkgGZ := packagesGZ(m.pkgVersion)
	pkgSum := sha256.Sum256(pkgGZ)
	for _, c := range m.components {
		fmt.Fprintf(&b, " %s %d %s/binary-amd64/Packages.gz\n", hex.EncodeToString(pkgSum[:]), len(pkgGZ), c)
		if m.allVersion > 0 {
			all := allPackages(m.allVersion)
			allGZ := gzipped(all)
			sum := sha256.Sum256(allGZ)
			fmt.Fprintf(&b, " %s %d %s/binary-all/Packages.gz\n", hex.EncodeToString(sum[:]), len(allGZ), c)
			if m.allPlain {
				sum := sha256.Sum256(all)
				fmt.Fprintf(&b, " %s %d %s/binary-all/Packages\n", hex.EncodeToString(sum[:]), len(all), c)
			}
		}
		if v, ok := m.versions[c]; ok {
			s := sourcesBody(c, v)
			sum := sha256.Sum256(s)
			fmt.Fprintf(&b, " %s %d %s/source/Sources\n", hex.EncodeToString(sum[:]), len(s), c)
		}
	}
	return []byte(b.String())
}

func (m *sourcesMirror) set(fn func(m *sourcesMirror)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(m)
}

func (m *sourcesMirror) fetcher(cache *upstream.IndexCache) *upstream.Fetcher {
	return upstream.NewFetcherWithCache(m.src, &http.Client{}, cache)
}

// refresh runs one refresh the way avail.Build does: Packages first, then
// Sources, then, on a Valkey-backed cache, eviction of the local entry.
func (m *sourcesMirror) refresh(t *testing.T, cache *upstream.IndexCache) string {
	t.Helper()
	ctx := context.Background()
	f := m.fetcher(cache)
	if _, err := f.FetchIndex(ctx); err != nil {
		t.Fatal(err)
	}
	srcs, err := f.FetchSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cache.EvictUpstream(f.CacheKey())
	return srcList(srcs)
}

// srcList renders srcs as sorted "package=version" words.
func srcList(srcs []apt.RawSrc) string {
	var got []string
	for _, s := range srcs {
		got = append(got, s.Package+"="+s.Version)
	}
	sort.Strings(got)
	return strings.Join(got, " ")
}

// Each refresh fetches Packages first, which stores the new InRelease's
// ETag; Sources must still follow the Sources the new InRelease lists, and
// be downloaded only for a change.
func TestFetchSourcesFollowsUpstreamAfterFetchIndexRevalidated(t *testing.T) {
	for _, components := range [][]string{{"main"}, {"main", "contrib"}} {
		t.Run(strings.Join(components, "+"), func(t *testing.T) {
			versions := map[string]int{}
			for _, c := range components {
				versions[c] = 1
			}
			m := newSourcesMirror(t, versions, components...)
			cache := upstream.NewIndexCache()
			want := func() string {
				m.mu.Lock()
				defer m.mu.Unlock()
				var out []string
				for _, c := range components {
					out = append(out, fmt.Sprintf("hello-%s=%d.0", c, m.versions[c]))
				}
				sort.Strings(out)
				return strings.Join(out, " ")
			}
			step := func(name string, refreshes int, wantGets int32) {
				t.Helper()
				m.sourcesGets.Store(0)
				for i := 0; i < refreshes; i++ {
					if got, w := m.refresh(t, cache), want(); got != w {
						t.Fatalf("%s, refresh %d: %s, want %s", name, i+1, got, w)
					}
				}
				if n := m.sourcesGets.Load(); n != wantGets {
					t.Fatalf("%s: %d Sources downloads in %d refreshes, want %d", name, n, refreshes, wantGets)
				}
			}
			step("unchanged", 2, int32(len(components)))
			m.set(func(m *sourcesMirror) {
				for _, c := range components {
					m.versions[c] = 2
				}
			})
			step("every component changed", 3, int32(len(components)))
			for _, c := range []string{components[len(components)-1], components[0]} {
				m.set(func(m *sourcesMirror) { m.versions[c]++ })
				step("only "+c+" changed", 2, int32(len(components)))
			}
		})
	}
}

// A component the Release lists without Sources contributes nothing and
// does not force the others to be downloaded again.
func TestFetchSourcesReusesListWhenAComponentHasNoSources(t *testing.T) {
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main", "contrib")
	cache := upstream.NewIndexCache()
	for i := 0; i < 2; i++ {
		if got := m.refresh(t, cache); got != "hello-main=1.0" {
			t.Fatalf("refresh %d: %s", i+1, got)
		}
	}
	if n := m.sourcesGets.Load(); n != 1 {
		t.Fatalf("%d Sources downloads for two refreshes of unchanged Sources, want 1", n)
	}
}

// A component whose listed Sources cannot be downloaded leaves the other
// components' Sources served but not cached as if they were complete.
func TestFetchSourcesDoesNotKeepAPartialList(t *testing.T) {
	m := newSourcesMirror(t, map[string]int{"main": 1, "contrib": 1}, "main", "contrib")
	cache := upstream.NewIndexCache()
	if got := m.refresh(t, cache); got != "hello-contrib=1.0 hello-main=1.0" {
		t.Fatalf("first refresh: %s", got)
	}
	m.set(func(m *sourcesMirror) {
		m.versions["main"], m.versions["contrib"] = 2, 2
		m.broken["contrib"] = true
	})
	if got := m.refresh(t, cache); got != "hello-main=2.0" {
		t.Fatalf("refresh with contrib unavailable: %s, want main alone", got)
	}
	m.set(func(m *sourcesMirror) { m.broken["contrib"] = false })
	if got := m.refresh(t, cache); got != "hello-contrib=2.0 hello-main=2.0" {
		t.Fatalf("refresh after contrib came back: %s", got)
	}
}

// An upstream whose Release lists Sources it never serves contributes no
// Sources and is not a fetch failure, which would keep the previous live
// index; the build is stale, so the next cycle checks again.
func TestFetchSourcesWithUnusableSourcesIsNotAFailure(t *testing.T) {
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	m.set(func(m *sourcesMirror) { m.broken["main"] = true })
	f := m.fetcher(upstream.NewIndexCache())
	if _, err := f.FetchIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	srcs, err := f.FetchSources(context.Background())
	if err != nil || len(srcs) != 0 {
		t.Fatalf("FetchSources = %q, %v; want nothing and no error", srcList(srcs), err)
	}
}

func newValkeyCache(t *testing.T, prefix string) (*upstream.IndexCache, func() *upstream.IndexCache, valkeycache.Keys) {
	t.Helper()
	rawClient := newRawTestClient(t)
	keys := valkeycache.Keys{Prefix: prefix}
	newCache := func() *upstream.IndexCache {
		c := upstream.NewIndexCache()
		c.EnableValkey(rawClient, keys, time.Minute, 10*time.Second)
		return c
	}
	return newCache(), newCache, keys
}

// The same through Valkey, as production runs it: the Packages side
// republishes the upstream's meta on every refresh, fresh when the mirror
// sends a max-age, and the Sources list in Valkey must not be taken as
// current for an InRelease it was not fetched under.
func TestFetchSourcesThroughValkeyFollowsUpstream(t *testing.T) {
	for i, cc := range []string{"no-cache", "max-age=3600"} {
		t.Run(cc, func(t *testing.T) {
			m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
			cache, newCache, _ := newValkeyCache(t, fmt.Sprintf("test-srcs-refresh-%d:", i))
			if got := m.refresh(t, cache); got != "hello-main=1.0" {
				t.Fatalf("first refresh: %s", got)
			}
			m.set(func(m *sourcesMirror) {
				m.versions["main"] = 2
				m.cacheControl = cc
			})
			m.sourcesGets.Store(0)
			for i := 0; i < 2; i++ {
				if got := m.refresh(t, cache); got != "hello-main=2.0" {
					t.Fatalf("refresh %d after the upstream published 2.0: %s", i+1, got)
				}
			}
			if got := m.refresh(t, newCache()); got != "hello-main=2.0" {
				t.Fatalf("another replica: %s", got)
			}
			if n := m.sourcesGets.Load(); n != 1 {
				t.Fatalf("%d Sources downloads in three refreshes after one change, want 1", n)
			}
		})
	}
}

// While another replica holds the fetch lock, a list that does not match
// the Release the Packages side now holds is fetched, not served.
func TestFetchSourcesUnderAnotherReplicasLockFollowsUpstream(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	cache, _, keys := newValkeyCache(t, "test-srcs-lock:")
	if got := m.refresh(t, cache); got != "hello-main=1.0" {
		t.Fatalf("first refresh: %s", got)
	}
	m.set(func(m *sourcesMirror) { m.versions["main"] = 2 })
	f := m.fetcher(cache)
	if _, err := f.FetchIndex(ctx); err != nil {
		t.Fatal(err)
	}
	lock, ok, err := valkeycache.AcquireLock(ctx, newRawTestClient(t), keys.FetchLock(m.src.Name, m.src.Suite, "main"), time.Minute)
	if err != nil || !ok {
		t.Fatalf("take the fetch lock: ok=%v err=%v", ok, err)
	}
	defer func() { _ = lock.Release(ctx) }()
	srcs, err := f.FetchSources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := srcList(srcs); got != "hello-main=2.0" {
		t.Fatalf("Sources while another replica holds the lock: %s", got)
	}

	// A list that matches is served while the lock is held, with no
	// request to the upstream.
	m.inReleaseGets.Store(0)
	srcs, err = f.FetchSources(ctx)
	if err != nil || srcList(srcs) != "hello-main=2.0" {
		t.Fatalf("unchanged Sources under the lock: %q, %v", srcList(srcs), err)
	}
	if n := m.inReleaseGets.Load(); n != 0 {
		t.Fatalf("%d InRelease requests for unchanged Sources while another replica holds the lock, want 0", n)
	}
}

// A layout marked fresh adopts Sources outright only while they match the
// Release the Packages side adopted.
func TestAdoptSourcesFromValkeyOutrightChecksTheCurrentRelease(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	cache, newCache, _ := newValkeyCache(t, "test-srcs-outright:")
	if got := m.refresh(t, cache); got != "hello-main=1.0" {
		t.Fatalf("first refresh: %s", got)
	}
	m.set(func(m *sourcesMirror) { m.versions["main"] = 2 })
	other := newCache()
	if _, err := m.fetcher(other).FetchIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if srcs, ok := m.fetcher(other).AdoptSourcesFromValkeyOutright(ctx); ok {
		t.Fatalf("adopted %q outright for a Release that lists other Sources", srcList(srcs))
	}
	if got := m.refresh(t, other); got != "hello-main=2.0" {
		t.Fatalf("refresh: %s", got)
	}
	if srcs, ok := m.fetcher(newCache()).AdoptSourcesFromValkeyOutright(ctx); !ok || srcList(srcs) != "hello-main=2.0" {
		t.Fatalf("outright adoption after the refresh: %q, %v", srcList(srcs), ok)
	}
}

// A Sources list Valkey holds in the format before the Release was stored
// with it is read as a miss and replaced.
func TestFetchSourcesReplacesOldValkeyFormat(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	cache, newCache, keys := newValkeyCache(t, "test-srcs-oldformat:")
	rawClient := newRawTestClient(t)
	key := keys.UpstreamSrcs(m.src.Name, m.src.Suite, "main")
	if err := valkeycache.SetJSON(ctx, rawClient, key, []apt.RawSrc{{Package: "hello-main", Version: "0.9"}}); err != nil {
		t.Fatal(err)
	}
	if got := m.refresh(t, cache); got != "hello-main=1.0" {
		t.Fatalf("refresh over the old format: %s", got)
	}
	if got := m.refresh(t, newCache()); got != "hello-main=1.0" {
		t.Fatalf("another replica: %s", got)
	}
	if n := m.sourcesGets.Load(); n != 1 {
		t.Fatalf("%d Sources downloads, want 1: the replaced entry was not reused", n)
	}
}

// A Sources list in Valkey without the Release it was fetched under cannot
// be checked, so it is not even a fallback when the download fails.
func TestFetchSourcesIgnoresValkeyListWithoutRelease(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	cache, _, keys := newValkeyCache(t, "test-srcs-norelease:")
	key := keys.UpstreamSrcs(m.src.Name, m.src.Suite, "main")
	if err := valkeycache.SetJSON(ctx, newRawTestClient(t), key, map[string]any{"Srcs": []apt.RawSrc{{Package: "hello-main", Version: "0.9"}}}); err != nil {
		t.Fatal(err)
	}
	m.set(func(m *sourcesMirror) { m.dropConn["main"] = true })
	f := m.fetcher(cache)
	if _, err := f.FetchIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if srcs, _ := f.FetchSources(ctx); srcList(srcs) == "hello-main=0.9" {
		t.Fatal("served a Valkey Sources list stored without its Release")
	}
}
