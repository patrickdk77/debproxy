package upstream_test

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/model"
	"github.com/debproxy/debproxy/internal/upstream"
	"github.com/debproxy/debproxy/internal/valkeycache"
)

// FetchIndex marks every cached copy it serves in place of the upstream's
// current data as stale, and nothing else.
func TestFetchIndexMarksStaleFallbacks(t *testing.T) {
	ctx := context.Background()
	fetch := func(t *testing.T, f *upstream.Fetcher) *upstream.Index {
		t.Helper()
		idx, err := f.FetchIndex(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(idx.ByArch["amd64"]) == 0 {
			t.Fatal("index has no amd64 packages")
		}
		return idx
	}

	t.Run("fetched, then revalidated", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		if fetch(t, f).Stale {
			t.Fatal("a fetched index is marked stale")
		}
		m.inReleaseGets.Store(0)
		if fetch(t, f).Stale {
			t.Fatal("an index the upstream answered 304 for is marked stale")
		}
		if n := m.inReleaseGets.Load(); n != 1 {
			t.Fatalf("%d InRelease requests for the revalidation, want 1", n)
		}
	})

	t.Run("InRelease fetch fails", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		fetch(t, f)
		m.set(func(m *sourcesMirror) { m.releaseDown = true })
		if !fetch(t, f).Stale {
			t.Fatal("the cached index served after InRelease failed is not marked stale")
		}
	})

	t.Run("Packages download fails", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1, "contrib": 1}, "main", "contrib")
		f := m.fetcher(upstream.NewIndexCache())
		fetch(t, f)
		m.set(func(m *sourcesMirror) {
			m.versions["main"] = 2
			m.pkgDrop = true
		})
		if !fetch(t, f).Stale {
			t.Fatal("an index with an arch served from cache after its download failed is not marked stale")
		}
	})

	t.Run("another replica holds the fetch lock", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		cache, _, keys := newValkeyCache(t, "test-index-stale-lock:")
		f := m.fetcher(cache)
		fetch(t, f)
		lock, ok, err := valkeycache.AcquireLock(ctx, newRawTestClient(t), keys.FetchLock(m.src.Name, m.src.Suite, "main"), time.Minute)
		if err != nil || !ok {
			t.Fatalf("take the fetch lock: ok=%v err=%v", ok, err)
		}
		defer func() { _ = lock.Release(ctx) }()
		m.inReleaseGets.Store(0)
		if !fetch(t, f).Stale {
			t.Fatal("the cached index served while another replica holds the fetch lock is not marked stale")
		}
		if n := m.inReleaseGets.Load(); n != 0 {
			t.Fatalf("%d InRelease requests while another replica holds the fetch lock, want 0", n)
		}
	})

	t.Run("filtered upstream", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		m.src.Filter = &model.PackageFilter{Allow: regexp.MustCompile(`^hello$`)}
		f := m.fetcher(upstream.NewIndexCache())
		if fetch(t, f).Stale {
			t.Fatal("a fetched, filtered index is marked stale")
		}
		m.set(func(m *sourcesMirror) { m.releaseDown = true })
		if !fetch(t, f).Stale {
			t.Fatal("the filter dropped Stale from the cached index served after InRelease failed")
		}
	})
}

// FetchSourcesStale reports every cached or incomplete Sources list as
// stale, and nothing else.
func TestFetchSourcesStaleMarksFallbacks(t *testing.T) {
	ctx := context.Background()
	refresh := func(t *testing.T, f *upstream.Fetcher) (string, bool) {
		t.Helper()
		if _, err := f.FetchIndex(ctx); err != nil {
			t.Fatal(err)
		}
		srcs, stale, err := f.FetchSourcesStale(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return srcList(srcs), stale
	}

	t.Run("fetched, then unchanged", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		if got, stale := refresh(t, f); got != "hello-main=1.0" || stale {
			t.Fatalf("first fetch: %q, stale=%v", got, stale)
		}
		m.sourcesGets.Store(0)
		if got, stale := refresh(t, f); got != "hello-main=1.0" || stale {
			t.Fatalf("unchanged refresh: %q, stale=%v", got, stale)
		}
		if n := m.sourcesGets.Load(); n != 0 {
			t.Fatalf("%d Sources downloads for unchanged Sources, want 0", n)
		}
	})

	t.Run("adopted from Valkey", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		m.set(func(m *sourcesMirror) { m.cacheControl = "max-age=3600" })
		cache, newCache, _ := newValkeyCache(t, "test-srcs-stale-adopt:")
		if got := m.refresh(t, cache); got != "hello-main=1.0" {
			t.Fatalf("first refresh: %s", got)
		}
		m.inReleaseGets.Store(0)
		srcs, stale, err := m.fetcher(newCache()).FetchSourcesStale(ctx)
		if err != nil || srcList(srcs) != "hello-main=1.0" || stale {
			t.Fatalf("another replica: %q, stale=%v, %v", srcList(srcs), stale, err)
		}
		if n := m.inReleaseGets.Load(); n != 0 {
			t.Fatalf("%d InRelease requests, want 0: the list was not adopted from Valkey", n)
		}
	})

	t.Run("InRelease fetch fails", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		refresh(t, f)
		m.set(func(m *sourcesMirror) {
			m.versions["main"] = 2
			m.releaseDown = true
		})
		if got, stale := refresh(t, f); got != "hello-main=1.0" || !stale {
			t.Fatalf("after InRelease failed: %q, stale=%v; want the cached list, stale", got, stale)
		}
	})

	t.Run("Sources download fails", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		refresh(t, f)
		m.set(func(m *sourcesMirror) {
			m.versions["main"] = 2
			m.dropConn["main"] = true
		})
		if got, stale := refresh(t, f); got != "hello-main=1.0" || !stale {
			t.Fatalf("after the Sources download failed: %q, stale=%v; want the cached list, stale", got, stale)
		}
	})

	t.Run("a component's Sources cannot be used", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1, "contrib": 1}, "main", "contrib")
		f := m.fetcher(upstream.NewIndexCache())
		if got, stale := refresh(t, f); got != "hello-contrib=1.0 hello-main=1.0" || stale {
			t.Fatalf("first fetch: %q, stale=%v", got, stale)
		}
		m.set(func(m *sourcesMirror) {
			m.versions["main"], m.versions["contrib"] = 2, 2
			m.broken["contrib"] = true
		})
		if got, stale := refresh(t, f); got != "hello-main=2.0" || !stale {
			t.Fatalf("with contrib unavailable: %q, stale=%v; want main alone, stale", got, stale)
		}
	})
}

// pkgList renders pkgs as sorted "package=version" words.
func pkgList(pkgs []apt.RawPkg) string {
	var got []string
	for _, p := range pkgs {
		got = append(got, p.Package+"="+p.Version)
	}
	sort.Strings(got)
	return strings.Join(got, " ")
}

// An arch served from the cached copy after its download failed is stored
// with the digests of the Release that copy was downloaded under, so once
// the upstream serves the new Packages the next fetch returns them rather
// than reusing the cached copy as current. On a Valkey-backed cache another replica does not take the
// cached copy as current for the new Release either.
func TestFetchIndexDoesNotKeepAStaleArchAsCurrent(t *testing.T) {
	ctx := context.Background()
	modes := []struct {
		name string
		fail func(m *sourcesMirror)
	}{
		{"connection lost", func(m *sourcesMirror) { m.pkgDrop = true }},
	}
	for i, mode := range modes {
		for _, valkeyBacked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/valkey=%v", mode.name, valkeyBacked), func(t *testing.T) {
				m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
				cache := upstream.NewIndexCache()
				var newCache func() *upstream.IndexCache
				if valkeyBacked {
					cache, newCache, _ = newValkeyCache(t, fmt.Sprintf("test-stale-arch-%d:", i))
				}
				// fetch runs FetchIndex and then evicts, as avail.Build does.
				fetch := func(t *testing.T, name string, c *upstream.IndexCache, want string, wantStale bool) {
					t.Helper()
					f := m.fetcher(c)
					idx, err := f.FetchIndex(ctx)
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					c.EvictUpstream(f.CacheKey())
					if got := pkgList(idx.ByArch["amd64"]); got != want || idx.Stale != wantStale {
						t.Fatalf("%s: %q, Stale=%v; want %q, Stale=%v", name, got, idx.Stale, want, wantStale)
					}
				}
				fetch(t, "first fetch", cache, "hello=1.0", false)
				m.set(func(m *sourcesMirror) {
					m.pkgVersion = 2
					mode.fail(m)
				})
				fetch(t, "Release lists 2.0, download fails", cache, "hello=1.0", true)
				if valkeyBacked {
					fetch(t, "another replica, download fails", newCache(), "hello=1.0", true)
				}
				m.set(func(m *sourcesMirror) { m.pkgDrop = false })
				fetch(t, "upstream serves 2.0", cache, "hello=2.0", false)
				if valkeyBacked {
					fetch(t, "another replica, upstream serves 2.0", newCache(), "hello=2.0", false)
				}
			})
		}
	}
}

// A fetch that serves an arch from the cached copy replaces the previous
// entry with one that has no expiry, so the next call fetches again. The
// previous entry can still be fresh: adopting a fresh Valkey meta with an
// unreadable arch stores it locally and goes on to fetch. The refresher pre-warms with FetchIndex
// and avail.Build then calls it again, with no eviction in between.
func TestFetchIndexRevalidatesAfterServingAStaleArch(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	m.set(func(m *sourcesMirror) { m.cacheControl = "max-age=3600" })
	cache, _, keys := newValkeyCache(t, "test-stale-arch-expire:")
	f := m.fetcher(cache)
	fetch := func(name, want string, wantStale bool) {
		t.Helper()
		idx, err := f.FetchIndex(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := pkgList(idx.ByArch["amd64"]); got != want || idx.Stale != wantStale {
			t.Fatalf("%s: %q, Stale=%v; want %q, Stale=%v", name, got, idx.Stale, want, wantStale)
		}
	}
	fetch("first fetch", "hello=1.0", false)
	cache.EvictUpstream(f.CacheKey())
	rawClient := newRawTestClient(t)
	bucket := keys.UpstreamPkgBucket(m.src.Name, m.src.Suite, "main", "all")
	if err := rawClient.Do(ctx, rawClient.B().Set().Key(bucket).Value("not a set").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	m.set(func(m *sourcesMirror) {
		m.pkgVersion = 2
		m.pkgDrop = true
	})
	fetch("Release lists 2.0, download fails", "hello=1.0", true)
	m.set(func(m *sourcesMirror) { m.pkgDrop = false })
	fetch("upstream serves 2.0", "hello=2.0", false)
}

// An index missing a served arch whose Packages could not be fetched is
// marked stale and checked again on the next call, even when the
// upstream's max-age would let a complete index be served from the local
// cache, and is not stale once the arch has been fetched.
func TestFetchIndexMarksAnIncompleteIndexStale(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	m.set(func(m *sourcesMirror) {
		m.cacheControl = "max-age=3600"
		m.pkgDrop = true
	})
	cache := upstream.NewIndexCache()
	f := m.fetcher(cache)
	fetch := func(name, want string, wantStale bool) {
		t.Helper()
		idx, err := f.FetchIndex(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := pkgList(idx.ByArch["amd64"]); got != want || idx.Stale != wantStale {
			t.Fatalf("%s: %q, Stale=%v; want %q, Stale=%v", name, got, idx.Stale, want, wantStale)
		}
	}
	fetch("fetched with the amd64 download failing", "", true)
	m.inReleaseGets.Store(0)
	fetch("checked again on the next call", "", true)
	if n := m.inReleaseGets.Load(); n == 0 {
		t.Fatal("the incomplete index was served from the local cache instead of checked again")
	}
	m.set(func(m *sourcesMirror) { m.pkgDrop = false })
	fetch("fetched once the mirror serves amd64", "hello=1.0", false)
	m.inReleaseGets.Store(0)
	fetch("served from the local cache with amd64", "hello=1.0", false)
	if n := m.inReleaseGets.Load(); n != 0 {
		t.Fatalf("%d InRelease requests, want 0: the complete index was not served from the local cache", n)
	}
}

// A refresh that finds the Packages unchanged reuses the cached copy with
// no Packages request, whether the InRelease is unchanged or only its
// Sources changed, through a local cache and through Valkey after
// eviction.
func TestFetchIndexReusesUnchangedPackages(t *testing.T) {
	ctx := context.Background()
	for _, valkeyBacked := range []bool{false, true} {
		t.Run(fmt.Sprintf("valkey=%v", valkeyBacked), func(t *testing.T) {
			m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
			cache := upstream.NewIndexCache()
			var newCache func() *upstream.IndexCache
			if valkeyBacked {
				cache, newCache, _ = newValkeyCache(t, "test-reuse-pkgs:")
			}
			fetch := func(name string, c *upstream.IndexCache) {
				t.Helper()
				f := m.fetcher(c)
				idx, err := f.FetchIndex(ctx)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				c.EvictUpstream(f.CacheKey())
				if got := pkgList(idx.ByArch["amd64"]); got != "hello=1.0" || idx.Stale {
					t.Fatalf("%s: %q, Stale=%v; want hello=1.0, not stale", name, got, idx.Stale)
				}
			}
			fetch("first fetch", cache)
			m.pkgGets.Store(0)
			fetch("InRelease unchanged", cache)
			m.set(func(m *sourcesMirror) { m.versions["main"] = 2 })
			fetch("only Sources changed", cache)
			if valkeyBacked {
				fetch("another replica", newCache())
			}
			if n := m.pkgGets.Load(); n != 0 {
				t.Fatalf("%d Packages requests for unchanged Packages, want 0", n)
			}
		})
	}
}

// When one arch's download fails while another's changes, the next fetch
// reuses the downloaded arch with no request and downloads the failed one
// again, also when the new Release lists a variant of it the old one did
// not, and does not serve the entry as fresh. Once the mirror serves the
// failed arch both are current. Through Valkey another replica sees the
// downloaded arch's new packages.
func TestFetchIndexRechecksOnlyTheFailedArch(t *testing.T) {
	ctx := context.Background()
	for i, valkeyBacked := range []bool{false, true} {
		t.Run(fmt.Sprintf("valkey=%v", valkeyBacked), func(t *testing.T) {
			m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
			m.set(func(m *sourcesMirror) { m.allVersion = 1 })
			cache := upstream.NewIndexCache()
			var newCache func() *upstream.IndexCache
			if valkeyBacked {
				cache, newCache, _ = newValkeyCache(t, fmt.Sprintf("test-recheck-arch-%d:", i))
			}
			f := m.fetcher(cache)
			// fetch runs FetchIndex and then evicts, as avail.Build does.
			fetch := func(name, want string, wantAmd64Gets int32, wantAllFetched bool) *upstream.Index {
				t.Helper()
				m.pkgGets.Store(0)
				m.allGets.Store(0)
				m.inReleaseGets.Store(0)
				idx, err := f.FetchIndex(ctx)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				cache.EvictUpstream(f.CacheKey())
				got := fmt.Sprintf("%s / %s Stale=%v", pkgList(idx.ByArch["amd64"]), pkgList(idx.ByArch["all"]), idx.Stale)
				if got != want {
					t.Fatalf("%s: %q, want %q", name, got, want)
				}
				if n, all := m.pkgGets.Load(), m.allGets.Load(); n != wantAmd64Gets || (all > 0) != wantAllFetched {
					t.Fatalf("%s: %d amd64 and %d binary-all Packages requests, want %d amd64 and binary-all requested=%v", name, n, all, wantAmd64Gets, wantAllFetched)
				}
				return idx
			}
			fetch("first fetch", "hello=1.0 / hello-all=1.0 Stale=false", 1, true)
			m.set(func(m *sourcesMirror) {
				m.cacheControl = "max-age=3600"
				m.pkgVersion, m.allVersion = 2, 2
				m.allPlain = true
				m.allDrop = true
			})
			idx := fetch("amd64 changed, binary-all fails", "hello=2.0 / hello-all=1.0 Stale=true", 1, true)
			if _, ok := idx.Release.Files["main/binary-all/Packages"]; !ok {
				t.Fatal("the returned Release lost the binary-all variant the upstream lists")
			}
			if valkeyBacked {
				idx, ok := m.fetcher(newCache()).AdoptFromValkeyOutright(ctx)
				if !ok || pkgList(idx.ByArch["amd64"]) != "hello=2.0" {
					t.Fatalf("another replica adopted ok=%v, amd64 %q; want hello=2.0", ok, pkgList(idx.ByArch["amd64"]))
				}
			}
			fetch("binary-all still fails", "hello=2.0 / hello-all=1.0 Stale=true", 0, true)
			if n := m.inReleaseGets.Load(); n != 1 {
				t.Fatalf("%d InRelease requests after a fetch that served binary-all from the cached copy, want 1", n)
			}
			m.set(func(m *sourcesMirror) { m.allDrop = false })
			fetch("mirror serves binary-all", "hello=2.0 / hello-all=2.0 Stale=false", 0, true)
		})
	}
}

// A fetch that leaves a served arch missing is not published, so another
// replica does not adopt it as complete.
func TestFetchIndexDoesNotPublishAnIncompleteIndex(t *testing.T) {
	ctx := context.Background()
	m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
	m.set(func(m *sourcesMirror) { m.pkgDrop = true })
	cache, newCache, _ := newValkeyCache(t, "test-incomplete-publish:")
	idx, err := m.fetcher(cache).FetchIndex(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idx.ByArch["amd64"]; ok || !idx.Stale {
		t.Fatalf("amd64 download failing: amd64 present=%v, Stale=%v; want absent, stale", ok, idx.Stale)
	}
	if idx, ok := m.fetcher(newCache()).AdoptFromValkeyOutright(ctx); ok {
		t.Fatalf("another replica adopted the incomplete index outright, amd64 %q", pkgList(idx.ByArch["amd64"]))
	}
}

// Packages that do not match the Release digest are an invalid download:
// the cached copy is served as a stale mismatch until the mirror serves
// matching Packages, and with no cached copy the arch is missing. Every
// variant answering 404 still yields an empty arch and no error.
func TestFetchIndexTreatsADigestMismatchAsInvalid(t *testing.T) {
	ctx := context.Background()
	type result struct {
		pkgs     string
		present  bool
		stale    bool
		mismatch bool
	}
	fetch := func(t *testing.T, name string, f *upstream.Fetcher, want result) {
		t.Helper()
		idx, err := f.FetchIndex(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pkgs, present := idx.ByArch["amd64"]
		if got := (result{pkgList(pkgs), present, idx.Stale, idx.HasStaleMismatch}); got != want {
			t.Fatalf("%s: %+v, want %+v", name, got, want)
		}
	}

	t.Run("cached copy", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		f := m.fetcher(upstream.NewIndexCache())
		fetch(t, "first fetch", f, result{"hello=1.0", true, false, false})
		m.set(func(m *sourcesMirror) {
			m.pkgVersion = 2
			m.pkgBadDigest = true
		})
		fetch(t, "Packages do not match", f, result{"hello=1.0", true, true, true})
		m.set(func(m *sourcesMirror) { m.pkgBadDigest = false })
		fetch(t, "Packages match", f, result{"hello=2.0", true, false, false})
	})

	t.Run("no cached copy", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		m.set(func(m *sourcesMirror) { m.pkgBadDigest = true })
		fetch(t, "Packages do not match", m.fetcher(upstream.NewIndexCache()), result{"", false, true, false})
	})

	t.Run("every variant 404", func(t *testing.T) {
		m := newSourcesMirror(t, map[string]int{"main": 1}, "main")
		m.set(func(m *sourcesMirror) { m.pkgMissing = true })
		fetch(t, "Packages missing", m.fetcher(upstream.NewIndexCache()), result{"", true, false, false})
	})
}
