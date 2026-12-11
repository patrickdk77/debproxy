package upstream

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/model"
)

// An incomplete entry that is still fresh, as one adopted from Valkey with
// an unreadable bucket can be, is served from the local cache marked
// stale; a complete one is not. The upstream URL is unreachable, so either
// answer comes from the cache.
func TestFetchIndexMarksAFreshIncompleteCacheEntryStale(t *testing.T) {
	for _, complete := range []bool{false, true} {
		src := model.UpstreamSource{Name: "up", URL: "http://127.0.0.1:1", Suite: "trixie", Component: []string{"main"}, Archs: []string{"amd64"}}
		cache := NewIndexCache()
		f := NewFetcherWithCache(src, &http.Client{}, cache)
		rel := &apt.Release{Files: map[string]apt.FileEntry{"main/binary-amd64/Packages": {SHA256: strings.Repeat("1", 64), Size: 1}}}
		cache.store(f.cacheKey(), &indexCacheEntry{release: rel, archPkgs: map[string][]apt.RawPkg{}, archsComplete: complete, expires: time.Now().Add(time.Hour)})
		idx, err := f.FetchIndex(context.Background())
		if err != nil {
			t.Fatalf("complete=%v: %v", complete, err)
		}
		if idx.Stale == complete {
			t.Fatalf("complete=%v: Stale=%v", complete, idx.Stale)
		}
	}
}
