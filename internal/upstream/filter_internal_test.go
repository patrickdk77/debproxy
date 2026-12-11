package upstream

import (
	"regexp"
	"testing"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/model"
)

// A filtered index keeps the staleness flags of the index it was filtered
// from.
func TestFilterIndexKeepsStaleFlags(t *testing.T) {
	idx := &Index{
		ByArch:           map[string][]apt.RawPkg{"amd64": {{Package: "hello"}, {Package: "other"}}},
		HasStaleMismatch: true,
		Stale:            true,
	}
	got := filterIndex(idx, &model.PackageFilter{Allow: regexp.MustCompile(`^hello$`)})
	if len(got.ByArch["amd64"]) != 1 {
		t.Fatalf("filter kept %d packages, want 1", len(got.ByArch["amd64"]))
	}
	if !got.Stale || !got.HasStaleMismatch {
		t.Fatalf("filtered index: Stale=%v HasStaleMismatch=%v, want both true", got.Stale, got.HasStaleMismatch)
	}
}
