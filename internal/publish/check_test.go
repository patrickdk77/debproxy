package publish_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/publish"
	"github.com/debproxy/debproxy/internal/signing"
)

func (s *fakeSink) Open(_ context.Context, relPath string) (io.ReadCloser, error) {
	s.mu.Lock()
	data, ok := s.files[relPath]
	s.mu.Unlock()
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: relPath, Err: fs.ErrNotExist}
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *fakeSink) Stat(_ context.Context, relPath string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.files[relPath]
	return int64(len(data)), ok, nil
}

func (s *fakeSink) remove(relPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.files, relPath)
}

func (s *fakeSink) set(relPath string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[relPath] = data
}

// failingSource fails Open, the first Read after Open, or Stat for one
// path with an error that is not fs.ErrNotExist.
type failingSource struct {
	*fakeSink
	failOpen string
	failRead string
	failStat string
}

var errDenied = errors.New("access denied")

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errDenied }
func (failingReader) Close() error             { return nil }

func (f failingSource) Open(ctx context.Context, relPath string) (io.ReadCloser, error) {
	if relPath == f.failOpen {
		return nil, errDenied
	}
	if relPath == f.failRead {
		return failingReader{}, nil
	}
	return f.fakeSink.Open(ctx, relPath)
}

func (f failingSource) Stat(ctx context.Context, relPath string) (int64, bool, error) {
	if relPath == f.failStat {
		return 0, false, errDenied
	}
	return f.fakeSink.Stat(ctx, relPath)
}

func newTestKey(t *testing.T) *signing.Key {
	t.Helper()
	privPath := filepath.Join(t.TempDir(), "test.asc")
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
	return key
}

const (
	worldStanza = "Package: world\nVersion: 2.0\nArchitecture: arm64\n\n"
	srcStanza   = "Package: hello\nFormat: 3.0 (quilt)\nVersion: 1.0\n\n"
)

func suiteInput() publish.SuiteInput {
	return publish.SuiteInput{
		OS:            "myorg",
		Codename:      "trixie",
		Suite:         "trixie",
		Origin:        "MyOrg",
		Label:         "myorg",
		Architectures: []string{"amd64", "arm64"},
		Components:    []string{"main"},
		Stanzas: map[string]map[string][]string{
			"main": {"amd64": {testStanza}, "arm64": {worldStanza}},
		},
		SourceStanzas: map[string][]string{"main": {srcStanza}},
		Compression:   publish.DefaultSnapshotCompression,
		HashTypes:     []string{"md5sum", "sha1", "sha256", "sha512"},
	}
}

func publishSuite(t *testing.T, in publish.SuiteInput, key *signing.Key) *fakeSink {
	t.Helper()
	sink := newFakeSink()
	if err := publish.GenerateSuite(context.Background(), sink, "root", in, key); err != nil {
		t.Fatalf("GenerateSuite: %v", err)
	}
	return sink
}

func current(t *testing.T, src publish.FileSource, in publish.SuiteInput, key *signing.Key) string {
	t.Helper()
	reason, err := publish.SuiteCurrent(context.Background(), src, "root", in, key)
	if err != nil {
		t.Fatalf("SuiteCurrent: %v", err)
	}
	return reason
}

func TestSuiteCurrentAfterGenerate(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	if reason := current(t, publishSuite(t, in, key), in, key); reason != "" {
		t.Fatalf("freshly generated suite reported as stale: %s", reason)
	}
	in.SkipByHash = true
	if reason := current(t, publishSuite(t, in, key), in, key); reason != "" {
		t.Fatalf("suite without by-hash copies reported as stale: %s", reason)
	}
	in = suiteInput()
	in.Compression = publish.Compression{GZip: 9}
	if reason := current(t, publishSuite(t, in, key), in, key); reason != "" {
		t.Fatalf("suite without plain indexes reported as stale: %s", reason)
	}
	in = suiteInput()
	if reason := current(t, publishSuite(t, in, nil), in, nil); reason != "" {
		t.Fatalf("unsigned suite reported as stale: %s", reason)
	}
	if reason := current(t, publishSuite(t, in, key), in, nil); reason != "InRelease would not be written" {
		t.Fatalf("signed suite checked without a key: %q", reason)
	}
}

func TestSuiteCurrentFindsChangedContent(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)

	changed := suiteInput()
	changed.Stanzas["main"]["amd64"] = []string{testStanza, "Package: more\nVersion: 1\nArchitecture: amd64\n\n"}
	reason := current(t, sink, changed, key)
	if !strings.HasPrefix(reason, "main/binary-amd64/Packages has size") {
		t.Fatalf("changed Packages content not found: %q", reason)
	}

	changed = suiteInput()
	changed.SourceStanzas["main"] = []string{srcStanza, "Package: more\nVersion: 1\n\n"}
	reason = current(t, sink, changed, key)
	if !strings.HasPrefix(reason, "main/source/Sources has size") {
		t.Fatalf("changed Sources content not found: %q", reason)
	}

	changed = suiteInput()
	delete(changed.SourceStanzas, "main")
	reason = current(t, sink, changed, key)
	if !strings.HasPrefix(reason, "Release lists main/source/Sources, which would not be written") {
		t.Fatalf("index no longer written not found: %q", reason)
	}
}

func TestSuiteCurrentFindsReleaseFieldChanges(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	for name, change := range map[string]func(*publish.SuiteInput){
		"Origin":        func(in *publish.SuiteInput) { in.Origin = "Other" },
		"Label":         func(in *publish.SuiteInput) { in.Label = "other" },
		"Suite":         func(in *publish.SuiteInput) { in.Suite = "stable" },
		"Description":   func(in *publish.SuiteInput) { in.Description = "new" },
		"Architectures": func(in *publish.SuiteInput) { in.Architectures = []string{"amd64"} },
		"Components":    func(in *publish.SuiteInput) { in.Components = []string{"contrib", "main"} },
	} {
		changed := suiteInput()
		change(&changed)
		reason := current(t, sink, changed, key)
		if !strings.HasPrefix(reason, "Release "+name+" is ") {
			t.Errorf("%s change not found: %q", name, reason)
		}
	}
}

func TestSuiteCurrentFindsMissingFiles(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	for rel, want := range map[string]string{
		"root/dists/trixie/InRelease":                     "InRelease missing",
		"root/dists/trixie/Release":                       "Release missing",
		"root/dists/trixie/Release.gpg":                   "Release.gpg missing",
		"root/dists/trixie/main/binary-amd64/Packages":    "main/binary-amd64/Packages missing",
		"root/dists/trixie/main/binary-arm64/Packages.gz": "main/binary-arm64/Packages.gz missing",
		"root/dists/trixie/main/source/Sources.xz":        "main/source/Sources.xz missing",
	} {
		sink := publishSuite(t, in, key)
		sink.remove(rel)
		if reason := current(t, sink, in, key); reason != want {
			t.Errorf("removed %s: reason %q, want %q", rel, reason, want)
		}
	}

	sink := publishSuite(t, in, key)
	var byHash []string
	for _, rel := range keysOf(sink.files) {
		if strings.Contains(rel, "/by-hash/") {
			byHash = append(byHash, rel)
		}
	}
	if len(byHash) == 0 {
		t.Fatal("no by-hash copies written")
	}
	sink.remove(byHash[0])
	if reason := current(t, sink, in, key); reason != byHash[0]+" missing" {
		t.Errorf("removed %s: reason %q", byHash[0], reason)
	}

	sink = publishSuite(t, in, key)
	data := sink.files[byHash[0]]
	sink.set(byHash[0], data[:len(data)-1])
	if reason := current(t, sink, in, key); !strings.HasPrefix(reason, byHash[0]+" has size") {
		t.Errorf("truncated %s: reason %q", byHash[0], reason)
	}
}

// Settings the input no longer has, or has differently, are found in the
// published Release even when nothing else changed.
func TestSuiteCurrentFindsSettingsNoLongerWritten(t *testing.T) {
	key := newTestKey(t)
	withDescription := suiteInput()
	withDescription.Description = "old"
	if reason := current(t, publishSuite(t, withDescription, key), suiteInput(), key); reason != "Release has Description, which would not be written" {
		t.Errorf("dropped Description: reason %q", reason)
	}

	fewerHashes := suiteInput()
	fewerHashes.HashTypes = []string{"sha256"}
	if reason := current(t, publishSuite(t, suiteInput(), key), fewerHashes, key); reason != "Release has MD5Sum, which would not be written" {
		t.Errorf("dropped hash types: reason %q", reason)
	}
	if reason := current(t, publishSuite(t, fewerHashes, key), suiteInput(), key); reason != "main/binary-amd64/Packages lists no MD5Sum in Release" {
		t.Errorf("added hash types: reason %q", reason)
	}

	noXZ := suiteInput()
	noXZ.Compression.XZ = false
	if reason := current(t, publishSuite(t, suiteInput(), key), noXZ, key); reason != "Release lists main/binary-amd64/Packages.xz, which would not be written" {
		t.Errorf("dropped xz: reason %q", reason)
	}
	if reason := current(t, publishSuite(t, noXZ, key), suiteInput(), key); reason != "Release does not list main/binary-amd64/Packages.xz" {
		t.Errorf("added xz: reason %q", reason)
	}
}

func TestSuiteCurrentFindsTamperedFile(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	sink.set("root/dists/trixie/main/binary-amd64/Packages.zst", []byte("not the index"))
	reason := current(t, sink, in, key)
	if !strings.HasPrefix(reason, "main/binary-amd64/Packages.zst has size") {
		t.Fatalf("tampered file not found: %q", reason)
	}

	sink = publishSuite(t, in, key)
	data, _ := sink.files["root/dists/trixie/main/binary-amd64/Packages"]
	flipped := append([]byte(nil), data...)
	flipped[0] ^= 0x20
	sink.set("root/dists/trixie/main/binary-amd64/Packages", flipped)
	reason = current(t, sink, in, key)
	if !strings.HasPrefix(reason, "main/binary-amd64/Packages has MD5Sum") {
		t.Fatalf("same-size tampered file not found: %q", reason)
	}
}

func TestSuiteCurrentRejectsSignaturesByAnotherKey(t *testing.T) {
	key, other := newTestKey(t), newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	if reason := current(t, sink, in, other); !strings.HasPrefix(reason, "InRelease: ") {
		t.Fatalf("InRelease by another key accepted: %q", reason)
	}

	release := sink.files["root/dists/trixie/Release"]
	sig, err := other.SignDetached(release)
	if err != nil {
		t.Fatal(err)
	}
	sink.set("root/dists/trixie/Release.gpg", sig)
	if reason := current(t, sink, in, key); !strings.HasPrefix(reason, "Release.gpg: ") {
		t.Fatalf("Release.gpg by another key accepted: %q", reason)
	}
}

func TestSuiteCurrentFindsReleaseDifferentFromInRelease(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	release := sink.files["root/dists/trixie/Release"]
	sink.set("root/dists/trixie/Release", bytes.Replace(release, []byte("Origin: MyOrg"), []byte("Origin: Other"), 1))
	if reason := current(t, sink, in, key); reason != "InRelease signs a different Release" {
		t.Fatalf("Release not matching InRelease accepted: %q", reason)
	}
}

// A Release that is signed by the right key and consistent with its files
// but lists one more file than the run would write is republished.
func TestSuiteCurrentFindsExtraListedFile(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	paras, err := apt.ParseParagraphs(bytes.NewReader(sink.files["root/dists/trixie/Release"]))
	if err != nil || len(paras) != 1 {
		t.Fatalf("parse Release: %v, %d paragraphs", err, len(paras))
	}
	p := paras[0]
	p.Set("SHA256", p.Get("SHA256")+"\n "+strings.Repeat("0", 64)+" 1 main/binary-amd64/Extra")
	release, err := apt.StanzaString(p)
	if err != nil {
		t.Fatal(err)
	}
	inRelease, err := key.SignInline([]byte(release))
	if err != nil {
		t.Fatal(err)
	}
	releaseGpg, err := key.SignDetached([]byte(release))
	if err != nil {
		t.Fatal(err)
	}
	sink.set("root/dists/trixie/Release", []byte(release))
	sink.set("root/dists/trixie/InRelease", inRelease)
	sink.set("root/dists/trixie/Release.gpg", releaseGpg)
	if reason := current(t, sink, in, key); reason != "Release lists main/binary-amd64/Extra, which would not be written" {
		t.Fatalf("extra listed file accepted: %q", reason)
	}
}

func TestSuiteCurrentReportsReadErrors(t *testing.T) {
	key := newTestKey(t)
	in := suiteInput()
	sink := publishSuite(t, in, key)
	for _, rel := range []string{
		"root/dists/trixie/Release",
		"root/dists/trixie/InRelease",
		"root/dists/trixie/Release.gpg",
		"root/dists/trixie/main/binary-amd64/Packages.gz",
	} {
		reason, err := publish.SuiteCurrent(context.Background(), failingSource{fakeSink: sink, failOpen: rel}, "root", in, key)
		if !errors.Is(err, errDenied) || reason != "" {
			t.Errorf("open %s denied: reason %q, err %v", rel, reason, err)
		}
	}
	for _, rel := range []string{"root/dists/trixie/Release", "root/dists/trixie/main/binary-amd64/Packages.gz"} {
		reason, err := publish.SuiteCurrent(context.Background(), failingSource{fakeSink: sink, failRead: rel}, "root", in, key)
		if !errors.Is(err, errDenied) || reason != "" {
			t.Errorf("read %s failed: reason %q, err %v", rel, reason, err)
		}
	}
	var byHash string
	for _, rel := range keysOf(sink.files) {
		if strings.Contains(rel, "/by-hash/") {
			byHash = rel
			break
		}
	}
	reason, err := publish.SuiteCurrent(context.Background(), failingSource{fakeSink: sink, failStat: byHash}, "root", in, key)
	if !errors.Is(err, errDenied) || reason != "" {
		t.Errorf("stat %s denied: reason %q, err %v", byHash, reason, err)
	}
}
