package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/signing"
)

func sha512Of(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// dscFields renders the three checksum fields dsc(5) requires, each
// listing files.
func dscFields(files ...srcFile) string {
	return dscField("Files", md5Of, files...) + dscField("Checksums-Sha1", sha1Of, files...) + dscField("Checksums-Sha256", sha256Of, files...)
}

// editFileLines rewrites every file line of a .dsc as edit returns it.
func editFileLines(dsc string, edit func(digest, size, name string) string) string {
	lines := strings.Split(dsc, "\n")
	for i, l := range lines {
		if f := strings.Fields(l); strings.HasPrefix(l, " ") && len(f) == 3 {
			lines[i] = edit(f[0], f[1], f[2])
		}
	}
	return strings.Join(lines, "\n")
}

// upperDigests upper-cases the digest of every file line in a .dsc.
func upperDigests(dsc string) string {
	return editFileLines(dsc, func(d, sz, n string) string { return " " + strings.ToUpper(d) + " " + sz + " " + n })
}

func TestProcessDscChecksListedFiles(t *testing.T) {
	orig, deb := srcFiles[0], srcFiles[1]
	other := func(f srcFile) srcFile { return srcFile{f.name, []byte(strings.ToUpper(string(f.data)))} }
	md5sha1 := dscField("Files", md5Of, srcFiles...) + dscField("Checksums-Sha1", sha1Of, srcFiles...)
	dpkgNames := []srcFile{{"hello_1.0+dfsg~rc1.orig.tar.xz", orig.data}, {"hello_1:1.0,x=y-1.debian.tar.xz", deb.data}}
	signed := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + dscBody + "\n-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n"
	tabbed := editFileLines(dscBody, func(d, sz, n string) string { return " " + d + "\t" + sz + "\t" + n })
	cases := []struct {
		name  string
		dsc   string
		files []srcFile // written next to the .dsc
		root  []srcFile // written in the source directory above it
		want  string    // "" for a stanza, else part of the error
	}{
		{"complete", dscBody, srcFiles, nil, ""},
		{"with Checksums-Sha512", dscBody + dscField("Checksums-Sha512", sha512Of, srcFiles...), srcFiles, nil, ""},
		{"clearsigned", signed, srcFiles, nil, ""},
		{"names with dpkg's other characters", dscHead + dscFields(dpkgNames...), dpkgNames, nil, ""},
		{"tab-separated lines", tabbed, srcFiles, nil, ""},
		{"form feed separators", editFileLines(dscBody, func(d, sz, n string) string { return " " + d + "\f" + sz + "\f" + n + "\f" }), srcFiles, nil, ""},
		{"tab after the indent", editFileLines(dscBody, func(d, sz, n string) string { return " \t" + d + " " + sz + " " + n }), srcFiles, nil, "malformed line"},
		{"tab as the indent", editFileLines(dscBody, func(d, sz, n string) string { return "\t " + d + " " + sz + " " + n }), srcFiles, nil, ""},
		{"vertical tab and CR separators", editFileLines(dscBody, func(d, sz, n string) string { return " " + d + "\v" + sz + "\r" + n }), srcFiles, nil, ""},
		{"empty-line dot", strings.Replace(dscBody, "Files:\n", "Files:\n .\n", 1), srcFiles, nil, ""},
		{"indented dot", strings.Replace(dscBody, "Files:\n", "Files:\n  .\n", 1), srcFiles, nil, "malformed line"},
		{"dot on the field line", strings.Replace(dscBody, "Files:\n", "Files: .\n", 1), srcFiles, nil, "malformed line"},
		{"blank continuation line", strings.Replace(dscBody, "Files:\n", "Files:\n \t\n", 1), srcFiles, nil, "blank continuation line"},
		{"spaces-only continuation line", strings.Replace(dscBody, "Files:\n", "Files:\n \n", 1), srcFiles, nil, "blank continuation line"},
		{"blank line in another field", strings.Replace(dscBody, "Format:", "Package-List:\n hello deb utils optional arch=any\n \nFormat:", 1), srcFiles, nil, "blank continuation line in Package-List"},
		{"no Source", strings.Replace(dscBody, "Source: hello\n", "", 1), srcFiles, nil, "no Source field"},
		{"upper-case digests", upperDigests(dscBody), srcFiles, nil, "bad digest"},
		{"non-ASCII space", dscHead + md5sha1 + fmt.Sprintf("Checksums-Sha256:\n %x\u00a0%d %s\n %x %d %s\n", sha256Of(orig.data), len(orig.data), orig.name, sha256Of(deb.data), len(deb.data), deb.name),
			srcFiles, nil, "malformed line"},
		{"one-character name", dscHead + dscFields(srcFile{"a", orig.data}), []srcFile{{"a", orig.data}}, nil, "is not a file name"},
		{"short digest", dscHead + md5sha1 + "Checksums-Sha256:\n abc 16 " + orig.name + "\n", srcFiles, nil, "bad digest"},
		{"no Format", strings.Replace(dscBody, "Format: 3.0 (quilt)\n", "", 1), srcFiles, nil, "no Format field"},
		{"no Version", strings.Replace(dscBody, "Version: 1.0-1\n", "", 1), srcFiles, nil, "no Version field"},
		{"no checksum fields", dscHead, srcFiles, nil, "has no Files field"},
		{"no Checksums-Sha1", dscHead + dscField("Files", md5Of, srcFiles...) + dscField("Checksums-Sha256", sha256Of, srcFiles...), srcFiles, nil, "has no Checksums-Sha1 field"},
		{"no Checksums-Sha256", dscHead + md5sha1, srcFiles, nil, "has no Checksums-Sha256 field"},
		{"debian tarball missing", dscBody, []srcFile{orig}, nil, deb.name + " is missing"},
		{"orig tarball missing", dscBody, []srcFile{deb}, nil, orig.name + " is missing"},
		{"files in another directory", dscBody, nil, srcFiles, orig.name + " is missing"},
		{"tarball shorter", dscBody, []srcFile{orig, {deb.name, deb.data[1:]}}, nil, deb.name + " has size"},
		{"tarball longer", dscBody, []srcFile{orig, {deb.name, append([]byte("x"), deb.data...)}}, nil, deb.name + " has size"},
		{"same size, other content", dscBody, []srcFile{orig, other(deb)}, nil, deb.name + " does not match its Files entry"},
		{"only Files wrong", dscHead + dscField("Files", md5Of, orig, other(deb)) + dscField("Checksums-Sha1", sha1Of, srcFiles...) + dscField("Checksums-Sha256", sha256Of, srcFiles...),
			srcFiles, nil, "does not match its Files entry"},
		{"only Checksums-Sha1 wrong", dscHead + dscField("Files", md5Of, srcFiles...) + dscField("Checksums-Sha1", sha1Of, orig, other(deb)) + dscField("Checksums-Sha256", sha256Of, srcFiles...),
			srcFiles, nil, "does not match its Checksums-Sha1 entry"},
		{"only Checksums-Sha256 wrong", dscHead + md5sha1 + dscField("Checksums-Sha256", sha256Of, orig, other(deb)),
			srcFiles, nil, "does not match its Checksums-Sha256 entry"},
		{"only Checksums-Sha512 wrong", dscBody + dscField("Checksums-Sha512", sha512Of, orig, other(deb)), srcFiles, nil, "does not match its Checksums-Sha512 entry"},
		{"name with a directory", dscHead + dscFields(srcFile{"../source/" + orig.name, orig.data}), srcFiles, srcFiles, "is not a file name"},
		{"name ..", dscHead + md5sha1 + "Checksums-Sha256:\n 00 0 ..\n", srcFiles, nil, "is not a file name"},
		{"name .", dscHead + md5sha1 + "Checksums-Sha256:\n 00 0 .\n", srcFiles, nil, "is not a file name"},
		{"hidden name", dscHead + dscFields(srcFile{"." + orig.name, orig.data}), []srcFile{{"." + orig.name, orig.data}}, nil, "is not a file name"},
		{"field lists fewer files", dscHead + md5sha1 + dscField("Checksums-Sha256", sha256Of, orig), srcFiles, nil, "Checksums-Sha256 does not list every file Files lists"},
		{"field lists another file", dscHead + dscField("Files", md5Of, orig) + dscField("Checksums-Sha1", sha1Of, orig) + dscField("Checksums-Sha256", sha256Of, srcFiles...),
			srcFiles, nil, "Checksums-Sha256 lists " + deb.name + ", Files does not"},
		{"fields give other sizes", dscHead + md5sha1 + dscField("Checksums-Sha256", sha256Of, orig, srcFile{deb.name, []byte("x")}), srcFiles, nil, "Checksums-Sha256 gives " + deb.name + " size 1"},
		{"file listed twice", dscHead + dscFields(orig, orig), srcFiles, nil, "lists " + orig.name + " twice"},
		{"malformed line", dscHead + md5sha1 + "Checksums-Sha256:\n 00 " + orig.name + "\n", srcFiles, nil, "malformed line"},
		{"bad size", dscHead + md5sha1 + "Checksums-Sha256:\n 00 -1 " + orig.name + "\n", srcFiles, nil, "bad size"},
		{"size with a sign", dscHead + md5sha1 + fmt.Sprintf("Checksums-Sha256:\n %x +%d %s\n %x %d %s\n", sha256Of(orig.data), len(orig.data), orig.name, sha256Of(deb.data), len(deb.data), deb.name),
			srcFiles, nil, "bad size"},
		{"no files", dscHead + "Files:\nChecksums-Sha1:\nChecksums-Sha256:\n", srcFiles, nil, "lists no files"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			const sub = srcDirPath + "/sub"
			writeLocal(t, root, sub+"/"+dscName, []byte(c.dsc))
			for _, f := range c.files {
				writeLocal(t, root, sub+"/"+f.name, f.data)
			}
			for _, f := range c.root {
				writeLocal(t, root, srcDirPath+"/"+f.name, f.data)
			}
			para, err := processListedDsc(t, localRepo{root: root}, sub+"/"+dscName)
			if c.want == "" {
				if err != nil {
					t.Fatalf("err = %v, want a stanza", err)
				}
				if names := stateFileNames(para.Get("X-Files")); len(names) != len(srcFiles) {
					t.Fatalf("X-Files records %v, want every listed file", names)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one with %q", err, c.want)
			}
			if errors.Is(err, errUnreadable) {
				t.Fatalf("err = %v is errUnreadable; the .dsc must be skipped, not fail the run", err)
			}
		})
	}
}

// processListedDsc lists the source directory the way processCodename
// does and runs processDsc on the .dsc at dscPath.
func processListedDsc(t *testing.T, repo repoFS, dscPath string) (*apt.Paragraph, error) {
	t.Helper()
	ctx := context.Background()
	listed := map[string]diskEntry{}
	if err := repo.walk(ctx, srcDirPath, "", func(rel string, size int64, mtime time.Time) {
		listed[srcDirPath+"/"+rel] = newDiskEntry(size, mtime)
	}); err != nil {
		t.Fatal(err)
	}
	return processDsc(ctx, repo, dscPath, "trixie", "main", strings.TrimPrefix(dscPath, srcDirPath+"/"), listed)
}

// A file stat finds but the listing lacks is missing, so the state never
// records a listed file it cannot track.
func TestProcessDscNeedsListedFiles(t *testing.T) {
	root := t.TempDir()
	writeSourceLocal(t, root)
	repo := localRepo{root: root}
	listed := map[string]diskEntry{}
	if err := repo.walk(context.Background(), srcDirPath, "", func(rel string, size int64, mtime time.Time) {
		listed[srcDirPath+"/"+rel] = newDiskEntry(size, mtime)
	}); err != nil {
		t.Fatal(err)
	}
	delete(listed, srcDirPath+"/"+srcFiles[1].name)
	_, err := processDsc(context.Background(), repo, srcDirPath+"/"+dscName, "trixie", "main", dscName, listed)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), srcFiles[1].name+" is missing") {
		t.Fatalf("err = %v, want the unlisted file reported missing", err)
	}
}

// A .dsc whose own name dpkg refuses, such as a browser's copy, is skipped:
// its name goes into the checksum lines of the stanza.
func TestProcessDscChecksItsOwnName(t *testing.T) {
	root := t.TempDir()
	writeSourceLocal(t, root)
	const copyName = "hello_1.0-1 (1).dsc"
	writeLocal(t, root, srcDirPath+"/"+copyName, []byte(dscBody))
	_, err := processListedDsc(t, noSourceReads{localRepo{root: root}}, srcDirPath+"/"+copyName)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is not a file name") {
		t.Fatalf("err = %v, want the .dsc skipped for its name without reading it", err)
	}
}

// swappedRepo answers open for one path with data, or with err when set,
// as when the file changes after it was listed. A set readErr ends the
// data with that error; statGone makes stat find no file there.
type swappedRepo struct {
	repoFS
	path     string
	data     []byte
	err      error
	readErr  error
	statGone bool
}

func (s swappedRepo) stat(ctx context.Context, rel string) (int64, bool, error) {
	if rel == s.path && s.statGone {
		return 0, false, nil
	}
	return s.repoFS.stat(ctx, rel)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func (s swappedRepo) open(ctx context.Context, rel string) (io.ReadCloser, error) {
	if rel != s.path {
		return s.repoFS.open(ctx, rel)
	}
	if s.err != nil {
		return nil, s.err
	}
	var r io.Reader = bytes.NewReader(s.data)
	if s.readErr != nil {
		r = io.MultiReader(r, errReader{s.readErr})
	}
	return io.NopCloser(r), nil
}

// noSourceReads fails every open of a .dsc or a source tarball.
type noSourceReads struct{ repoFS }

func (n noSourceReads) open(ctx context.Context, rel string) (io.ReadCloser, error) {
	if strings.Contains(rel, ".tar.") || strings.HasSuffix(rel, ".dsc") {
		return nil, fmt.Errorf("%s read again", rel)
	}
	return n.repoFS.open(ctx, rel)
}

// A listed file that cannot be read fails the run. One that is gone or
// changed by the time it is read is skipped.
func TestProcessDscSourceFileReads(t *testing.T) {
	root := t.TempDir()
	writeSourceLocal(t, root)
	repo := localRepo{root: root}
	dscPath := srcDirPath + "/" + dscName
	debRel := srcDirPath + "/" + srcFiles[1].name

	_, err := processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, err: errDenied}, dscPath)
	if !errors.Is(err, errUnreadable) {
		t.Fatalf("denied read: err = %v, want errUnreadable", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, err: fmt.Errorf("%w: %s: denied", errUnreadable, debRel)}, dscPath)
	if !errors.Is(err, errUnreadable) || strings.Count(err.Error(), errUnreadable.Error()) != 1 {
		t.Fatalf("unreadable from the store: err = %v, want it passed on once", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, err: &fs.PathError{Op: "open", Path: debRel, Err: fs.ErrNotExist}}, dscPath)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("gone after listing: err = %v, want the file reported missing", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, statGone: true}, dscPath)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("gone before stat: err = %v, want the file reported missing", err)
	}

	_, err = processListedDsc(t, failingRepo{repoFS: repo, failStat: debRel}, dscPath)
	if !errors.Is(err, errUnreadable) {
		t.Fatalf("denied stat: err = %v, want errUnreadable", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, data: srcFiles[1].data[:5], readErr: errDenied}, dscPath)
	if !errors.Is(err, errUnreadable) {
		t.Fatalf("read failing midway: err = %v, want errUnreadable", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, data: srcFiles[1].data[1:]}, dscPath)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is not the size") {
		t.Fatalf("shorter after listing: err = %v, want a size mismatch", err)
	}

	_, err = processListedDsc(t, swappedRepo{repoFS: repo, path: debRel, data: append(append([]byte(nil), srcFiles[1].data...), 'x')}, dscPath)
	if err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is not the size") {
		t.Fatalf("longer after listing: err = %v, want a size mismatch", err)
	}

	debPath := filepath.Join(root, filepath.FromSlash(debRel))
	if err := os.Remove(debPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nowhere", debPath); err != nil {
		t.Fatal(err)
	}
	if _, err = processListedDsc(t, repo, dscPath); err == nil || errors.Is(err, errUnreadable) || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("dangling symlink: err = %v, want the file reported missing", err)
	}
}

// publishedSources returns the Sources index of main that InRelease lists,
// or "" when it lists none.
func publishedSources(t *testing.T, repo repoFS, keyring openpgp.EntityList) string {
	t.Helper()
	body, _, err := signing.VerifyClearsigned(readRepoFile(t, repo, "dists/trixie/InRelease"), keyring)
	if err != nil {
		t.Fatalf("InRelease does not verify: %v", err)
	}
	rel, err := apt.ParseRelease(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rel.Files["main/source/Sources"]; !ok {
		return ""
	}
	return string(readRepoFile(t, repo, srcDirPath+"/Sources"))
}

// sourceRun runs debrepo on a local repository holding one .deb and
// reports whether main's Sources lists hello.
type sourceRun struct {
	t       *testing.T
	root    string
	repo    localRepo
	key     *signing.Key
	keyring openpgp.EntityList
}

func newSourceRun(t *testing.T) *sourceRun {
	key, keyring := testSigningKey(t)
	root := t.TempDir()
	writeLocal(t, root, "dists/trixie/main/deb/hello_1.0_amd64.deb", buildTestDeb(t, "hello", "1.0", "amd64"))
	return &sourceRun{t: t, root: root, repo: localRepo{root: root}, key: key, keyring: keyring}
}

func (s *sourceRun) run(r repoFS) {
	s.t.Helper()
	s.runForce(r, false)
}

func (s *sourceRun) runForce(r repoFS, force bool) {
	s.t.Helper()
	if err := run(context.Background(), r, "myorg", "MyOrg", "myorg", force, s.key); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sourceRun) published() bool {
	s.t.Helper()
	return strings.Contains(publishedSources(s.t, s.repo, s.keyring), "Package: hello\n")
}

func (s *sourceRun) path(rel string) string { return filepath.Join(s.root, filepath.FromSlash(rel)) }

func (s *sourceRun) touch(rel string, at time.Time) {
	s.t.Helper()
	if err := os.Chtimes(s.path(rel), at, at); err != nil {
		s.t.Fatal(err)
	}
}

func TestRunPublishesSourcePackageOnlyWhileItsFilesMatch(t *testing.T) {
	s := newSourceRun(t)
	writeSourceLocal(t, s.root)
	orig, deb := srcFiles[0], srcFiles[1]
	origRel, debRel := srcDirPath+"/"+orig.name, srcDirPath+"/"+deb.name
	if err := os.Remove(s.path(debRel)); err != nil {
		t.Fatal(err)
	}

	s.run(s.repo)
	if s.published() {
		t.Fatal("published with its debian tarball missing")
	}

	writeLocal(t, s.root, debRel, []byte(strings.ToUpper(string(deb.data))))
	s.run(s.repo)
	if s.published() {
		t.Fatal("published with a debian tarball that does not match")
	}

	writeLocal(t, s.root, debRel, deb.data)
	s.run(s.repo)
	if !s.published() {
		t.Fatal("not published once its files match")
	}
	checkSources(t, s.repo)

	// An unchanged run reads no source file and writes nothing.
	inRelease := readRepoFile(t, s.repo, "dists/trixie/InRelease")
	const oldState = "dists/trixie/main/.debrepo-src.old.zst"
	if _, err := os.Stat(s.path(oldState)); err == nil {
		t.Fatal("source state saved more than once before the unchanged run")
	}
	s.run(noSourceReads{s.repo})
	if !bytes.Equal(readRepoFile(t, s.repo, "dists/trixie/InRelease"), inRelease) {
		t.Fatal("unchanged run published again")
	}
	if _, err := os.Stat(s.path(oldState)); err == nil {
		t.Fatal("unchanged run rewrote the source state")
	}

	// A touched tarball is read once more and publishes nothing.
	s.touch(origRel, time.Now().Add(30*time.Minute))
	s.run(s.repo)
	if !s.published() || !bytes.Equal(readRepoFile(t, s.repo, "dists/trixie/InRelease"), inRelease) {
		t.Fatal("touched tarball dropped the source package or published again")
	}
	s.run(noSourceReads{s.repo})

	if err := os.Remove(s.path(debRel)); err != nil {
		t.Fatal(err)
	}
	s.run(s.repo)
	if s.published() {
		t.Fatal("still published after its debian tarball was removed")
	}

	writeLocal(t, s.root, debRel, deb.data)
	s.run(s.repo)
	if !s.published() {
		t.Fatal("not published again once its debian tarball is back")
	}

	writeLocal(t, s.root, origRel, []byte(strings.ToUpper(string(orig.data))))
	s.touch(origRel, time.Now().Add(2*time.Hour))
	s.run(s.repo)
	if s.published() {
		t.Fatal("still published after its orig tarball changed")
	}
}

// A .dsc below source/ is checked against the files next to it, and an
// unchanged run leaves it alone.
func TestRunSourcePackageInSubdirectory(t *testing.T) {
	s := newSourceRun(t)
	const sub = srcDirPath + "/h/hello"
	writeLocal(t, s.root, sub+"/"+dscName, []byte(dscBody))
	for _, f := range srcFiles {
		writeLocal(t, s.root, sub+"/"+f.name, f.data)
	}
	s.run(s.repo)
	if !s.published() || !strings.Contains(publishedSources(t, s.repo, s.keyring), "Directory: "+sub+"\n") {
		t.Fatalf("source package in %s not published with its Directory", sub)
	}
	s.run(noSourceReads{s.repo})
	if _, err := os.Stat(s.path("dists/trixie/main/.debrepo-src.old.zst")); err == nil {
		t.Fatal("unchanged run rewrote the source state")
	}
}

// A symlinked tarball is tracked by the file it points to.
func TestRunFollowsSymlinkedSourceFiles(t *testing.T) {
	s := newSourceRun(t)
	writeSourceLocal(t, s.root)
	orig := srcFiles[0]
	origRel := srcDirPath + "/" + orig.name
	shared := s.path("shared/" + orig.name)
	writeLocal(t, s.root, "shared/"+orig.name, orig.data)
	if err := os.Remove(s.path(origRel)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, s.path(origRel)); err != nil {
		t.Fatal(err)
	}

	s.run(s.repo)
	if !s.published() {
		t.Fatal("not published with a symlinked orig tarball")
	}
	s.run(noSourceReads{s.repo})

	writeLocal(t, s.root, "shared/"+orig.name, []byte(strings.ToUpper(string(orig.data))))
	s.touch("shared/"+orig.name, time.Now().Add(time.Hour))
	s.run(s.repo)
	if s.published() {
		t.Fatal("still published after the linked orig tarball changed")
	}

	writeLocal(t, s.root, "shared/"+orig.name, orig.data)
	s.touch("shared/"+orig.name, time.Now().Add(2*time.Hour))
	s.run(s.repo)
	if !s.published() {
		t.Fatal("not published again once the linked orig tarball matches")
	}

	if err := os.Remove(shared); err != nil {
		t.Fatal(err)
	}
	s.run(s.repo)
	if s.published() {
		t.Fatal("still published after the linked orig tarball was removed")
	}
}

// Source state saved before debrepo recorded the listed files is checked
// again, not trusted.
func TestRunChecksSourceStateWithoutListedFiles(t *testing.T) {
	ctx := context.Background()
	s := newSourceRun(t)
	writeSourceLocal(t, s.root)
	s.run(s.repo)
	if !s.published() {
		t.Fatal("complete source package not published")
	}

	const compPath = "dists/trixie/main"
	paras, err := loadState(ctx, s.repo, compPath, ".debrepo-src")
	if err != nil || len(paras) != 1 || !paras[0].Has("X-Files") {
		t.Fatalf("source state: %d entries, err %v; want one with X-Files", len(paras), err)
	}
	stripped := apt.NewParagraph()
	for _, k := range paras[0].Keys() {
		if k != "X-Files" {
			stripped.Set(k, paras[0].Get(k))
		}
	}
	if err := saveState(ctx, s.repo, compPath, ".debrepo-src", []*apt.Paragraph{stripped}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.path(srcDirPath + "/" + srcFiles[1].name)); err != nil {
		t.Fatal(err)
	}
	s.run(s.repo)
	if s.published() {
		t.Fatal("old source state trusted although its debian tarball is gone")
	}
}

func newSourceS3(t *testing.T) (*memS3, s3Flags) {
	t.Setenv("TMPDIR", t.TempDir())
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAFROMENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "envsecret")
	fake := newMemS3(t, "repo", map[string]string{"AKIAFROMENV": "envsecret"})
	fake.put("dists/trixie/main/deb/hello_1.0_amd64.deb", buildTestDeb(t, "hello", "1.0", "amd64"))
	fake.put("dists/trixie/main/binary-amd64/", nil)
	return fake, s3Flags{region: "us-east-1", endpoint: fake.srv.URL, pathStyle: true}
}

// A source file the bucket lists but denies fails the codename instead of
// skipping the source package.
func TestRunS3RepositoryAbortsWhenASourceFileCannotBeRead(t *testing.T) {
	ctx := context.Background()
	key, _ := testSigningKey(t)
	fake, flags := newSourceS3(t)
	repo, err := openRepo(ctx, "s3://repo", flags)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, repo, "myorg", "MyOrg", "myorg", false, key); err != nil {
		t.Fatal(err)
	}
	published, _ := fake.get("dists/trixie/InRelease")

	fake.put(srcDirPath+"/"+dscName, []byte(dscBody))
	for _, f := range srcFiles {
		fake.put(srcDirPath+"/"+f.name, f.data)
	}
	fake.denyGet = map[string]bool{srcDirPath + "/" + srcFiles[1].name: true}
	repo, err = openRepo(ctx, "s3://repo", flags)
	if err != nil {
		t.Fatal(err)
	}
	err = run(ctx, repo, "myorg", "MyOrg", "myorg", false, key)
	if err == nil || !strings.Contains(err.Error(), "codenames failed") {
		t.Fatalf("err = %v, want the run to fail", err)
	}
	if now, _ := fake.get("dists/trixie/InRelease"); !bytes.Equal(now, published) {
		t.Fatal("InRelease rewritten by a run that could not read a source file")
	}
}

// A source file absent from the bucket skips the source package without
// downloading any of its files.
func TestRunS3RepositorySkipsSourcePackageWithAnAbsentFile(t *testing.T) {
	ctx := context.Background()
	key, keyring := testSigningKey(t)
	fake, flags := newSourceS3(t)
	fake.put(srcDirPath+"/"+dscName, []byte(dscBody))
	fake.put(srcDirPath+"/"+srcFiles[0].name, srcFiles[0].data)
	repo, err := openRepo(ctx, "s3://repo", flags)
	if err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, repo, "myorg", "MyOrg", "myorg", false, key); err != nil {
		t.Fatal(err)
	}
	if publishedSources(t, repo, keyring) != "" {
		t.Fatal("Sources published for a source package with an absent file")
	}
	for _, k := range fake.getsSeen() {
		if strings.Contains(k, ".tar.") {
			t.Fatalf("downloaded %s of a source package that cannot be published", k)
		}
	}
}

// -force checks every source file again, including one replaced by a file
// of the same size and modification time.
func TestRunForceRechecksSourceFiles(t *testing.T) {
	s := newSourceRun(t)
	writeSourceLocal(t, s.root)
	s.run(s.repo)
	if !s.published() {
		t.Fatal("complete source package not published")
	}
	orig := srcFiles[0]
	origRel := srcDirPath + "/" + orig.name
	mtime := statRepoFile(t, s.root, origRel).ModTime()
	writeLocal(t, s.root, origRel, []byte(strings.ToUpper(string(orig.data))))
	s.touch(origRel, mtime)
	s.run(s.repo)
	if !s.published() {
		t.Fatal("a same-size, same-mtime replacement was noticed without -force; this test needs it unnoticed")
	}
	s.runForce(s.repo, true)
	if s.published() {
		t.Fatal("-force kept a source package whose orig tarball no longer matches")
	}
}

// A symlinked .deb is tracked by its target, so an unchanged run does not
// reprocess it and leaves the state alone.
func TestRunFollowsSymlinkedDeb(t *testing.T) {
	ctx := context.Background()
	key, keyring := testSigningKey(t)
	root := t.TempDir()
	const debRel = "dists/trixie/main/deb/hello_1.0_amd64.deb"
	writeLocal(t, root, "shared/hello_1.0_amd64.deb", buildTestDeb(t, "hello", "1.0", "amd64"))
	if err := os.MkdirAll(filepath.Join(root, "dists/trixie/main/deb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "shared/hello_1.0_amd64.deb"), filepath.Join(root, filepath.FromSlash(debRel))); err != nil {
		t.Fatal(err)
	}
	repo := localRepo{root: root}
	if err := run(ctx, repo, "myorg", "MyOrg", "myorg", false, key); err != nil {
		t.Fatal(err)
	}
	if packages := checkPublished(t, repo, keyring); !stanza(packages, "hello", "1.0") {
		t.Fatalf("symlinked .deb not published:\n%s", packages)
	}
	if err := run(ctx, repo, "myorg", "MyOrg", "myorg", false, key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "dists/trixie/main/.debrepo.old.zst")); err == nil {
		t.Fatal("unchanged run reprocessed the symlinked .deb and rewrote the state")
	}
}
