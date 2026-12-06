package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/debproxy/debproxy/internal/apt"
	"github.com/debproxy/debproxy/internal/signing"
)

// FileSource reads a published tree.
type FileSource interface {
	// Open streams relPath; a missing file is reported with an error
	// wrapping fs.ErrNotExist.
	Open(ctx context.Context, relPath string) (io.ReadCloser, error)
	// Stat reports whether relPath is present and its size, without
	// reading it.
	Stat(ctx context.Context, relPath string) (size int64, present bool, err error)
}

// SuiteCurrent reports whether the suite published under prefix is the one
// GenerateSuite would write for in, apart from the Date in Release and
// the signatures over it. It verifies InRelease and Release.gpg with key,
// compares the Release header with the one releaseHeader builds, checks
// that Release lists exactly the files GenerateSuite would write with
// exactly the configured hash sections, hashes the Packages and Sources
// content built from in against the plain entries, hashes every written
// file against its entry, and checks that the by-hash copy of each
// written file is present with the same size. Compression levels leave
// no trace in the output and are not compared, and neither is the order
// of Release fields or of the lines in a hash section. reason names the
// first difference found and is empty when the suite is current. err
// reports a file that could not be read; a missing file is a reason, not
// an error.
func SuiteCurrent(ctx context.Context, src FileSource, prefix string, in SuiteInput, key *signing.Key) (reason string, err error) {
	distRoot := path.Join(prefix, "dists", in.Codename)

	release, err := readPublished(ctx, src, path.Join(distRoot, "Release"))
	if err != nil {
		return "", err
	}
	if release == nil {
		return "Release missing", nil
	}
	if key != nil {
		keyring, err := key.PublicKeyring()
		if err != nil {
			return "", err
		}
		inRelease, err := readPublished(ctx, src, path.Join(distRoot, "InRelease"))
		if err != nil {
			return "", err
		}
		if inRelease == nil {
			return "InRelease missing", nil
		}
		body, _, verr := signing.VerifyClearsigned(inRelease, keyring)
		if verr != nil {
			return "InRelease: " + verr.Error(), nil
		}
		if !sameText(body, release) {
			return "InRelease signs a different Release", nil
		}
		releaseGpg, err := readPublished(ctx, src, path.Join(distRoot, "Release.gpg"))
		if err != nil {
			return "", err
		}
		if releaseGpg == nil {
			return "Release.gpg missing", nil
		}
		if _, verr := signing.VerifyDetached(release, releaseGpg, keyring); verr != nil {
			return "Release.gpg: " + verr.Error(), nil
		}
	} else {
		for _, name := range []string{"InRelease", "Release.gpg"} {
			if _, present, err := src.Stat(ctx, path.Join(distRoot, name)); err != nil {
				return "", err
			} else if present {
				return name + " would not be written", nil
			}
		}
	}

	rel, perr := apt.ParseRelease(bytes.NewReader(release))
	if perr != nil {
		return "Release: " + perr.Error(), nil
	}
	want := releaseHeader(in)
	for _, k := range want.Keys() {
		if k == "Date" {
			continue
		}
		if got, w := rel.Get(k), strings.TrimSpace(want.Get(k)); got != w {
			return fmt.Sprintf("Release %s is %q, want %q", k, got, w), nil
		}
	}
	listedHashes := activeHashTypes(in.HashTypes)
	for _, k := range rel.Para.Keys() {
		if k == "Date" || want.Has(k) || slices.Contains(listedHashes, hashSectionType(k)) {
			continue
		}
		return "Release has " + k + ", which would not be written", nil
	}

	hashTypes := hashTypesForHashing(in.HashTypes)
	variants := compressionVariants(in.Compression)
	expected := map[string]bool{}
	for _, ix := range suiteIndexes(in) {
		plain, err := streamStanzas(ix.stanzas, hashTypes, nil, nil)
		if err != nil {
			return "", err
		}
		expected[ix.rel] = true
		entry, ok := rel.Files[ix.rel]
		if !ok {
			return "Release does not list " + ix.rel, nil
		}
		if r := compareEntry(entry, plain, listedHashes); r != "" {
			return ix.rel + " " + r + " in Release", nil
		}
		for _, v := range variants {
			vrel := ix.rel + v.suffix
			expected[vrel] = true
			entry, ok := rel.Files[vrel]
			if !ok {
				return "Release does not list " + vrel, nil
			}
			full := path.Join(distRoot, vrel)
			got, err := hashPublished(ctx, src, full, hashTypes)
			if err != nil {
				return "", err
			}
			if got == nil {
				return vrel + " missing", nil
			}
			if r := compareEntry(entry, *got, listedHashes); r != "" {
				return vrel + " " + r, nil
			}
			if in.SkipByHash {
				continue
			}
			byHash := path.Join(distRoot, byHashPath(vrel, got.sha256))
			size, present, err := src.Stat(ctx, byHash)
			if err != nil {
				return "", err
			}
			if !present {
				return byHash + " missing", nil
			}
			if size != got.size {
				return fmt.Sprintf("%s has size %d, want %d", byHash, size, got.size), nil
			}
		}
	}
	listed := make([]string, 0, len(rel.Files))
	for p := range rel.Files {
		listed = append(listed, p)
	}
	sort.Strings(listed)
	for _, p := range listed {
		if !expected[p] {
			return "Release lists " + p + ", which would not be written", nil
		}
	}
	return "", nil
}

// sameText compares a clearsigned body with the file it was made from.
// Clearsigning canonicalizes the text: trailing spaces and tabs go, lines
// end in CRLF and the final line break is not signed.
func sameText(signed, file []byte) bool {
	return bytes.Equal(canonicalText(signed), canonicalText(file))
}

func canonicalText(b []byte) []byte {
	lines := bytes.Split(b, []byte("\n"))
	for i, l := range lines {
		lines[i] = bytes.TrimRight(l, " \t\r")
	}
	return bytes.TrimRight(bytes.Join(lines, []byte("\n")), "\n")
}

// suiteIndex is one index GenerateSuite writes: its path relative to the
// suite root, without a compression suffix, and the stanzas it holds.
type suiteIndex struct {
	rel     string
	stanzas []string
}

// suiteIndexes lists the indexes of in in the order GenerateSuite writes
// them.
func suiteIndexes(in SuiteInput) []suiteIndex {
	comps := append([]string(nil), in.Components...)
	sort.Strings(comps)
	arches := append([]string(nil), in.Architectures...)
	sort.Strings(arches)
	var indexes []suiteIndex
	for _, comp := range comps {
		for _, arch := range arches {
			indexes = append(indexes, suiteIndex{fmt.Sprintf("%s/binary-%s/Packages", comp, arch), in.Stanzas[comp][arch]})
		}
	}
	srcComps := make([]string, 0, len(in.SourceStanzas))
	for comp, stanzas := range in.SourceStanzas {
		if len(stanzas) > 0 {
			srcComps = append(srcComps, comp)
		}
	}
	sort.Strings(srcComps)
	for _, comp := range srcComps {
		indexes = append(indexes, suiteIndex{comp + "/source/Sources", in.SourceStanzas[comp]})
	}
	return indexes
}

// hashSectionType maps a Release hash section to its HashTypes name, or
// returns "" for any other field.
func hashSectionType(field string) string {
	switch field {
	case "MD5Sum":
		return "md5sum"
	case "SHA1":
		return "sha1"
	case "SHA256":
		return "sha256"
	case "SHA512":
		return "sha512"
	}
	return ""
}

// compareEntry reports how a Release entry differs from a hashed file:
// the size, or any of the hash types in listed, each of which the entry
// must carry. It returns "" when they agree.
func compareEntry(entry apt.FileEntry, hf hashedFile, listed []string) string {
	if entry.Size != hf.size {
		return fmt.Sprintf("has size %d, want %d", entry.Size, hf.size)
	}
	for _, t := range listed {
		var name, have, want string
		switch t {
		case "md5sum":
			name, have, want = "MD5Sum", entry.MD5, hf.md5sum
		case "sha1":
			name, have, want = "SHA1", entry.SHA1, hf.sha1
		case "sha256":
			name, have, want = "SHA256", entry.SHA256, hf.sha256
		case "sha512":
			name, have, want = "SHA512", entry.SHA512, hf.sha512
		default:
			continue
		}
		if have == "" {
			return "lists no " + name
		}
		if have != want {
			return "has " + name + " " + have + ", want " + want
		}
	}
	return ""
}

// readPublished returns the content of rel, or nil when it is missing.
func readPublished(ctx context.Context, src FileSource, rel string) ([]byte, error) {
	rc, err := src.Open(ctx, rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rel, err)
	}
	return data, nil
}

// hashPublished hashes rel with hashTypes, or returns nil when it is
// missing.
func hashPublished(ctx context.Context, src FileSource, rel string, hashTypes []string) (*hashedFile, error) {
	rc, err := src.Open(ctx, rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", rel, err)
	}
	defer rc.Close()
	hw, populate := hashWriters(hashTypes)
	var sw sizeWriter
	n, err := io.Copy(io.MultiWriter(append([]io.Writer{&sw}, hw...)...), rc)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rel, err)
	}
	hf := hashedFile{rel: rel, size: n}
	populate(&hf)
	return &hf, nil
}
