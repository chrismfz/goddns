// Package backup writes one self-checking archive of everything needed to
// rebuild a goddns + BIND host: the BIND config and every zone file BIND
// serves (dynamic zones with their journals), goddns's config and state
// (consistent SQLite copies via VACUUM INTO, the MFA key), and any extra
// paths the operator lists (sshd, users, certificates, ...).
//
// Each archive carries a MANIFEST (sha256 + size per file); Run re-reads the
// finished archive against it before renaming it into place, so a backup
// that exists is one that can be read. Old archives are pruned by name
// (only ours: <prefix>YYYYMMDD-HHMMSS.tar.gz), never anything else in the
// directory.
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Options says what goes into a backup and where it goes.
type Options struct {
	Dest   string // directory the archive is written to
	Keep   int    // archives kept (older ones of ours are removed); <=0: keep all
	Prefix string // archive name prefix (default "goddns-")

	Required []string // files/dirs that must exist (named.conf, ...): missing -> error
	Optional []string // files/dirs included when present (zone files, extras): missing -> a warning
	DBs      []string // SQLite databases, copied consistently (VACUUM INTO) and integrity-checked

	Version string           // goddns version, for the manifest
	Now     func() time.Time // tests
}

// Result describes a written backup.
type Result struct {
	Path     string
	Files    int
	Bytes    int64 // archive size
	Warnings []string
	Pruned   []string
}

const manifestName = "MANIFEST"

// entry is one file going into the archive.
type entry struct {
	name  string // path inside the archive (no leading /)
	src   string // where to read it from
	link  string // symlink target ("" for a regular file)
	mode  fs.FileMode
	mtime time.Time
}

func (o *Options) prefix() string {
	if o.Prefix == "" {
		return "goddns-"
	}
	return o.Prefix
}

// Run writes one backup archive into o.Dest and prunes old ones.
func Run(o Options) (*Result, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if o.Dest == "" {
		return nil, errors.New("backup: no destination directory")
	}
	if err := os.MkdirAll(o.Dest, 0o700); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	res := &Result{}
	tmpDir, err := os.MkdirTemp("", "goddns-backup-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	var entries []entry
	seen := map[string]bool{}
	add := func(src string, required bool) error {
		n, w, err := collect(src, seen)
		if err != nil {
			if required {
				return fmt.Errorf("backup: %s: %w", src, err)
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", src, err))
			return nil
		}
		entries = append(entries, n...)
		res.Warnings = append(res.Warnings, w...)
		return nil
	}
	for _, p := range o.Required {
		if err := add(p, true); err != nil {
			return nil, err
		}
	}
	for _, p := range o.Optional {
		if err := add(p, false); err != nil {
			return nil, err
		}
	}
	for i, db := range o.DBs {
		if _, err := os.Stat(db); errors.Is(err, fs.ErrNotExist) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: not present", db))
			continue
		}
		copyPath := filepath.Join(tmpDir, fmt.Sprintf("db-%d.sqlite", i))
		if err := snapshotDB(db, copyPath); err != nil {
			return nil, fmt.Errorf("backup: %s: %w", db, err)
		}
		name := archiveName(db)
		seen[name] = true
		fi, _ := os.Stat(db)
		entries = append(entries, entry{name: name, src: copyPath, mode: fi.Mode().Perm(), mtime: fi.ModTime()})
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].name < entries[b].name })

	stamp := now().Format("20060102-150405")
	final := filepath.Join(o.Dest, o.prefix()+stamp+".tar.gz")
	tmp := filepath.Join(o.Dest, "."+o.prefix()+stamp+".tar.gz.tmp")
	defer os.Remove(tmp)

	manifest, err := writeArchive(tmp, entries, o.Version, now(), res.Warnings)
	if err != nil {
		return nil, fmt.Errorf("backup: write: %w", err)
	}
	if _, err := Verify(tmp); err != nil {
		return nil, fmt.Errorf("backup: the written archive doesn't verify: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	fi, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	res.Path, res.Files, res.Bytes = final, len(manifest), fi.Size()
	res.Pruned, err = prune(o.Dest, o.prefix(), o.Keep)
	if err != nil {
		res.Warnings = append(res.Warnings, "prune: "+err.Error())
	}
	return res, nil
}

// archiveName is a path inside the archive: the absolute path without "/".
func archiveName(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	return strings.TrimPrefix(filepath.ToSlash(abs), "/")
}

// collect lists p (a file, a symlink, or a directory tree). Sockets, devices
// and other special files are skipped with a warning.
func collect(p string, seen map[string]bool) ([]entry, []string, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	var out []entry
	var warns []string
	one := func(path string, fi fs.FileInfo) {
		name := archiveName(path)
		if seen[name] {
			return
		}
		seen[name] = true
		switch {
		case fi.Mode().IsRegular():
			out = append(out, entry{name: name, src: path, mode: fi.Mode().Perm(), mtime: fi.ModTime()})
		case fi.Mode()&fs.ModeSymlink != 0:
			t, err := os.Readlink(path)
			if err != nil {
				warns = append(warns, fmt.Sprintf("%s: %v", path, err))
				return
			}
			out = append(out, entry{name: name, link: t, mode: fi.Mode().Perm(), mtime: fi.ModTime()})
		case fi.IsDir():
		default:
			warns = append(warns, fmt.Sprintf("%s: skipped (not a regular file)", path))
		}
	}
	if !fi.IsDir() {
		one(p, fi)
		return out, warns, nil
	}
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", path, err))
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", path, err))
			return nil
		}
		one(path, info)
		return nil
	})
	return out, warns, err
}

// snapshotDB writes a consistent copy of a (possibly live, WAL-mode) SQLite
// database with VACUUM INTO and checks the copy's integrity.
func snapshotDB(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, dst); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	cp, err := sql.Open("sqlite", "file:"+dst+"?mode=ro")
	if err != nil {
		return err
	}
	defer cp.Close()
	var ok string
	if err := cp.QueryRow(`PRAGMA integrity_check`).Scan(&ok); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if ok != "ok" {
		return fmt.Errorf("integrity check of the copy: %s", ok)
	}
	return nil
}

// manifestLine is "sha256  size  name" (a symlink: "-> target  0  name").
type manifestLine struct {
	sum  string
	size int64
	name string
}

func writeArchive(path string, entries []entry, version string, when time.Time, warnings []string) ([]manifestLine, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	var lines []manifestLine
	for _, e := range entries {
		if e.link != "" {
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: e.name, Linkname: e.link,
				Mode: int64(e.mode), ModTime: e.mtime}); err != nil {
				return nil, err
			}
			lines = append(lines, manifestLine{"-> " + e.link, 0, e.name})
			continue
		}
		sum, size, err := addFile(tw, e)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.src, err)
		}
		lines = append(lines, manifestLine{sum, size, e.name})
	}

	host, _ := os.Hostname()
	var m strings.Builder
	fmt.Fprintf(&m, "# goddns backup\n# host %s\n# time %s\n# goddns %s\n# files %d\n",
		host, when.UTC().Format(time.RFC3339), version, len(lines))
	for _, w := range warnings {
		fmt.Fprintf(&m, "# warning %s\n", strings.ReplaceAll(w, "\n", " "))
	}
	for _, l := range lines {
		fmt.Fprintf(&m, "%s  %d  %s\n", l.sum, l.size, l.name)
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: manifestName, Mode: 0o600,
		Size: int64(m.Len()), ModTime: when}); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(tw, m.String()); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	return lines, f.Close()
}

func addFile(tw *tar.Writer, e entry) (string, int64, error) {
	src, err := os.Open(e.src)
	if err != nil {
		return "", 0, err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return "", 0, err
	}
	// The size is fixed in the header before the copy: a file that grows
	// meanwhile (a live log, a journal) is cut at that size, one that
	// shrinks is an error — never a corrupt archive.
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: e.name, Mode: int64(e.mode),
		Size: fi.Size(), ModTime: e.mtime}); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(src, fi.Size()))
	if err != nil {
		return "", 0, err
	}
	if n != fi.Size() {
		return "", 0, fmt.Errorf("changed while reading (%d of %d bytes)", n, fi.Size())
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Manifest is a verified archive's contents.
type Manifest struct {
	Header   []string // the "# ..." lines (host, time, version, warnings)
	Files    []string // archive paths, sorted
	Warnings []string
}

// Verify reads an archive end to end and checks every file against its
// MANIFEST (sha256 and size), and that nothing is missing or extra.
func Verify(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	got := map[string]manifestLine{}
	var manifest string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			got[hdr.Name] = manifestLine{"-> " + hdr.Linkname, 0, hdr.Name}
		case tar.TypeReg:
			if hdr.Name == manifestName {
				b, err := io.ReadAll(tr)
				if err != nil {
					return nil, err
				}
				manifest = string(b)
				continue
			}
			h := sha256.New()
			n, err := io.Copy(h, tr)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", hdr.Name, err)
			}
			got[hdr.Name] = manifestLine{hex.EncodeToString(h.Sum(nil)), n, hdr.Name}
		default:
			return nil, fmt.Errorf("%s: unexpected entry type %c", hdr.Name, hdr.Typeflag)
		}
	}
	if manifest == "" {
		return nil, errors.New("no MANIFEST in the archive")
	}
	m := &Manifest{}
	want := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(manifest))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "# ") {
			m.Header = append(m.Header, strings.TrimPrefix(line, "# "))
			if w, ok := strings.CutPrefix(line, "# warning "); ok {
				m.Warnings = append(m.Warnings, w)
			}
			continue
		}
		parts := strings.SplitN(line, "  ", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("bad MANIFEST line %q", line)
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad MANIFEST line %q", line)
		}
		name := parts[2]
		g, ok := got[name]
		if !ok {
			return nil, fmt.Errorf("%s: in the MANIFEST but not in the archive", name)
		}
		if g.sum != parts[0] || g.size != size {
			return nil, fmt.Errorf("%s: doesn't match the MANIFEST", name)
		}
		want[name] = true
		m.Files = append(m.Files, name)
	}
	for name := range got {
		if !want[name] {
			return nil, fmt.Errorf("%s: in the archive but not in the MANIFEST", name)
		}
	}
	sort.Strings(m.Files)
	return m, nil
}

// prune removes our oldest archives beyond keep. Only names this package
// writes are considered; anything else in dest is left alone.
func prune(dest, prefix string, keep int) ([]string, error) {
	if keep <= 0 {
		return nil, nil
	}
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `\d{8}-\d{6}\.tar\.gz$`)
	ents, err := os.ReadDir(dest)
	if err != nil {
		return nil, err
	}
	var ours []string
	for _, e := range ents {
		if e.Type().IsRegular() && re.MatchString(e.Name()) {
			ours = append(ours, e.Name())
		}
	}
	sort.Strings(ours) // the timestamp sorts chronologically
	var removed []string
	for len(ours) > keep {
		p := filepath.Join(dest, ours[0])
		if err := os.Remove(p); err != nil {
			return removed, err
		}
		removed = append(removed, ours[0])
		ours = ours[1:]
	}
	return removed, nil
}
