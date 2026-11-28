package zonemgr

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/filezone"
)

// The editable-zones file is the UI-managed half of the static-zone edit
// allowlist (the other halves are goddns.conf editable_zones and the managed
// include). It is a plain list, one zone per line, '#' comments — readable by
// the daemon (root:goddns 0640), written only by root: the goddns-zoned helper
// on behalf of the admin UI, or the CLI. Never by the internet-facing daemon,
// so a compromised daemon still can't widen what it may edit without asking
// the helper, which re-runs the enable preflight itself.

const editableHeader = "# goddns: static zones enabled for in-place editing, one per line.\n" +
	"# Managed by `goddns zone enable|disable` and the admin UI (through goddns-zoned).\n" +
	"# Hand edits are fine (comments are kept); goddns re-reads this file on\n" +
	"# every request. Keep it root:goddns 0640 so the daemon can read it.\n"

// Editable-source values: why a zone is editable in place.
const (
	SourceConfig  = "config"  // goddns.conf editable_zones
	SourceManaged = "managed" // a zone goddns created (managed include)
	SourceEnabled = "enabled" // the editable-zones file (UI / zone enable)
)

// ValidZoneName reports whether z (normalized) is a plausible zone name for
// the line-based list: printable ASCII without spaces, '#' or '/', and a
// syntactically valid domain name. It keeps one request (or one list line)
// from ever naming two zones.
func ValidZoneName(z string) bool {
	if z == "" || len(z) > 253 {
		return false
	}
	for i := 0; i < len(z); i++ {
		if c := z[i]; c < 0x21 || c > 0x7e || c == '#' || c == '/' {
			return false
		}
	}
	_, ok := dns.IsDomainName(z)
	return ok
}

// lineZone returns the zone a list line names ("" for a blank or comment
// line, or one that isn't a valid zone name).
func lineZone(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	if z := NormName(line); ValidZoneName(z) {
		return z
	}
	return ""
}

// ReadEditableFile returns the zones listed in the editable-zones file. A
// missing file (or empty path) is no zones; any other read error is an error,
// so a writer never mistakes a file it couldn't read for an empty one. Lines
// that don't name a valid zone are ignored.
func ReadEditableFile(path string) ([]string, error) {
	lines, err := readEditableLines(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range lines {
		if z := lineZone(l); z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	return out, nil
}

// EditableFileProblem returns why the daemon can't use the editable-zones
// file ("" when it is fine or simply absent) — shown in the UI and logged at
// startup, because the allowlist readers treat an unreadable file as empty.
func EditableFileProblem(path string) string {
	if _, err := ReadEditableFile(path); err != nil {
		return fmt.Sprintf("%v — it must be readable by the goddns user (root:goddns 0640)", err)
	}
	return ""
}

func readEditableLines(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

// editLines adds (on) or removes zone z in the raw lines, keeping every
// other line (comments, blank lines, the operator's order) as it was. A new
// file gets the header.
func editLines(lines []string, z string, on bool) []string {
	if len(lines) == 0 {
		lines = strings.Split(strings.TrimSuffix(editableHeader, "\n"), "\n")
	}
	out := make([]string, 0, len(lines)+1)
	for _, l := range lines {
		if lz := lineZone(l); !on && lz == z {
			continue
		}
		out = append(out, l)
	}
	if on {
		out = append(out, z)
	}
	return out
}

// EditableSource says why a zone is on the static-edit allowlist ("" = it
// isn't), checking goddns.conf, then the managed include, then the file.
func EditableSource(configured []string, include, file, zone string) string {
	z := NormName(zone)
	for _, c := range configured {
		if NormName(c) == z {
			return SourceConfig
		}
	}
	if mz, err := ManagedZones(include); err == nil && slices.Contains(mz, z) {
		return SourceManaged
	}
	if fz, err := ReadEditableFile(file); err == nil && slices.Contains(fz, z) {
		return SourceEnabled
	}
	return ""
}

// EditablePlan is what enabling/disabling in-place editing does (or would do).
type EditablePlan struct {
	Zone    string
	File    string   // the zone's file (enable)
	List    string   // the editable-zones file that is changed
	Changed bool     // false: it already was in that state (no write)
	Stale   []string // other listed zones named.conf doesn't serve now (reported, never removed)
}

// SetEditable enables (on) or disables in-place editing of a static master
// zone by adding/removing it in the editable-zones file. Enable runs the same
// preflight as `goddns zone enable` (static master, not dynamic, real file,
// not a symlink, not panel-managed, parses). It refuses to touch a zone that
// is managed (always editable) and to disable one listed in goddns.conf
// (that line still wins); enabling a goddns.conf zone copies it into the list
// so the line can be dropped. apply=false only validates.
func (m *Manager) SetEditable(zone string, on, apply bool) (*EditablePlan, error) {
	z := NormName(zone)
	if !ValidZoneName(z) {
		return nil, refused("zone name %q is not valid", zone)
	}
	if m.EditableFile == "" {
		return nil, refused("editable_zones_file is not set")
	}
	switch EditableSource(m.ConfigEditable, m.Include, "", z) {
	case SourceConfig:
		// Enable copies it into the list, so the goddns.conf line can then be
		// dropped (the migration path). Disable can't: the line still wins.
		if !on {
			return nil, refused("%s is listed in goddns.conf editable_zones — remove it there", z)
		}
	case SourceManaged:
		return nil, refused("%s is a zone goddns created (managed include) — always editable", z)
	}
	p := &EditablePlan{Zone: z, List: m.EditableFile}
	if on {
		fed := &filezone.Editor{NamedConf: m.NamedConf, Inv: m.Inv, HostPanel: m.HostPanel}
		path, err := fed.Preflight(z)
		if err != nil {
			return nil, refused("cannot enable %s for editing: %v", z, err)
		}
		p.File = path
	}
	unlock, err := m.lockName("editable-zones.lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	lines, err := readEditableLines(m.EditableFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", m.EditableFile, err)
	}
	var cur []string
	for _, l := range lines {
		if lz := lineZone(l); lz != "" && !slices.Contains(cur, lz) {
			cur = append(cur, lz)
		}
	}
	has := slices.Contains(cur, z)
	if !on && !has {
		return nil, refused("%s is not enabled for editing", z)
	}
	p.Changed = on != has
	// Report (never remove) other entries named.conf doesn't serve right now:
	// the zone may only be commented out for maintenance, or in a construct
	// the parser misses. A stale entry is harmless on its own — every edit
	// re-runs the resolve/screen checks on the zone as it is then — but the
	// operator should see it and `zone disable` it if it's gone for good.
	if inv, err := m.inventory(); err == nil {
		for _, x := range cur {
			if x != z && inv.ZoneByName(x) == nil {
				p.Stale = append(p.Stale, x)
			}
		}
	}
	if !apply || !p.Changed {
		return p, nil
	}
	if _, err := os.Stat(filepath.Dir(m.EditableFile)); err != nil {
		return nil, fmt.Errorf("editable_zones_file directory: %w", err)
	}
	out := strings.Join(editLines(lines, z, on), "\n") + "\n"
	if err := atomicWrite(m.EditableFile, out); err != nil {
		return nil, fmt.Errorf("write %s: %w", m.EditableFile, err)
	}
	return p, nil
}

// lockName takes an exclusive advisory lock on LockDir/name.
func (m *Manager) lockName(name string) (func(), error) {
	dir := m.LockDir
	if dir == "" {
		dir = "/var/lib/goddns/zonelocks"
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
