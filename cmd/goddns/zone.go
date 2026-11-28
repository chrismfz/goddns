package main

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/history"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/service"
)

// cmdZoneHistory handles `goddns zone <name> -history` (list snapshots) and
// `-diff` (show the change in the most recent snapshot). Read-only: it only
// reads the snapshots the serve loop has stored.
func cmdZoneHistory(name, cfgPath string, list bool) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	st := openStore(cfg)
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()

	if list {
		snaps, err := st.SnapshotList(name, 0)
		if err != nil {
			fatal("history: %v", err)
		}
		if len(snaps) == 0 {
			fmt.Printf("no snapshots for %s yet (serve captures them; history_interval=%ds)\n", name, cfg.HistoryInterval)
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "SERIAL\tTAKEN\tID")
		for _, s := range snaps {
			fmt.Fprintf(w, "%d\t%s\t%d\n", s.Serial, s.TakenAt.Format("2006-01-02 15:04"), s.ID)
		}
		w.Flush()
		fmt.Printf("\n%d snapshots. See the latest change: goddns zone %s -diff\n", len(snaps), name)
		return
	}

	snaps, err := st.SnapshotList(name, 2)
	if err != nil {
		fatal("history: %v", err)
	}
	if len(snaps) < 2 {
		fmt.Printf("need at least two snapshots of %s to diff (have %d)\n", name, len(snaps))
		return
	}
	newer, okN, errN := st.SnapshotByID(snaps[0].ID)
	older, okO, errO := st.SnapshotByID(snaps[1].ID)
	if errN != nil || errO != nil {
		fatal("history: %v", cmp.Or(errN, errO))
	}
	if !okN || !okO {
		fmt.Println("snapshots changed while reading (pruned concurrently) — try again")
		return
	}
	added, removed := history.Diff(older.Content, newer.Content)
	// The SOA serial bumps on every change, so its line always differs — drop
	// it from the diff (the serial transition is already in the header).
	added, removed = history.DropSOA(added), history.DropSOA(removed)
	fmt.Printf("zone %s: serial %d → %d   (%s → %s)\n\n",
		name, older.Serial, newer.Serial,
		older.TakenAt.Format("2006-01-02 15:04"), newer.TakenAt.Format("2006-01-02 15:04"))
	for _, l := range removed {
		fmt.Printf("- %s\n", l)
	}
	for _, l := range added {
		fmt.Printf("+ %s\n", l)
	}
	if len(added) == 0 && len(removed) == 0 {
		fmt.Println("(no record changes between these two snapshots)")
	}
}

// cmdZone is the read-only per-zone viewer: it pulls the LIVE zone contents
// from BIND via AXFR (journal-merged, so it shows exactly what the server
// answers, not a possibly-stale zone file) and prints every record. With
// -export it emits a loadable zone-file snapshot, handy as a backup. It never
// writes anything.
// cmdZoneEnable / disable turn in-place editing of a static master zone on or
// off: the same service call the admin UI makes, run directly as root (no
// zoned round trip). Enable runs the preflight (static master, not dynamic, real
// file, not a symlink, not panel-managed, parses) and adds the zone to
// editable_zones_file; goddns.conf is never touched.
//
//	goddns zone enable <zone> [-y]
//	goddns zone disable <zone> [-y]
func cmdZoneEditable(sub string, args []string) {
	fs := flag.NewFlagSet("zone "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	yes := fs.Bool("y", false, "apply without the confirmation prompt")
	fs.Parse(flagsFirst(args, "-config", "--config"))
	if fs.NArg() != 1 {
		fatal("usage: goddns zone %s <zone> [-y] [-config path]", sub)
	}
	zone := fs.Arg(0)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("config: %v", err)
	}
	cfg.ZonedSocket = "" // the console is root: act directly, not through the helper
	st := openStore(cfg)
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()
	svc := service.New(func() *config.Config { return cfg }, st)
	logf, closeLog := cliAuditLog(cfg)
	defer closeLog()
	svc.Logf = logf
	a := cliActor()
	on := sub == "enable"

	p, err := svc.ZoneSetEditable(a, zone, on, false)
	check(err)
	if !p.Changed {
		fmt.Printf("%s is already %sd for in-place editing — nothing to do.\n", p.Zone, sub)
		return
	}
	if on {
		fmt.Printf("%s is a static master zone goddns can edit in place (file: %s).\n", p.Zone, p.File)
		fmt.Printf("Enabling adds it to %s; then the admin UI and `goddns record` edit it\n"+
			"in place (checkzone + backup + rndc reload).\n", p.List)
	} else {
		fmt.Printf("Disabling removes %s from %s: it becomes read-only in goddns.\n", p.Zone, p.List)
	}
	if len(p.Stale) > 0 {
		fmt.Printf("note: also listed but not served by named.conf now: %s (kept; `goddns zone disable <zone>` if gone for good)\n",
			strings.Join(p.Stale, ", "))
	}
	if !*yes && !confirmPrompt(sub+" "+p.Zone+"?") {
		fmt.Println("aborted")
		return
	}
	_, err = svc.ZoneSetEditable(a, zone, on, true)
	check(err)
	fmt.Printf("%sd %s\n", sub, p.Zone)
}

func fileEditor(cfg *config.Config) *filezone.Editor { return service.FileEditor(cfg) }

func loadCfgArg(args []string, usage string, n int) (*config.Config, []string) {
	fs := flag.NewFlagSet("zone", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	fs.Parse(args)
	rest := fs.Args()
	if len(rest) != n {
		fatal("%s", usage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	return cfg, rest
}

func printRawDiff(res *filezone.Result) {
	for _, l := range res.Removed {
		fmt.Printf("- %s\n", l)
	}
	for _, l := range res.Added {
		fmt.Printf("+ %s\n", l)
	}
}

// cmdZoneExport prints an enabled static zone's current file (raw, with comments)
// to stdout — the faithful backup/round-trip source for `zone import`.
func cmdZoneExport(args []string) {
	cfg, rest := loadCfgArg(args, "usage: goddns zone export <zone>", 1)
	data, err := fileEditor(cfg).ReadRaw(rest[0])
	if err != nil {
		fatal("%v", err)
	}
	os.Stdout.Write(data)
}

// cmdZoneImport replaces an enabled static zone's file with the contents of a
// file (raw whole-file mode): checkzone + diff + confirm, then the locked
// backup/atomic-write/reload pipeline.
func cmdZoneImport(args []string) {
	fs := flag.NewFlagSet("zone import", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	yes := fs.Bool("y", false, "apply without the confirmation prompt")
	fs.Parse(args)
	rest := fs.Args()
	if len(rest) != 2 {
		fatal("usage: goddns zone import <zone> <file>")
	}
	zone, file := rest[0], rest[1]
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	content, err := os.ReadFile(file)
	if err != nil {
		fatal("read %s: %v", file, err)
	}
	ed := fileEditor(cfg)
	res, base, err := ed.PreviewRaw(zone, content)
	if err != nil {
		fatal("%v", err)
	}
	printRawDiff(res)
	if len(res.Added) == 0 && len(res.Removed) == 0 {
		fmt.Println("(no record changes; only the serial would bump)")
	}
	if !*yes && !confirmPrompt("replace "+zone+" with "+file+"?") {
		fmt.Println("aborted")
		return
	}
	res, err = ed.ReplaceRaw(zone, content, base)
	if err != nil {
		fatal("import: %v", err)
	}
	fmt.Printf("imported %s into %s (serial %d) — backup %s\n", file, res.File, res.Serial, res.Backup)
}

// cmdZoneEdit opens an enabled static zone's file in $EDITOR (webmin-style raw
// mode), then on save checkzones + diffs + confirms and applies it through the
// locked pipeline. The base captured before editing drives the concurrent-edit
// guard, so a `nano` save during your session is refused, not clobbered.
func cmdZoneEdit(args []string) {
	cfg, rest := loadCfgArg(args, "usage: goddns zone edit <zone>", 1)
	zone := rest[0]
	ed := fileEditor(cfg)
	base, err := ed.ReadRaw(zone)
	if err != nil {
		fatal("%v", err)
	}
	tmp, err := os.CreateTemp("", "goddns-"+strings.ReplaceAll(zone, "/", "_")+"-*.zone")
	if err != nil {
		fatal("%v", err)
	}
	// On a normal return (success / no-change / abort) the temp is removed; on a
	// fatal (checkzone/apply error) os.Exit skips this defer, so the operator's
	// edit survives — and we print its path below before bailing.
	defer os.Remove(tmp.Name())
	tmp.Write(base)
	tmp.Close()

	// $EDITOR may carry args (e.g. "code -w"); split it as argv, not shell.
	ed0 := strings.Fields(cmp.Or(os.Getenv("EDITOR"), os.Getenv("VISUAL"), "vi"))
	c := exec.Command(ed0[0], append(ed0[1:], tmp.Name())...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		fatal("editor %q: %v", ed0, err)
	}
	edited, err := os.ReadFile(tmp.Name())
	if err != nil {
		fatal("%v", err)
	}
	if bytes.Equal(edited, base) {
		fmt.Println("no changes")
		return
	}
	res, _, err := ed.PreviewRaw(zone, edited)
	if err != nil {
		fmt.Fprintf(os.Stderr, "your edit is preserved at %s\n", tmp.Name())
		fatal("%v", err)
	}
	printRawDiff(res)
	if !confirmPrompt("apply your edit to " + zone + "?") {
		fmt.Println("aborted")
		return
	}
	res, err = ed.ReplaceRaw(zone, edited, base)
	if err != nil {
		fmt.Fprintf(os.Stderr, "your edit is preserved at %s\n", tmp.Name())
		fatal("apply: %v", err)
	}
	fmt.Printf("edited %s (serial %d) — backup %s\n", res.File, res.Serial, res.Backup)
}

func cmdZone(args []string) {
	// Phase-4 file-edit subcommands for enabled static zones.
	if len(args) >= 1 {
		switch args[0] {
		case "enable", "disable":
			cmdZoneEditable(args[0], args[1:])
			return
		case "export":
			cmdZoneExport(args[1:])
			return
		case "import":
			cmdZoneImport(args[1:])
			return
		case "edit":
			cmdZoneEdit(args[1:])
			return
		case "create", "delete":
			cmdZoneManage(args[0], args[1:])
			return
		case "init":
			cmdZoneInit(args[1:])
			return
		}
	}

	// The zone name is the first positional arg; allow it before the flags.
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}

	fs := flag.NewFlagSet("zone", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "goddns config (for dns_server + TSIG keys)")
	namedConf := fs.String("named-conf", "", "named.conf path (default: from goddns.conf / /etc/named.conf)")
	server := fs.String("server", "", "DNS server to AXFR from (default: dns_server from goddns.conf)")
	keyName := fs.String("key", "", "force a specific named.conf TSIG key for the transfer")
	export := fs.Bool("export", false, "print a zone-file snapshot (loadable backup) instead of a table")
	check := fs.Bool("check", false, "also probe each apex nameserver live for the SOA serial they serve")
	histList := fs.Bool("history", false, "list stored history snapshots for the zone")
	histDiff := fs.Bool("diff", false, "show what changed in the most recent snapshot (vs the previous)")
	fs.Parse(args)
	if name == "" {
		name = fs.Arg(0)
	}
	if name == "" {
		fatal("usage: goddns zone <name> [-export|-check|-history|-diff] [-server host] [-key name]")
	}

	if *histList || *histDiff {
		cmdZoneHistory(name, *cfgPath, *histList)
		return
	}

	var tsigName, srv, nc string
	if cfg, err := config.Load(*cfgPath); err == nil {
		tsigName, srv, nc = cfg.TSIGName, cfg.DNSServer, cfg.NamedConf
	}
	if *namedConf != "" {
		nc = *namedConf
	}
	if nc == "" {
		nc = "/etc/named.conf"
	}
	if *server != "" {
		srv = *server
	}
	if srv == "" {
		srv = "127.0.0.1:53"
	}

	// The named.conf inventory gives us the zone's dynamic flag and the TSIG
	// keys (with secrets) to authenticate the transfer. It's best-effort: if
	// we can't read named.conf we still attempt an unauthenticated AXFR.
	var inv *named.Inventory
	if data, err := named.CheckConf(nc); err == nil {
		inv = named.Parse(data)
	} else {
		inv = &named.Inventory{}
		fmt.Fprintf(os.Stderr, "note: %v (trying unauthenticated AXFR)\n\n", err)
	}
	z := inv.ZoneByName(name)

	records, auth, err := transfer(inv, z, name, srv, tsigName, *keyName)
	if err != nil {
		fatal("%v\n\nIf this is REFUSED, allow the transfer on the server, e.g. in the zone or options:\n  allow-transfer { localhost; };   (goddns runs locally)\nor force a key with -key <name>.", err)
	}

	named.SortZone(records)

	if *export {
		writeExport(os.Stdout, name, srv, auth, z, records)
		return
	}

	printZoneHeader(name, auth, z, records)

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTTL\tTYPE\tDATA")
	for _, row := range named.Rows(records) {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", row.Name, row.TTL, row.Type, row.Data)
	}
	w.Flush()

	printChecks(name, srv, records, *check)
}

// printChecks renders the Tier 1 (offline SOA-vs-NS) findings always, and the
// Tier 2 (live per-nameserver SOA serial) probe when requested.
func printChecks(name, resolver string, records []dns.RR, live bool) {
	mark := map[named.Severity]string{named.OK: "✓", named.Info: "·", named.Warn: "⚠", named.Error: "✗"}
	fmt.Println("\nSOA / NS checks:")
	for _, f := range named.CheckDelegation(name, records) {
		fmt.Printf("  %s %s\n", mark[f.Severity], f.Message)
	}
	if !live {
		fmt.Println("  (add -check to probe each nameserver's live serial)")
		return
	}

	checks := named.CheckNameservers(name, records, resolver)
	if len(checks) == 0 {
		return
	}
	fmt.Println("\nNameservers (live):")
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  NS\tADDRESS\tSERIAL\tSTATUS")
	for _, c := range checks {
		addr, serial, status := "-", "-", "ok"
		if len(c.Addrs) > 0 {
			addr = c.Addrs[0]
		}
		if c.Serial != 0 {
			serial = fmt.Sprintf("%d", c.Serial)
		}
		if !c.OK {
			if status = c.Note; status == "" {
				status = "?"
			}
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", c.Name, addr, serial, status)
	}
	w.Flush()

	agree, seen := named.SerialsAgree(checks)
	switch {
	case len(seen) == 0:
		fmt.Println("  ⚠ no nameserver answered authoritatively")
	case agree:
		for s := range seen {
			fmt.Printf("  ✓ all nameservers agree on serial %d\n", s)
		}
	default:
		fmt.Println("  ✗ SERIAL MISMATCH across nameservers:")
		for _, c := range checks {
			if c.OK {
				fmt.Printf("      %s → %d\n", c.Name, c.Serial)
			}
		}
	}
}

// transfer picks the authentication path: a forced key, or the automatic
// fallback (unauthenticated, then each candidate key from named.conf).
func transfer(inv *named.Inventory, z *named.Zone, name, server, goddnsKey, forceKey string) ([]dns.RR, string, error) {
	if forceKey != "" {
		want := strings.TrimSuffix(forceKey, ".")
		for _, k := range inv.Keys {
			if k.Name == want {
				rrs, err := named.Transfer(name, server, &named.TSIGKey{Name: k.Name, Algo: k.Algorithm, Secret: k.Secret})
				return rrs, `key "` + k.Name + `"`, err
			}
		}
		return nil, "", fmt.Errorf("key %q not found in named.conf", forceKey)
	}
	return named.TransferAuto(name, server, inv.AXFRKeys(z, goddnsKey))
}

// writeExport emits a canonical, loadable zone-file snapshot prefixed with a
// comment header that records what the zone is (dynamic vs static) and how to
// restore it BY HAND — because goddns never writes BIND files, the operator
// re-imports, and the safe procedure differs for dynamic vs static zones.
// The header is all comments (lines starting with ';'), so the file still
// loads cleanly as a zone file.
func writeExport(w io.Writer, name, server, auth string, z *named.Zone, records []dns.RR) {
	path := "/var/named/" + name + ".hosts"
	if z != nil && z.Path != "" {
		path = z.Path
	}

	fmt.Fprintf(w, "; goddns export of zone %s\n", name)
	fmt.Fprintf(w, "; taken %s from %s via AXFR (%s; for a dynamic zone this is journal-merged)\n",
		time.Now().UTC().Format(time.RFC3339), server, auth)
	if soa := named.SOAOf(records); soa != nil {
		fmt.Fprintf(w, "; serial %d, %d records\n", soa.Serial, len(records))
	}
	if signed, n := named.Signed(records); signed {
		fmt.Fprintf(w, ";\n; *** DNSSEC-SIGNED ZONE (%d signing records) ***\n", n)
		fmt.Fprint(w, "; This dump INCLUDES RRSIG/DNSKEY/NSEC(3) records. They expire and are\n")
		fmt.Fprint(w, "; normally generated and rotated by BIND (inline-signing / auto-dnssec),\n")
		fmt.Fprint(w, "; so restoring them by hand is usually WRONG: prefer restoring the\n")
		fmt.Fprint(w, "; UNSIGNED source zone and letting BIND re-sign, or use dnssec tooling.\n")
		fmt.Fprint(w, "; The signatures in this snapshot may already be near expiry.\n")
	}
	fmt.Fprint(w, ";\n; NOTE: this is a record snapshot. Comments / $ORIGIN / $INCLUDE / record\n")
	fmt.Fprint(w, "; ordering from the original source file are NOT preserved (AXFR carries\n")
	fmt.Fprint(w, "; records, not source text). It reloads cleanly as-is.\n;\n")
	fmt.Fprint(w, "; ---- restore by hand (goddns never writes BIND files) ----\n")

	switch {
	case z == nil:
		fmt.Fprintf(w, "; kind: UNKNOWN — %s is not in named.conf. If it's a normal static\n", name)
		fmt.Fprint(w, ";   zone, follow the STATIC steps; if it accepts dynamic updates, the\n")
		fmt.Fprint(w, ";   DYNAMIC steps. Both are below.\n;\n")
		writeStaticRestore(w, name, path)
		fmt.Fprint(w, ";\n")
		writeDynamicRestore(w, name, path)
	case z.Dynamic:
		keys := strings.Join(z.UpdateKeys, ", ")
		if keys == "" {
			keys = z.AllowUpdate
		}
		fmt.Fprintf(w, "; kind: DYNAMIC (updates via: %s)\n;\n", keys)
		writeDynamicRestore(w, name, path)
	default:
		fmt.Fprint(w, "; kind: static (hand-edited zone file)\n;\n")
		writeStaticRestore(w, name, path)
	}
	fmt.Fprint(w, "; ----------------------------------------------------------\n")
	fmt.Fprint(w, "$ORIGIN .\n")

	for _, rr := range records {
		fmt.Fprintln(w, rr.String())
	}
}

func writeStaticRestore(w io.Writer, name, path string) {
	fmt.Fprint(w, "; STATIC restore:\n")
	fmt.Fprintf(w, ";   1. save this file as the zone file, e.g. %s\n", path)
	fmt.Fprintf(w, ";   2. named-checkzone %s %s\n", name, path)
	fmt.Fprintf(w, ";   3. rndc reload %s     (bump the SOA serial first if it refuses)\n", name)
}

func writeDynamicRestore(w io.Writer, name, path string) {
	fmt.Fprint(w, "; DYNAMIC restore — do NOT just overwrite the live file (journal foot-gun):\n")
	fmt.Fprint(w, ";   option A — replace the file, keep the zone dynamic:\n")
	fmt.Fprintf(w, ";     rndc freeze %s\n", name)
	fmt.Fprintf(w, ";     install this snapshot as %s\n", path)
	fmt.Fprintf(w, ";     named-checkzone %s %s\n", name, path)
	fmt.Fprintf(w, ";     rndc thaw %s     (rebuilds; a fresh journal starts on the next update)\n", name)
	fmt.Fprint(w, ";   option B — re-inject records via dynamic update, no freeze:\n")
	fmt.Fprintf(w, ";     nsupdate -k <keyfile>  ->  zone %s; update add <each record>; send\n", name)
}

// printZoneHeader writes the one-line summary: zone kind, dynamic status, the
// update keys, and the SOA serial — the "is this dynamic?" answer up front.
func printZoneHeader(name, auth string, z *named.Zone, records []dns.RR) {
	kind, dyn := "(not in named.conf)", ""
	if z != nil {
		kind = z.Kind()
		if z.Dynamic {
			keys := strings.Join(z.UpdateKeys, ", ")
			if keys == "" {
				keys = z.AllowUpdate
			}
			dyn = "  DYNAMIC (updates: " + keys + ")"
		} else {
			dyn = "  static (hand-edited file)"
		}
	}
	fmt.Printf("zone: %s   [%s]%s\n", name, kind, dyn)
	if soa := named.SOAOf(records); soa != nil {
		fmt.Printf("serial: %d   primary: %s   %d records\n", soa.Serial, strings.TrimSuffix(soa.Ns, "."), len(records))
	} else {
		fmt.Printf("%d records\n", len(records))
	}
	if signed, n := named.Signed(records); signed {
		fmt.Printf("DNSSEC: signed (%d signing records — managed by BIND, not hand-restorable)\n", n)
	}
	fmt.Printf("transfer: %s\n\n", auth)
}
