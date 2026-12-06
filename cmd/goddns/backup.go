package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/backup"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
)

// cmdBackup writes one verified archive of the BIND config, every zone file
// BIND serves (dynamic ones with their journals), goddns's config and state
// (consistent SQLite copies, the MFA key) and any extra paths, then prunes
// old archives. Run as root (zone files, keys); goddns-backup.timer runs it
// daily. Read-only on everything it backs up.
//
//	goddns backup [-dest dir] [-keep n] [-extra path,path]   (env: GODDNS_BACKUP_DEST/KEEP/EXTRA)
//	goddns backup -verify <archive>                          # check an archive against its MANIFEST, list it
func cmdBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	dest := fs.String("dest", envOr("GODDNS_BACKUP_DEST", "/var/backups/goddns"), "directory for the archives")
	keep := fs.Int("keep", envInt("GODDNS_BACKUP_KEEP", 15), "archives to keep (0 = all)")
	extra := fs.String("extra", os.Getenv("GODDNS_BACKUP_EXTRA"), "more files/dirs to include, comma or space separated")
	verify := fs.String("verify", "", "verify this archive and list it (writes nothing)")
	fs.Parse(args)

	if *verify != "" {
		m, err := backup.Verify(*verify)
		if err != nil {
			fatal("verify %s: %v", *verify, err)
		}
		for _, h := range m.Header {
			fmt.Println("#", h)
		}
		for _, f := range m.Files {
			fmt.Println(f)
		}
		fmt.Printf("OK: %d files match the MANIFEST\n", len(m.Files))
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("config: %v", err)
	}
	opts := backupPlan(cfg, *cfgPath, splitPaths(*extra))
	opts.Dest, opts.Keep, opts.Version = *dest, *keep, Version
	// The overview shows the scheduled backup's last run (the timer's
	// destination, from GODDNS_BACKUP_DEST or the default). A one-off run to a
	// -dest given on the command line (a deploy snapshot) leaves it alone.
	scheduled := true
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "dest" {
			scheduled = false
		}
	})
	status := func(st backup.Status) {
		if !scheduled {
			return
		}
		if err := backup.WriteStatus(filepath.Dir(cfg.DBPath), st); err != nil {
			fmt.Fprintln(os.Stderr, "warning: backup status:", err)
		}
	}
	res, err := backup.Run(opts)
	if err != nil {
		status(backup.Status{Time: time.Now(), Error: err.Error()})
		fatal("%v", err)
	}
	status(backup.Status{Time: time.Now(), OK: true, Path: res.Path, Files: res.Files, Bytes: res.Bytes})
	for _, w := range res.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	for _, p := range res.Pruned {
		fmt.Println("pruned", p)
	}
	fmt.Printf("wrote %s (%d files, %d bytes, verified)\n", res.Path, res.Files, res.Bytes)
	cliAudit(cfg, "backup path=%s files=%d bytes=%d", res.Path, res.Files, res.Bytes)
}

// backupPlan lists what a backup of this host contains.
func backupPlan(cfg *config.Config, cfgPath string, extra []string) backup.Options {
	o := backup.Options{Required: []string{cfg.NamedConf}}
	opt := func(p ...string) {
		for _, x := range p {
			if strings.TrimSpace(x) != "" { // an unset setting is not a path
				o.Optional = append(o.Optional, x)
			}
		}
	}

	// BIND: files named.conf includes (keys, the managed include, ...), the
	// managed include's directory, and every zone file it serves — with the
	// journal of a dynamic zone, where its recent changes live.
	opt(namedIncludes(cfg.NamedConf)...)
	if cfg.ManagedInclude != "" {
		opt(filepath.Dir(cfg.ManagedInclude))
	}
	if data, err := named.CheckConf(cfg.NamedConf); err == nil {
		for _, z := range named.Parse(data).Zones {
			if z.Path == "" || z.Type == "hint" {
				continue
			}
			opt(z.Path)
			if _, err := os.Stat(z.Path + ".jnl"); err == nil {
				opt(z.Path + ".jnl")
			}
		}
	} else {
		// named.conf doesn't parse (mid-edit, a broken include) — exactly
		// when the zone files matter most. Take what's in BIND's directory
		// instead (its top-level files and the dynamic/ and slaves/ trees,
		// not the logs under data/), and say so in the MANIFEST.
		dir := namedDirectory(cfg.NamedConf)
		o.Warnings = append(o.Warnings, fmt.Sprintf("named-checkconf failed (%v): zone files taken from %s instead of BIND's zone list", err, dir))
		opt(namedDirFiles(dir)...)
	}

	// goddns: its config directory (goddns.conf, env, keys, certs, proxy.d,
	// editable-zones), the state that isn't SQLite, and consistent copies
	// of the databases (sessions.db is left out: sessions are disposable).
	opt(filepath.Dir(cfgPath), cfg.EditableZonesFile, cfg.TSIGKeysFile)
	p := accounts.PathsFor(cfg.DBPath)
	stateDir := filepath.Dir(cfg.DBPath)
	opt(p.MFAKey, filepath.Join(stateDir, "admin.secret"), cfg.ACMEStorage)
	o.DBs = []string{cfg.DBPath, p.AuthDB}

	opt(extra...)
	return o
}

var directoryRe = regexp.MustCompile(`(?m)(?:^|[\s{;])directory\s+"([^"]+)"\s*;`) // not managed-keys-directory

// namedDirectory is the options { directory "..." } of named.conf, read as
// text (it is used when named-checkconf can't parse the file); /var/named
// when it isn't found.
func namedDirectory(namedConf string) string {
	if b, err := os.ReadFile(namedConf); err == nil {
		if m := directoryRe.FindStringSubmatch(string(b)); m != nil {
			return m[1]
		}
	}
	return "/var/named"
}

// namedDirFiles lists dir's regular files and its dynamic/ and slaves/
// subtrees — the zone files, without BIND's logs and caches.
func namedDirFiles(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []string{dir} // let the backup report why
	}
	var out []string
	for _, e := range ents {
		switch {
		case e.Type().IsRegular():
			out = append(out, filepath.Join(dir, e.Name()))
		case e.IsDir() && (e.Name() == "dynamic" || e.Name() == "slaves"):
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

var includeRe = regexp.MustCompile(`(?m)^\s*include\s+"([^"]+)"\s*;`)

// namedIncludes returns the files named.conf includes (one level: key files
// and the managed include; named-checkconf -p would inline them).
func namedIncludes(namedConf string) []string {
	b, err := os.ReadFile(namedConf)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range includeRe.FindAllStringSubmatch(string(b), -1) {
		out = append(out, m[1])
	}
	return out
}

func splitPaths(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(k))); err == nil {
		return v
	}
	return def
}
