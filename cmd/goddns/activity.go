package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// cmdActivity shows the audited actions kept in goddns.db, or reads the ones
// of old log files into it.
//
//	goddns activity [-q text] [-user name] [-n 50]
//	goddns activity import /var/log/goddns.log-20261220 /var/log/goddns.log ...
func cmdActivity(args []string) {
	imp := len(args) > 0 && args[0] == "import"
	if imp {
		args = args[1:]
	}
	fs := flag.NewFlagSet("activity", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	q := fs.String("q", "", "only actions with this text (a name, a zone, an address, \"ddns-\")")
	user := fs.String("user", "", "only this login's actions")
	n := fs.Int("n", 50, "how many, newest first (at most 1000)")
	fs.Parse(args)
	if imp == (fs.NArg() == 0) {
		fatal("usage: goddns activity [-q text] [-user name] [-n 50] | activity import <log file>...")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	// read the files before touching the database
	entries, err := readAuditLogs(fs.Args())
	if err != nil {
		fatal("%v — nothing imported", err)
	}
	st := openStore(cfg)
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()
	svc := service.New(func() *config.Config { return cfg }, st)
	if imp {
		added, names, err := svc.ActivityImport(cliActor(), entries)
		if err != nil {
			fatal("import: %v — nothing imported", err)
		}
		fmt.Printf("imported %d new actions; filled in who made %d DynDNS names\n", added, names)
		return
	}
	es, err := svc.Activity(cliActor(), store.AuditFilter{Text: *q, User: *user, Limit: *n})
	if err != nil {
		fatal("%v", err)
	}
	for _, e := range es {
		who := e.User
		if e.Via != "" {
			who += " (" + e.Via + ")"
		}
		fmt.Printf("%s  %-20s %-16s %s %s\n", e.At.Format("2006-01-02 15:04:05"), who, e.Peer, e.Action, e.Detail)
	}
}

// readAuditLogs returns the actions in the files. A line in two of them (a
// copy of a log) is one action; twice in one file it is two.
func readAuditLogs(files []string) ([]store.AuditEntry, error) {
	var out []store.AuditEntry
	have := map[store.AuditEntry]int{}
	for _, f := range files {
		es, err := readAuditLog(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		fmt.Printf("%s: %d actions\n", f, len(es))
		here := map[store.AuditEntry]int{}
		for _, e := range es {
			if here[e]++; here[e] > have[e] {
				have[e]++
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// readAuditLog returns the actions in one log file (gzip if it ends in .gz).
func readAuditLog(path string) ([]store.AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	var out []store.AuditEntry
	// A line may be megabytes (the log keeps a refused record whole): its
	// first 64 KB are far more than is kept of an action.
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, more, err := br.ReadLine()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if e, ok := service.ParseAuditLine(string(line), time.Local); ok {
			out = append(out, e)
		}
		for more && err == nil {
			_, more, err = br.ReadLine()
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
	}
}
