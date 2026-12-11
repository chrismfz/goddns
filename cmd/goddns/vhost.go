package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/vhostmut"
)

// cmdVhost manages goddns-owned reverse-proxy vhosts as proxy.d/ drop-in
// fragments. It never edits the hand-written goddns.conf (the invariant): a
// vhost defined there is shown read-only and refused for set/del.
//
//	goddns vhost list
//	goddns vhost show <host>
//	goddns vhost set  <host> -upstream URL [flags]
//	goddns vhost set  <host> -redirect URL [-code 301] [-keep-path]
//	goddns vhost del  <host>
func cmdVhost(args []string) {
	if len(args) < 1 {
		vhostUsage()
		os.Exit(2)
	}
	sub := args[0]
	// For host-taking subcommands the host comes right after the subcommand,
	// then the flags — so `vhost set <host> -upstream ...` parses correctly
	// (flag.Parse stops at the first positional).
	var host string
	flagArgs := args[1:]
	switch sub {
	case "set", "show", "del", "rm", "remove":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			fatal("usage: goddns vhost %s <host> ...", sub)
		}
		host, flagArgs = args[1], args[2:]
	}

	fs := flag.NewFlagSet("vhost", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	yes := fs.Bool("y", false, "apply without the confirmation prompt")
	upstream := fs.String("upstream", "", "upstream URL, http(s)://host[:port] (set)")
	redirect := fs.String("redirect", "", "redirect every request to this http(s) URL instead of proxying (set)")
	code := fs.Int("code", 301, "redirect status: 301, 302, 307 or 308 (set, with -redirect)")
	keepPath := fs.Bool("keep-path", false, "redirect: append the request's path and query to the URL (set)")
	allow := fs.String("allow", "", "comma-separated client CIDRs (set)")
	auth := fs.String("auth", "", "comma-separated user:bcrypt-hash basic-auth entries (set)")
	rate := fs.Int("rate", 0, "max requests/sec per client IP, 0 = unlimited (set)")
	verify := fs.Bool("verify", false, "verify the upstream's TLS cert (set)")
	preserve := fs.Bool("preserve-host", false, "keep the inbound Host header (set)")
	disabled := fs.Bool("disabled", false, "keep the vhost but don't serve it (set)")
	fs.Parse(flagArgs)

	// The live config (if it loads) tells set which name the admin UI owns.
	// A config that doesn't load can't be made worse by a fragment, so a
	// load error here only drops that check; list/show/del don't need it.
	cfg, _ := config.Load(*cfgPath)
	ed := vhostmut.ForConfig(*cfgPath, cfg)

	switch sub {
	case "list":
		vhostList(ed)
	case "show":
		vhostShow(ed, host)
	case "set":
		if (*upstream == "") == (*redirect == "") {
			fatal("set needs -upstream (a proxy host) or -redirect (a redirect host), not both")
		}
		rule := config.ProxyRule{
			Upstream:       *upstream,
			Redirect:       *redirect,
			KeepPath:       *keepPath,
			UpstreamVerify: *verify,
			PreserveHost:   *preserve,
			Allow:          splitList(*allow),
			BasicAuth:      splitList(*auth),
			RateLimit:      *rate,
			Disabled:       *disabled,
		}
		if *redirect != "" {
			rule.RedirectCode = *code
		}
		// set replaces the rule, but a disabled host stays disabled unless
		// -disabled=false says otherwise: changing its address mustn't put it
		// back online by the way
		given := false
		fs.Visit(func(f *flag.Flag) { given = given || f.Name == "disabled" })
		if !given {
			if entries, err := ed.List(); err == nil {
				h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
				for _, e := range entries {
					if e.Host == h && e.Managed && e.Rule.Disabled {
						rule.Disabled = true
						fmt.Println("(stays disabled; -disabled=false enables it)")
					}
				}
			}
		}
		if svc, done := vhostService(*cfgPath, cfg); svc != nil {
			defer done()
			vhostSetSvc(svc, host, rule, *yes)
			return
		}
		vhostSet(ed, host, rule, *yes)
	case "del", "rm", "remove":
		if svc, done := vhostService(*cfgPath, cfg); svc != nil {
			defer done()
			vhostDelSvc(svc, host, *yes)
			return
		}
		vhostDel(ed, host, *yes)
	default:
		vhostUsage()
		os.Exit(2)
	}
}

func vhostList(ed *vhostmut.Editor) {
	entries, err := ed.List()
	if err != nil {
		fatal("%v", err)
	}
	if len(entries) == 0 {
		fmt.Println("(no proxy vhosts configured)")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tUPSTREAM\tMANAGED\tSOURCE")
	for _, e := range entries {
		managed := "no"
		src := "goddns.conf"
		if e.Managed {
			managed = "yes"
			src = "proxy.d/" + filepath.Base(e.Source) // <host>.conf, or <host>.conf.disabled
		}
		if e.Rule.Disabled {
			managed += " (disabled)"
		}
		to := e.Rule.Upstream
		if e.Rule.Redirect != "" {
			to = fmt.Sprintf("%d → %s", e.Rule.Code(), e.Rule.Redirect)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Host, to, managed, src)
	}
	tw.Flush()
}

func vhostShow(ed *vhostmut.Editor, host string) {
	entries, err := ed.List()
	if err != nil {
		fatal("%v", err)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, e := range entries {
		if e.Host != host {
			continue
		}
		fmt.Printf("host:           %s\n", e.Host)
		if e.Rule.Redirect != "" {
			fmt.Printf("redirect:       %s (%d, keep_path %t)\n", e.Rule.Redirect, e.Rule.Code(), e.Rule.KeepPath)
		} else {
			fmt.Printf("upstream:       %s\n", e.Rule.Upstream)
			fmt.Printf("upstream_verify: %t\n", e.Rule.UpstreamVerify)
			fmt.Printf("preserve_host:  %t\n", e.Rule.PreserveHost)
		}
		fmt.Printf("disabled:       %t\n", e.Rule.Disabled)
		fmt.Printf("allow:          %s\n", strings.Join(e.Rule.Allow, ", "))
		fmt.Printf("rate_limit:     %d\n", e.Rule.RateLimit)
		fmt.Printf("basic_auth:     %d entr%s\n", len(e.Rule.BasicAuth), plural(len(e.Rule.BasicAuth)))
		fmt.Printf("managed:        %t (%s)\n", e.Managed, e.Source)
		return
	}
	fatal("no vhost %q", host)
}

// vhostService is the service layer for set/del when the config loads, so
// the CLI writes like the UI: same checks, the audit line, and name grants
// cleared on a new or removed host. nil when the config doesn't load (the
// editor-only fallback then can't reach the DB to clear grants: it says so).
func vhostService(cfgPath string, cfg *config.Config) (*service.Service, func()) {
	if cfg == nil {
		fmt.Fprintln(os.Stderr, "warning: the config doesn't load: writing the fragment directly (no audit line, name grants on this host not cleared)")
		return nil, func() {}
	}
	st := openStore(cfg)
	svc := service.New(func() *config.Config { return cfg }, st)
	svc.ConfPath = cfgPath
	logf, closeLog := cliAuditLog(cfg)
	svc.Logf = logf
	return svc, func() {
		closeLog()
		st.Close()
		healDBOwnership(cfg.DBPath)
	}
}

func vhostSetSvc(svc *service.Service, host string, rule config.ProxyRule, yes bool) {
	a := cliActor()
	res, err := svc.VhostSet(a, host, rule, false)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("%s vhost %s -> %s\n\n%s\n", res.Action, res.Host, res.File, res.Fragment)
	if !yes && !confirmPrompt(res.Action+" "+res.Host+"?") {
		fmt.Println("aborted")
		return
	}
	if _, err := svc.VhostSet(a, host, rule, true); err != nil {
		fatal("write: %v", err)
	}
	fmt.Printf("wrote %s — applies within reload_interval, or now with: systemctl reload goddns\n", res.File)
}

func vhostDelSvc(svc *service.Service, host string, yes bool) {
	a := cliActor()
	res, err := svc.VhostRemove(a, host, false)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("remove vhost %s (%s)\n", res.Host, res.File)
	if !yes && !confirmPrompt("remove "+res.Host+"?") {
		fmt.Println("aborted")
		return
	}
	if _, err := svc.VhostRemove(a, host, true); err != nil {
		fatal("remove: %v", err)
	}
	fmt.Printf("removed %s — applies within reload_interval, or now with: systemctl reload goddns\n", res.File)
}

func vhostSet(ed *vhostmut.Editor, host string, rule config.ProxyRule, yes bool) {
	res, err := ed.PreviewSet(host, rule)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("%s vhost %s -> %s\n\n%s\n", res.Action, res.Host, res.File, res.Fragment)
	if !yes && !confirmPrompt(res.Action+" "+res.Host+"?") {
		fmt.Println("aborted")
		return
	}
	if _, err := ed.Set(host, rule); err != nil {
		fatal("write: %v", err)
	}
	fmt.Printf("wrote %s — applies within reload_interval, or now with: systemctl reload goddns\n", res.File)
}

func vhostDel(ed *vhostmut.Editor, host string, yes bool) {
	res, err := ed.PreviewRemove(host)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Printf("remove vhost %s (%s)\n", res.Host, res.File)
	if !yes && !confirmPrompt("remove "+res.Host+"?") {
		fmt.Println("aborted")
		return
	}
	if _, err := ed.Remove(host); err != nil {
		fatal("remove: %v", err)
	}
	fmt.Printf("removed %s — applies within reload_interval, or now with: systemctl reload goddns\n", res.File)
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

func vhostUsage() {
	fmt.Fprintf(os.Stderr, `goddns vhost — manage reverse-proxy vhosts as proxy.d/ fragments

  goddns vhost list                              list vhosts (and whether goddns manages each)
  goddns vhost show <host>                        show one vhost's settings
  goddns vhost set  <host> -upstream URL [flags]  create/replace a managed vhost
  goddns vhost set  <host> -redirect URL [-code 301] [-keep-path]
                                                  a redirect host (a parked domain → the real site)
  goddns vhost del  <host>                         remove a managed vhost

set flags (set replaces the whole vhost):
  -upstream URL     http(s)://host[:port]           (a proxy host; or -redirect)
  -redirect URL     http(s)://host[/path]           (a redirect host; or -upstream)
  -code   N         redirect status 301 | 302 | 307 | 308 (default 301)
  -keep-path        redirect: add the request's path and query to the URL
  -allow  a,b       client CIDRs (e.g. 10.0.0.0/8); empty = open
  -auth   u:h,..    user:bcrypt-hash entries (make with goddns passwd)
  -rate   N         requests/sec per client IP; 0 = unlimited
  -verify           verify the upstream's TLS cert (default off: BMCs self-sign)
  -preserve-host    keep the inbound Host header
  -y                skip the confirmation prompt

goddns manages one vhost per file (proxy.d/<host>.conf); a vhost you put in
goddns.conf by hand is shown read-only and never overwritten.
`)
}
