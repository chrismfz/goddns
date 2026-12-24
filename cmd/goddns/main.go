// goddns — self-hosted Dynamic DNS over RFC 2136 / TSIG.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

	"github.com/chrismfz/goauth"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// Injected by the Makefile via -ldflags (cfm-style date versioning).
var (
	Version   = "dev"
	BuildTime = "unknown"
)

const defaultConf = "/etc/goddns/goddns.conf"

func usage() {
	fmt.Fprintf(os.Stderr, `goddns %s — self-hosted Dynamic DNS over RFC 2136 / TSIG

Usage:
  goddns serve  [-config %s]
  goddns token add  -fqdn home.example.com -zone example.com [-ttl 60] [-note "customer X"] [-for login] [-config ...]
  goddns token list [-config ...]
  goddns token rotate -fqdn home.example.com [-config ...]  # new token, old stops
  goddns token del  -fqdn home.example.com [-config ...]
  goddns passwd -user chris        # bcrypt entry for a basic_auth gate (proxy vhost / admin)
  goddns user list|add|del|passwd|role|disable|enable|grant|revoke ...  # admin UI logins, roles, zone grants
  goddns apitoken list|add|revoke ...                                  # machine-API (/api/v1) tokens
  goddns shared list | add|del ddns|proxy <name>                       # domains customers' plans make names / proxy hosts on
  goddns activity [-q text] [-user name] [-n 50] | import <log file>...  # who did what (kept two years); import reads old logs (.gz too)
  goddns rotate-key [name]         # rotate a TSIG key in tsig_keys_file + rndc reconfig
  goddns record add|del|delset ... # edit records (dynamic: RFC2136; static: in-place file edit if enabled)
  goddns zone enable|disable <zone> [-y]  # in-place editing of a static zone (editable_zones_file)
  goddns zoned                     # privileged root helper for web static-zone edits (systemd: goddns-zoned)
  goddns zone init                 # create the (empty) managed include; then include it from named.conf
  goddns zone create <zone|prefix> [-ns a,b] [-assign user] | delete <zone>  # zones goddns manages (managed_include); a prefix = its reverse zone
  goddns zone edit|import|export <zone> [file]  # raw whole-file edit / import / export of an enabled static zone
  goddns vhost list|set|del ...    # manage reverse-proxy vhosts (proxy.d/ fragments)
  goddns zones [-check]                        # read-only: zones, dynamic, TSIG health (-check: NS serials)
  goddns zone example.com [-export|-check]     # read-only: live records via AXFR (+ backup, NS serials)
  goddns zone example.com -history | -diff     # zone snapshot history / what changed last
  goddns backup [-dest dir] [-keep n] [-extra paths] | -verify <archive>  # verified archive of BIND + goddns (root; timer: goddns-backup)
  goddns config [-values]                      # read-only: effective settings (defaults applied, secrets redacted)
  goddns version
`, Version, defaultConf)
}

// readPassword reads one password from the terminal (no echo) or, when
// stdin is piped (scripting), one password per line.
func readPassword(prompt string) []byte {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		p, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fatal("reading password: %v", err)
		}
		return p
	}
	var s string
	if _, err := fmt.Fscanln(os.Stdin, &s); err != nil {
		fatal("reading password: %v", err)
	}
	return []byte(s)
}

// readNewPassword reads a new password, asking twice on a terminal.
func readNewPassword() []byte {
	pass := readPassword("Password: ")
	if len(pass) < 8 {
		fatal("password too short (min 8 characters)")
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		if again := readPassword("Repeat:   "); string(pass) != string(again) {
			fatal("passwords do not match")
		}
	}
	return pass
}

func cmdPasswd(args []string) {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	user := fs.String("user", "", "username for the basic_auth entry")
	fs.Parse(args)
	if *user == "" || strings.Contains(*user, ":") {
		fatal("passwd requires -user (without ':')")
	}

	pass := readNewPassword()
	hash, err := bcrypt.GenerateFromPassword(pass, bcrypt.DefaultCost)
	if err != nil {
		fatal("bcrypt: %v", err)
	}
	fmt.Printf("%s:%s\n", *user, hash)
	fmt.Fprintf(os.Stderr, "\nAdd to the host's [proxy.\"...\"] section:\n  basic_auth = [\"%s:%s\"]\n", *user, hash)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "token":
		cmdToken(os.Args[2:])
	case "passwd":
		cmdPasswd(os.Args[2:])
	case "user":
		cmdUser(os.Args[2:])
	case "apitoken":
		cmdAPIToken(os.Args[2:])
	case "shared":
		cmdShared(os.Args[2:])
	case "activity":
		cmdActivity(os.Args[2:])
	case "rotate-key":
		cmdRotateKey(os.Args[2:])
	case "record":
		cmdRecord(os.Args[2:])
	case "zoned":
		cmdZoned(os.Args[2:])
	case "vhost":
		cmdVhost(os.Args[2:])
	case "zones":
		cmdZones(os.Args[2:])
	case "config":
		cmdConfig(os.Args[2:])
	case "backup":
		cmdBackup(os.Args[2:])
	case "zone":
		cmdZone(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("goddns %s (built %s)\n", Version, BuildTime)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

// healDBOwnership keeps the SQLite files owned by the data dir's owner (the
// goddns service user). Running the CLI as root otherwise leaves the WAL/SHM
// files root-owned, after which the unprivileged daemon can't persist
// last-seen updates. No-op unless we're root and can chown.
func healDBOwnership(dbPath string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(filepath.Dir(dbPath))
	if err != nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Chown(dbPath+suffix, int(st.Uid), int(st.Gid))
	}
}

// openAccounts opens goauth (logins, sessions, MFA) next to goddns.db. As
// root (the CLI) the files it creates are handed to the db directory's owner,
// like goddns.db, so the unprivileged daemon can open them. After a CLI run
// call healAccountsOwnership too (SQLite may create -wal/-shm on close).
func openAccounts(cfg *config.Config) *goauth.Manager {
	m, err := tryOpenAccounts(cfg)
	if err != nil {
		fatal("%v", err)
	}
	return m
}

// tryOpenAccounts is openAccounts returning the error instead of exiting
// (serve keeps DDNS running when only the auth store is broken).
func tryOpenAccounts(cfg *config.Config) (*goauth.Manager, error) {
	if err := os.MkdirAll(filepath.Dir(cfg.DBPath), 0o750); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	p := accounts.PathsFor(cfg.DBPath)
	o := accounts.Options{Paths: p, SessionTTL: time.Duration(cfg.Admin.SessionTTL) * time.Hour, Issuer: "goddns"}
	if cfg.Admin.Enabled && cfg.Admin.Host != "" {
		o.Issuer = "goddns " + cfg.Admin.Host
		o.RPID = cfg.Admin.Host
		origin := "https://" + cfg.Admin.Host
		if _, port, err := net.SplitHostPort(cfg.ProxyListen); err == nil && port != "" && port != "443" {
			origin += ":" + port
		}
		o.Origins = []string{origin}
	}
	m, err := accounts.Open(o)
	if err != nil {
		return nil, fmt.Errorf("open accounts (goauth): %w", err)
	}
	healAccountsOwnership(cfg)
	return m, nil
}

func healAccountsOwnership(cfg *config.Config) {
	p := accounts.PathsFor(cfg.DBPath)
	healDBOwnership(p.AuthDB)
	healDBOwnership(p.SessionDB)
	healDBOwnership(p.MFAKey)
}

// withAccounts gives a CLI service the goauth logins (and moves the old
// goddns.db logins over first, like serve does, so the CLI works before the
// daemon has restarted). The returned func closes goauth and hands its files
// to the daemon's user.
func withAccounts(cfg *config.Config, st *store.Store, svc *service.Service) func() {
	am := openAccounts(cfg)
	acct := accounts.Store{U: am.Users}
	migrateLegacyUsers(cfg, st, acct)
	svc.Accounts = acct
	return func() {
		am.Close()
		healAccountsOwnership(cfg)
	}
}

func openStore(cfg *config.Config) *store.Store {
	if err := os.MkdirAll(filepath.Dir(cfg.DBPath), 0o750); err != nil {
		fatal("create db dir: %v", err)
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		fatal("open store: %v", err)
	}
	return st
}

func cmdToken(args []string) {
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	fqdnArg := fs.String("fqdn", "", "fully-qualified record name")
	zoneArg := fs.String("zone", "", "zone the record lives in")
	ttlArg := fs.Int("ttl", 60, "TTL for the record")
	noteArg := fs.String("note", "", "add: staff's note on whom or what the name is for")
	forArg := fs.String("for", "", "add: the login the name is for (it then sees it and may replace its token)")
	fs.Parse(args[1:])

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	st := openStore(cfg)
	// LIFO: Close first, then heal ownership of the (now-flushed) db files.
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()

	switch sub {
	case "add":
		if *fqdnArg == "" || *zoneArg == "" {
			fatal("token add requires -fqdn and -zone")
		}
		// Through the service, like the UI: the same name rule, in-zone
		// check and audit line (as the console operator).
		svc := service.New(func() *config.Config { return cfg }, st)
		logf, closeLog := cliAuditLog(cfg)
		defer closeLog()
		svc.Logf = logf
		if *forArg != "" {
			defer withAccounts(cfg, st, svc)()
		}
		rec, tok, err := svc.DDNSCreate(cliActor(), service.NewDDNS{FQDN: *fqdnArg, Zone: *zoneArg, TTL: *ttlArg, Note: *noteArg, For: *forArg})
		if err != nil {
			fatal("add: %v", err)
		}
		fmt.Printf("Created %s (zone %s, ttl %d)\n", rec.FQDN, rec.Zone, rec.TTL)
		fmt.Printf("Token (store it now, shown once):\n  %s\n\n", tok)
		fmt.Printf("Test:\n  curl \"https://%s%s/update/%s\"\n", serverHost(cfg), listenPort(cfg), tok)
		fmt.Printf("\nNote: the URL IS the credential. Anything that fetches it (chat link\npreviews, URL scanners) triggers an update — never paste it into chats.\n")
	case "list":
		recs, err := st.List()
		if err != nil {
			fatal("list: %v", err)
		}
		if len(recs) == 0 {
			fmt.Println("(no records)")
			return
		}
		for _, r := range recs {
			fmt.Println(r)
		}
	case "rotate":
		if *fqdnArg == "" {
			fatal("token rotate requires -fqdn")
		}
		// Through the service, for the audit line.
		svc := service.New(func() *config.Config { return cfg }, st)
		logf, closeLog := cliAuditLog(cfg)
		defer closeLog()
		svc.Logf = logf
		rec, tok, err := svc.DDNSRotate(cliActor(), *fqdnArg)
		if err != nil {
			fatal("rotate: %v", err)
		}
		fmt.Printf("Rotated %s — the previous token no longer works.\n", rec.FQDN)
		fmt.Printf("New token (store it now, shown once):\n  %s\n", tok)
	case "del":
		if *fqdnArg == "" {
			fatal("token del requires -fqdn")
		}
		// Through the service: the audit line, and the name grants on it go too.
		svc := service.New(func() *config.Config { return cfg }, st)
		logf, closeLog := cliAuditLog(cfg)
		defer closeLog()
		svc.Logf = logf
		if err := svc.DDNSDel(cliActor(), *fqdnArg); err != nil {
			fatal("del: %v", err)
		}
		fmt.Printf("Deleted %s\n", store.FQDN(*fqdnArg))
	default:
		usage()
		os.Exit(2)
	}
}

// serverHost picks the best name for example URLs: the ACME domain when
// configured (that's the name on the cert), otherwise the machine hostname.
func serverHost(cfg *config.Config) string {
	if cfg.ACMEDomain != "" {
		return cfg.ACMEDomain
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "<this-host>"
}

// listenPort renders the ":port" suffix of the configured listen address
// (empty for :443 so example URLs stay clean).
func listenPort(cfg *config.Config) string {
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" || port == "443" {
		return ""
	}
	return ":" + port
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "goddns: "+format+"\n", a...)
	os.Exit(1)
}
