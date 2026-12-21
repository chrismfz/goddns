package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// cmdUser manages the admin UI's database logins. It runs on the server's
// console, so it acts with the admin role (as the operator who can already
// edit goddns.conf); every change goes through the service layer like the UI,
// with the same validation, last-admin guard and audit line.
//
//	goddns user list
//	goddns user add <name> [-role user|admin]   (password prompted, or piped)
//	goddns user passwd <name>
//	goddns user role <name> admin|user
//	goddns user disable|enable <name>
//	goddns user grant|revoke <name> <zone>
//	goddns user assign <name> ddns|proxy <name>
//	goddns user unassign <name> ddns|proxy <name> [-keep-token]
//	goddns user limits <name> [ddns_names=N proxy_hosts=N tunnels=N dyn_zones=N traffic_gb=N | clear]
//	goddns user del <name>
//	goddns user mfa-reset <name>
func cmdUser(args []string) {
	if len(args) < 1 {
		userUsage()
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("user", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	role := fs.String("role", service.RoleUser, "role for add: user or admin")
	keepToken := fs.Bool("keep-token", false, "unassign ddns: keep the name's token (default: replace it)")
	fs.Parse(flagsFirst(args[1:], "-role", "--role", "-config", "--config"))
	rest := fs.Args()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("config: %v", err)
	}
	st := openStore(cfg)
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()
	svc := service.New(func() *config.Config { return cfg }, st)
	defer withAccounts(cfg, st, svc)()
	logf, closeLog := cliAuditLog(cfg)
	defer closeLog()
	svc.Logf = logf
	a := cliActor()

	need := func(n int) {
		if len(rest) != n {
			userUsage()
			os.Exit(2)
		}
	}
	switch sub {
	case "list":
		need(0)
		users, err := svc.Users(a)
		if err != nil {
			fatal("%v", err)
		}
		if len(users) == 0 {
			fmt.Println("no logins (add one: goddns user add <name> -role admin)")
			return
		}
		fmt.Printf("%-24s %-6s %-9s %-4s %-10s %-14s %s\n", "USER", "ROLE", "STATE", "MFA", "CREATED", "CUSTOMER", "ZONES / NAMES")
		for _, u := range users {
			state, mfa := "enabled", "off"
			if u.Disabled {
				state = "disabled"
			}
			if u.MFA {
				mfa = "on"
			}
			parts := append([]string(nil), u.Zones...)
			for _, n := range u.Names.DDNS {
				parts = append(parts, "ddns:"+n)
			}
			for _, n := range u.Names.Proxy {
				parts = append(parts, "proxy:"+n)
			}
			zones := strings.Join(parts, ",")
			if zones == "" {
				zones = "-"
			}
			client := u.Client
			if client == "" {
				client = "-"
			}
			fmt.Printf("%-24s %-6s %-9s %-4s %-10s %-14s %s\n", u.Name, u.Role, state, mfa, u.Created, client, zones)
		}
	case "add":
		need(1)
		pass := readNewPassword()
		check(svc.UserAdd(a, rest[0], string(pass), *role))
		fmt.Printf("added %s (%s)\n", rest[0], *role)
	case "passwd":
		need(1)
		pass := readNewPassword()
		check(svc.UserSetPassword(a, rest[0], string(pass)))
		fmt.Printf("password set for %s — their sessions have ended\n", rest[0])
	case "role":
		need(2)
		check(svc.UserSetRole(a, rest[0], rest[1]))
		fmt.Printf("%s is now %s\n", rest[0], rest[1])
	case "disable", "enable":
		need(1)
		check(svc.UserSetDisabled(a, rest[0], sub == "disable"))
		fmt.Printf("%sd %s\n", sub, rest[0])
	case "grant", "revoke":
		need(2)
		if sub == "grant" {
			check(svc.Grant(a, rest[0], rest[1]))
			fmt.Printf("%s may now manage %s\n", rest[0], service.NormZone(rest[1]))
		} else {
			check(svc.Revoke(a, rest[0], rest[1]))
			fmt.Printf("revoked %s from %s\n", service.NormZone(rest[1]), rest[0])
		}
	case "assign":
		need(3)
		check(svc.NameGrant(a, rest[0], rest[1], rest[2]))
		fmt.Printf("%s may now see %s %s\n", rest[0], rest[1], rest[2])
	case "unassign":
		need(3)
		tok, err := svc.NameRevoke(a, rest[0], rest[1], rest[2], rest[1] == service.NameKindDDNS && !*keepToken)
		check(err)
		fmt.Printf("revoked %s %s from %s\n", rest[1], rest[2], rest[0])
		if tok != "" {
			fmt.Printf("its token was replaced; the new one (shown once): %s\n", tok)
		}
	case "link":
		need(2)
		check(svc.ProvisionLink(a, rest[0], rest[1]))
		fmt.Printf("%s now belongs to %s: its next orders add zones to this login\n", rest[0], rest[1])
	case "unlink":
		need(1)
		check(svc.ProvisionUnlink(a, rest[0]))
		fmt.Printf("%s no longer belongs to a billing customer\n", rest[0])
	case "limits":
		if len(rest) < 1 {
			userUsage()
			os.Exit(2)
		}
		cmdUserLimits(svc, a, rest[0], rest[1:])
	case "del":
		need(1)
		check(svc.UserDel(a, rest[0]))
		fmt.Printf("deleted %s\n", rest[0])
	case "mfa-reset":
		need(1)
		check(svc.UserResetMFA(a, rest[0]))
		fmt.Printf("removed %s's second factors (authenticator, recovery codes, passkeys)\n", rest[0])
	default:
		userUsage()
		os.Exit(2)
	}
}

// flagsFirst moves flags (and the value of each named flag that takes one)
// ahead of the positional arguments, so "user add alice -role admin" works:
// Go's flag package stops at the first non-flag and would otherwise ignore
// -role silently and create a plain user.
func flagsFirst(args []string, withValue ...string) []string {
	takes := map[string]bool{}
	for _, f := range withValue {
		takes[f] = true
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		case len(a) > 1 && a[0] == '-':
			flags = append(flags, a)
			if takes[a] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		default:
			pos = append(pos, a)
		}
	}
	// "--" ends flag parsing, so a positional that starts with '-' (after a
	// "--" the caller typed) stays a positional. flag.Parse consumes it.
	return append(append(flags, "--"), pos...)
}

// cliAuditLog returns where the CLI's admin-audit lines go: stderr, as
// before, and the daemon's log_file too when one is configured, so the
// server's log shows who changed logins from the console. The file is opened
// for append only and never created here (a root CLI run must not leave a
// root-owned log behind for the unprivileged daemon); O_APPEND keeps a line
// whole next to the daemon's own writes.
func cliAuditLog(cfg *config.Config) (func(string, ...any), func()) {
	toErr := log.New(os.Stderr, "", log.LstdFlags)
	if cfg.LogFile == "" {
		return toErr.Printf, func() {}
	}
	f, err := os.OpenFile(cfg.LogFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		toErr.Printf("warning: audit not written to %s: %v", cfg.LogFile, err)
		return toErr.Printf, func() {}
	}
	toFile := log.New(f, "", log.LstdFlags)
	return func(format string, a ...any) {
		toErr.Printf(format, a...)
		toFile.Printf(format, a...)
	}, func() { f.Close() }
}

// cliActor names the console operator in audit lines ("cli:<unix user>").
func cliActor() service.Actor {
	name := "cli"
	if u, err := user.Current(); err == nil {
		name = "cli:" + u.Username
	}
	return service.Actor{User: name, Peer: "local", Role: service.RoleAdmin}
}

func check(err error) {
	if err != nil {
		fatal("%v", err)
	}
}

func userUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  goddns user list
  goddns user add <name> [-role user|admin]   # password prompted (or one line on stdin)
  goddns user passwd <name>
  goddns user role <name> admin|user
  goddns user disable|enable <name>
  goddns user grant <name> <zone>             # the zone must be one named.conf serves
  goddns user revoke <name> <zone>
  goddns user assign <name> ddns|proxy <name>   # one DynDNS name or proxy host, not the zone
  goddns user unassign <name> ddns|proxy <name> [-keep-token]   # ddns: replaces the token unless -keep-token
  goddns user link <name> <client>          # this user login is a billing customer's (e.g. whmcs:842):
                                              # their next orders (WHMCS mydns) add zones to it
  goddns user unlink <name>
  goddns user limits <name>                   # its limits and what it uses
  goddns user limits <name> ddns_names=3 dyn_zones=1 ...   # set some (0 = none, -1 = unlimited);
                                              # keys: ddns_names proxy_hosts tunnels dyn_zones traffic_gb
  goddns user limits <name> clear             # no limits (as a login without a plan)
  goddns user del <name>
  goddns user mfa-reset <name>                # remove their authenticator / recovery codes / passkeys (lost phone)
  (all take [-config path])

An admin can do everything in the admin UI. A user manages only the zones
granted to it (view, history, record edits, restore, its DDNS tokens) and
its own password. A grant is one zone, not its subzones. An assigned DynDNS
name: the user sees it and may replace its token; an assigned proxy host:
the user sees it and may turn it off and on. Neither may be deleted or edited.
A user login's limits (usually its billing customer's plan, set through
provisioning) cap what it makes itself; lowering one deletes nothing.
Logins live in goauth (auth.db next to goddns.db); goddns keeps the role,
zone grants, limits, DDNS records and API tokens.
`)
}

// cmdUserLimits shows a login's limits and use, sets some of them
// (key=N; the others keep their value, or unlimited when it had none), or
// clears them (back to no limits).
func cmdUserLimits(svc *service.Service, a service.Actor, name string, args []string) {
	if len(args) == 1 && args[0] == "clear" {
		check(svc.LimitsSet(a, name, nil))
		fmt.Printf("%s has no limits now\n", name)
		return
	}
	info, err := svc.LimitsOf(a, name)
	if err != nil {
		fatal("%v", err)
	}
	if len(args) == 0 {
		if !info.Set {
			fmt.Printf("%s: no limits\n", name)
		} else {
			fmt.Printf("%s: set %s by %s\n", name, info.UpdatedAt, info.UpdatedBy)
		}
		show := func(v int) string {
			if v == store.Unlimited {
				return "unlimited"
			}
			return fmt.Sprint(v)
		}
		fmt.Printf("  %-12s %-10s %s\n", "LIMIT", "MAX", "USED")
		fmt.Printf("  %-12s %-10s %d\n", "ddns_names", show(info.Limits.DDNSNames), info.Used.DDNSNames)
		fmt.Printf("  %-12s %-10s %d\n", "dyn_zones", show(info.Limits.DynZones), info.Used.DynZones)
		fmt.Printf("  %-12s %-10s %s\n", "proxy_hosts", show(info.Limits.ProxyHosts), "-")
		fmt.Printf("  %-12s %-10s %s\n", "tunnels", show(info.Limits.Tunnels), "-")
		fmt.Printf("  %-12s %-10s %s\n", "traffic_gb", show(info.Limits.TrafficGB), "-")
		return
	}
	l, err := parseLimitArgs(info.Limits, args) // over the current ones, or all unlimited
	if err != nil {
		fatal("%v", err)
	}
	check(svc.LimitsSet(a, name, &l))
	fmt.Printf("%s: %s\n", name, service.FormatLimits(l))
}

// parseLimitArgs applies key=N arguments over base.
func parseLimitArgs(base store.Limits, args []string) (store.Limits, error) {
	l := base
	for _, kv := range args {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.Atoi(v)
		if v == "unlimited" {
			n, err = store.Unlimited, nil
		}
		if !ok || err != nil {
			return l, fmt.Errorf("%q: use key=N (N a count, 0 = none, -1 or unlimited = no cap)", kv)
		}
		switch k {
		case "ddns_names":
			l.DDNSNames = n
		case "proxy_hosts":
			l.ProxyHosts = n
		case "tunnels":
			l.Tunnels = n
		case "dyn_zones":
			l.DynZones = n
		case "traffic_gb":
			l.TrafficGB = n
		default:
			return l, fmt.Errorf("%q: unknown limit (ddns_names, proxy_hosts, tunnels, dyn_zones, traffic_gb)", k)
		}
	}
	return l, nil
}
