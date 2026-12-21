package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
)

// cmdShared manages the shared domains (admin, from the console):
//
//	goddns shared list
//	goddns shared add ddns <zone>   # customers with a plan make <name>.<zone> themselves
//	goddns shared del ddns <zone>   # refused while customers' names are in it
//	goddns shared add|del proxy <domain>
func cmdShared(args []string) {
	if len(args) < 1 {
		sharedUsage()
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("shared", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	fs.Parse(flagsFirst(args[1:], "-config", "--config"))
	rest := fs.Args()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("config: %v", err)
	}
	st := openStore(cfg)
	defer healDBOwnership(cfg.DBPath)
	defer st.Close()
	svc := service.New(func() *config.Config { return cfg }, st)
	logf, closeLog := cliAuditLog(cfg)
	defer closeLog()
	svc.Logf = logf
	a := cliActor()

	switch {
	case sub == "list" && len(rest) == 0:
		list, err := svc.SharedList(a, "")
		if err != nil {
			fatal("%v", err)
		}
		if len(list) == 0 {
			fmt.Println("no shared domains (add one: goddns shared add ddns <zone>)")
			return
		}
		fmt.Printf("%-6s %-40s %-17s %s\n", "KIND", "NAME", "SINCE", "BY")
		for _, d := range list {
			fmt.Printf("%-6s %-40s %-17s %s\n", d.Kind, d.Name, d.CreatedAt.UTC().Format("2006-01-02 15:04"), d.CreatedBy)
		}
	case sub == "add" && len(rest) == 2:
		if err := svc.SharedAdd(a, rest[0], rest[1]); service.IsNoChange(err) {
			fmt.Println(err)
			return
		} else {
			check(err)
		}
		fmt.Printf("%s is shared for %s: customers whose plan allows it make <name>.%s\n", service.NormZone(rest[1]), rest[0], service.NormZone(rest[1]))
	case sub == "del" && len(rest) == 2:
		if err := svc.SharedDel(a, rest[0], rest[1]); service.IsNoChange(err) {
			fmt.Println(err)
			return
		} else {
			check(err)
		}
		fmt.Printf("%s is no longer shared for %s\n", service.NormZone(rest[1]), rest[0])
	default:
		sharedUsage()
		os.Exit(2)
	}
}

func sharedUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  goddns shared list
  goddns shared add ddns <zone>   # a dynamic zone served here; customers whose plan gives
                                  # DynDNS names make <name>.<zone> themselves
  goddns shared del ddns <zone>   # refused while customers' names are still in it
  goddns shared add proxy <domain>  # *.<domain> points here and cert_file covers it; customers
                                    # whose plan gives proxy hosts make <name>.<domain> themselves
  goddns shared del proxy <domain>  # refused while customers' hosts are still on it
  (all take [-config path])
`)
}
