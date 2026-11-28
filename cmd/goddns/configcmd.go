package main

import (
	"flag"
	"fmt"

	"github.com/chrismfz/goddns/internal/config"
)

// cmdConfig prints the effective configuration (read-only): every setting,
// its value after defaults, and whether goddns.conf sets it. Secrets are
// redacted. -values prints only "key = value" lines, for diffing the
// effective config before and after an edit of goddns.conf.
//
//	goddns config [-values] [-config path]
func cmdConfig(args []string) {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	values := fs.Bool("values", false, "only key = value lines (no source column), for diffs")
	fs.Parse(args)
	set, err := config.Describe(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	for _, s := range set {
		if *values {
			fmt.Printf("%s = %s\n", s.Key, s.Value)
			continue
		}
		src := "default"
		if s.InFile {
			src = "goddns.conf"
		}
		fmt.Printf("%-24s = %-50s # %s\n", s.Key, s.Value, src)
	}
}
