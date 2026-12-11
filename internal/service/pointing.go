package service

import (
	"context"
	"net"
	"slices"
	"time"
)

// Pointing is what public DNS says about a proxy or redirect host's name:
// whether it points at this server, which it must for visitors to arrive and
// for a TLS-ALPN-01 certificate to be issued.
type Pointing struct {
	Name  string
	Addrs []string // what the name resolves to now
	Ours  []string // this server's addresses (public_host's)
	Here  bool     // Addrs and Ours share an address (false when Ours is unknown)
	Err   string   // the lookup failed (no such name yet, a timeout…)
}

// PointsHere looks name up and compares it with public_host's addresses.
// Read-only, and advisory: a name may be saved before it points here (the
// certificate then waits for the first visit after it does).
func (s *Service) PointsHere(name string) Pointing {
	out := Pointing{Name: normHost(name)}
	lookup := s.LookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := s.cfg()
	host := normHost(cfg.PublicHost)
	if host == "" && cfg.Admin.Enabled {
		host = normHost(cfg.Admin.Host) // no public_host: the admin UI's name is on this server too
	}
	if host != "" {
		out.Ours, _ = lookup(ctx, host)
	}
	addrs, err := lookup(ctx, out.Name)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.Addrs = addrs
	for _, a := range addrs {
		if slices.Contains(out.Ours, a) {
			out.Here = true
		}
	}
	return out
}
