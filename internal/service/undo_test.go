package service

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/recordmut"
)

// undoZone: an enabled static zone whose file is as change #2 left it, with
// its two snapshots (before and after that change).
func undoZone(t *testing.T) (*Service, string, int64, int64, *[]string) {
	t.Helper()
	s, _, lines, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, nil)
	os.WriteFile(zp, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 2 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\nnew IN A 7.7.7.7\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zp}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { // the zone as BIND serves it: the file
		b, err := os.ReadFile(zp)
		if err != nil {
			return nil, err
		}
		var out []dns.RR
		p := dns.NewZoneParser(strings.NewReader(string(b)), "example.", "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out = append(out, rr)
		}
		return out, p.Err()
	}
	head := "example. 60 IN SOA ns.example. host.example. %s 3 4 5 6\nexample. 60 IN NS ns.example.\nwww.example. 60 IN A 1.1.1.1\n"
	first, _ := s.store.SnapshotPut("example", 1, strings.Replace(head, "%s", "1", 1)+"old.example. 60 IN A 9.9.9.9\n", 50)
	second, _ := s.store.SnapshotPut("example", 2, strings.Replace(head, "%s", "2", 1)+"new.example. 60 IN A 7.7.7.7\n", 50)
	return s, zp, first, second, lines
}

func TestChanges(t *testing.T) {
	s, _, first, second, _ := undoZone(t)
	s.store.SnapshotPut("example", 3, "example. 60 IN SOA ns.example. host.example. 3 3 4 5 6\nexample. 60 IN NS ns.example.\nwww.example. 60 IN A 1.1.1.1\nnew.example. 60 IN A 7.7.7.7\n", 50) // a serial bump only
	base := "example. 60 IN SOA ns.example. host.example. %s 3 4 5 6\nexample. 60 IN NS ns.example.\nwww.example. %s IN A 1.1.1.1\nnew.example. 60 IN A 7.7.7.7\n"
	// re-signing only: not a change worth a card
	s.store.SnapshotPut("example", 4, fmt.Sprintf(base, "4", "60")+"www.example. 60 IN RRSIG A 13 2 60 20270101000000 20261201000000 1 example. AAAA\n", 50)
	// a TTL-only change: a card, but nothing for Undo
	ttl, _ := s.store.SnapshotPut("example", 5, fmt.Sprintf(base, "5", "3600")+"www.example. 60 IN RRSIG A 13 2 60 20270101000000 20261201000000 1 example. AAAA\n", 50)
	cs, err := s.Changes(who, "example")
	if err != nil || len(cs) != 2 {
		t.Fatalf("%+v %v", cs, err)
	}
	if cs[0].ID != ttl || cs[0].Undoable || !cs[0].TTLOnly {
		t.Fatalf("ttl-only: %+v", cs[0])
	}
	c := cs[1]
	if !c.Undoable || c.TTLOnly {
		t.Fatalf("undoable: %+v", c)
	}
	if c.ID != second || c.PrevID != first || c.FromSerial != 1 || c.ToSerial != 2 ||
		len(c.Added) != 1 || !strings.Contains(c.Added[0], "7.7.7.7") || len(c.Removed) != 1 || !strings.Contains(c.Removed[0], "9.9.9.9") {
		t.Fatalf("%+v", c)
	}
	if _, err := s.Changes(Actor{User: "ann", Role: RoleUser}, "example"); !IsForbidden(err) {
		t.Fatalf("ungranted user: %v", err)
	}
}

func TestUndoStatic(t *testing.T) {
	s, zp, first, second, lines := undoZone(t)
	res, err := s.Undo(who, "example", second, false)
	if err != nil || !res.Static || len(res.Removed) != 1 || !strings.Contains(res.Removed[0], "7.7.7.7") ||
		len(res.Added) != 1 || !strings.Contains(res.Added[0], "9.9.9.9") {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "9.9.9.9") {
		t.Fatal("the preview wrote")
	}
	res, err = s.Undo(who, "example", second, true)
	if err != nil || res.PreSnapshot == 0 || res.Backup == "" {
		t.Fatalf("apply: %+v %v", res, err)
	}
	b, _ := os.ReadFile(zp)
	if strings.Contains(string(b), "7.7.7.7") || !strings.Contains(string(b), "9.9.9.9") || !strings.Contains(string(b), "1.1.1.1") {
		t.Fatalf("zone after undo:\n%s", b)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "record-undo zone=example change=") {
		t.Fatalf("audit: %v", *lines)
	}
	// again: what it would delete is gone already — refused, nothing written
	nSnaps := func() int { l, _ := s.store.SnapshotList("example", 100); return len(l) }
	n := nSnaps()
	if _, err := s.Undo(who, "example", second, true); !IsInvalid(err) || !strings.Contains(err.Error(), "is no longer there") {
		t.Fatalf("undo twice: %v", err)
	}
	if after, _ := os.ReadFile(zp); string(after) != string(b) || nSnaps() != n {
		t.Fatal("a refused undo wrote the zone or left a snapshot")
	}
	if _, err := s.Undo(who, "example", first, false); !IsInvalid(err) || !strings.Contains(err.Error(), "history starts") {
		t.Fatalf("first snapshot: %v", err)
	}
	if _, err := s.Undo(who, "other", second, false); err == nil {
		t.Fatal("a change of another zone")
	}
	if _, err := s.Undo(Actor{User: "ann", Role: RoleUser}, "example", second, false); !IsForbidden(err) {
		t.Fatalf("ungranted user: %v", err)
	}
}

// A record to add back that is there again is a conflict too.
func TestUndoConflicts(t *testing.T) {
	mk := func(s string) dns.RR { rr, _ := dns.NewRR(s); return rr }
	ops := []ddns.Op{{Action: ddns.DelRR, RR: mk("a.example. 60 IN A 7.7.7.7")}, {Action: ddns.AddRR, RR: mk("b.example. 60 IN A 9.9.9.9")}}
	if got := undoConflicts(ops, []dns.RR{mk("A.example. 300 IN A 7.7.7.7")}); len(got) != 0 {
		t.Fatalf("name case and TTL don't matter: %v", got)
	}
	got := undoConflicts(ops, []dns.RR{mk("b.example. 60 IN A 9.9.9.9")})
	if len(got) != 2 || !strings.Contains(got[0], "no longer there") || !strings.Contains(got[1], "there again") {
		t.Fatalf("%v", got)
	}
	dyn := requireDeletes(ops)
	if len(dyn) != 3 || dyn[0].Action != ddns.Require || dyn[1].Action != ddns.DelRR || dyn[2].Action != ddns.AddRR {
		t.Fatalf("dynamic ops: %+v", dyn)
	}
}

// A dynamic zone: one UPDATE that Requires each record it deletes; the
// editor's "changed meanwhile" becomes a refusal.
type stubDyn struct {
	ops []ddns.Op
	err error
}

func (d *stubDyn) Preview(zone string, ops []ddns.Op) (*recordmut.Result, error) {
	return &recordmut.Result{Zone: zone, Key: "k"}, nil
}
func (d *stubDyn) Apply(zone string, ops []ddns.Op) (*recordmut.Result, error) {
	d.ops = ops
	if d.err != nil {
		return nil, d.err
	}
	return &recordmut.Result{Zone: zone, Key: "k", Snapshot: 42}, nil
}

func TestUndoDynamic(t *testing.T) {
	s, _, lines, _ := newSvc(t, "")
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: "/x/a", Dynamic: true}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	live := []dns.RR{mustNewRR(t, "example. 60 IN SOA ns.example. host.example. 2 3 4 5 6"), mustNewRR(t, "new.example. 60 IN A 7.7.7.7")}
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return live, nil }
	s.store.SnapshotPut("example", 1, "example. 60 IN SOA ns.example. host.example. 1 3 4 5 6\nold.example. 60 IN A 9.9.9.9\n", 50)
	id, _ := s.store.SnapshotPut("example", 2, "example. 60 IN SOA ns.example. host.example. 2 3 4 5 6\nnew.example. 60 IN A 7.7.7.7\n", 50)
	ed := &stubDyn{}
	s.DynEd = func(*config.Config) DynamicEditor { return ed }

	res, err := s.Undo(who, "example", id, true)
	if err != nil || res.Static || res.PreSnapshot != 42 || res.Key != "k" {
		t.Fatalf("apply: %+v %v", res, err)
	}
	var got []string
	for _, op := range ed.ops {
		got = append(got, fmt.Sprintf("%d %s", op.Action, op.RR.Header().Name))
	}
	want := fmt.Sprintf("%d new.example.|%d new.example.|%d old.example.", ddns.Require, ddns.DelRR, ddns.AddRR)
	if strings.Join(got, "|") != want {
		t.Fatalf("update: %v", got)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "record-undo zone=example") {
		t.Fatalf("audit: %v", *lines)
	}
	ed.err = ddns.ErrChanged
	if _, err := s.Undo(who, "example", id, true); !IsInvalid(err) || !strings.Contains(err.Error(), "changed meanwhile") {
		t.Fatalf("changed meanwhile: %v", err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "record-undo-refused zone=example") {
		t.Fatalf("refusal audit: %v", *lines)
	}
}
