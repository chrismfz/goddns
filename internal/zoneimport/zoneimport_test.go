package zoneimport

import (
	"strings"
	"testing"
)

const cpanelFile = `; cPanel first:11.x
$TTL 14400
example.com.	86400	IN	SOA	ns1.example.net.	owner.example.org.	2026120101	3600	1800	1209600	86400
example.com.	86400	IN	NS	ns1.example.net.
example.com.	86400	IN	NS	ns2.example.net.
example.com.	14400	IN	A	192.0.2.202
www	14400	IN	CNAME	example.com.
example.com.	14400	IN	MX	0	example.com.
mail	14400	IN	CNAME	example.com.
cpanel	14400	IN	A	192.0.2.202
webmail	14400	IN	A	192.0.2.202
whm	IN	A	192.0.2.202
autodiscover	IN	A	192.0.2.202
autoconfig	IN	CNAME	outlook.example.net.
_cpanel-dcv-test-record	IN	TXT	"_cpanel-dcv-test-record=abc"
example.com.	IN	TXT	"v=spf1 +a +mx +ip4:192.0.2.202 ~all"
default._domainkey	IN	TXT	"v=DKIM1; k=rsa; p=MIIB"
_dmarc	IN	TXT	"v=DMARC1; p=none"
shop	IN	A	198.51.100.7
sub	IN	NS	ns.example.org.
`

func byName(f *File, name, typ string) Record {
	for _, r := range f.Records {
		if r.Name == name && r.Type == typ {
			return r
		}
	}
	return Record{}
}

func TestParseCPanel(t *testing.T) {
	f, err := Parse("Example.com.", []byte(cpanelFile))
	if err != nil {
		t.Fatal(err)
	}
	if p := f.ProblemsFor(f.Defaults()); f.Zone != "example.com" || len(p) != 0 {
		t.Fatalf("zone %q problems %v", f.Zone, p)
	}
	if strings.Join(f.OldIPs, ",") != "192.0.2.202" {
		t.Fatalf("old IPs %v", f.OldIPs)
	}
	want := map[[2]string]struct {
		flag string
		keep bool
	}{
		{"@", "SOA"}:                       {FlagReplaced, false},
		{"@", "NS"}:                        {FlagReplaced, false},
		{"@", "A"}:                         {FlagOld, true},
		{"www", "CNAME"}:                   {FlagOld, true},
		{"@", "MX"}:                        {FlagOld, true},
		{"cpanel", "A"}:                    {FlagPanel, false},
		{"webmail", "A"}:                   {FlagPanel, false},
		{"whm", "A"}:                       {FlagPanel, false},
		{"autodiscover", "A"}:              {FlagPanel, false},
		{"autoconfig", "CNAME"}:            {"", true}, // somewhere else: theirs
		{"_cpanel-dcv-test-record", "TXT"}: {FlagPanel, false},
		{"default._domainkey", "TXT"}:      {FlagOld, true},
		{"_dmarc", "TXT"}:                  {"", true},
		{"shop", "A"}:                      {"", true},
		{"sub", "NS"}:                      {"", true}, // a delegation is imported
	}
	for k, w := range want {
		r := byName(f, k[0], k[1])
		if r.ID == 0 {
			t.Errorf("%v missing", k)
			continue
		}
		if r.Flag != w.flag || r.Keep != w.keep {
			t.Errorf("%v: flag %q keep %v, want %q %v", k, r.Flag, r.Keep, w.flag, w.keep)
		}
	}
	// the SPF TXT at the apex names the old server
	for _, r := range f.Records {
		if r.Name == "@" && r.Type == "TXT" && r.Flag != FlagOld {
			t.Errorf("SPF flag %q", r.Flag)
		}
	}
	total, kept, _, replaced := f.Counts()
	if total != 18 || replaced != 3 || kept != 10 {
		t.Errorf("counts total %d kept %d replaced %d", total, kept, replaced)
	}
	sel := f.Selected(f.Defaults())
	if len(sel) != kept {
		t.Errorf("selected %d, kept %d", len(sel), kept)
	}
	// a replaced record can't be selected, even when asked for
	if len(f.Selected(map[int]bool{1: true, 2: true})) != 0 {
		t.Error("SOA/NS selected")
	}
}

func TestParseNoPanel(t *testing.T) {
	f, err := Parse("example.com", []byte("$ORIGIN example.com.\n@ 300 IN A 192.0.2.1\nautodiscover IN CNAME autodiscover.outlook.com.\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Records {
		if r.Flag != "" || !r.Keep {
			t.Errorf("%s %s flagged %q keep %v without any panel", r.Name, r.Type, r.Flag, r.Keep)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ zone, data, want string }{
		"other zone":    {"example.com", "www.example.org. IN A 192.0.2.1\n", "not in example.com"},
		"include":       {"example.com", "$INCLUDE /etc/passwd\n", "not a zone file"},
		"garbage":       {"example.com", "this is not a zone\n", "not a zone file"},
		"empty":         {"example.com", "  \n", "empty"},
		"class":         {"example.com", "www CH A 192.0.2.1\n", "only class IN"},
		"no zone":       {"", "www IN A 192.0.2.1\n", "required"},
		"comments only": {"example.com", "; nothing\n", "no records"},
	} {
		if _, err := Parse(tc.zone, []byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
	big := strings.Repeat("a", MaxBytes+1)
	if _, err := Parse("example.com", []byte(big)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("big: %v", err)
	}
	var b strings.Builder
	for i := 0; i <= MaxRecords; i++ {
		b.WriteString("h IN TXT \"x\"\n")
	}
	if _, err := Parse("example.com", []byte(b.String())); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("many: %v", err)
	}
}

func TestClashes(t *testing.T) {
	f, err := Parse("example.com", []byte("@ IN CNAME other.example.org.\nwww IN CNAME example.com.\nwww IN A 192.0.2.1\nok IN CNAME example.com.\n"))
	if err != nil {
		t.Fatal(err)
	}
	keep := f.Defaults()
	if p := f.ProblemsFor(keep); len(p) != 2 || !strings.Contains(p[0], "apex") || !strings.Contains(p[1], "www.example.com has a CNAME") {
		t.Fatalf("problems %q", p)
	}
	// unticking the apex CNAME and www's A clears both
	delete(keep, 1)
	delete(keep, 3)
	if p := f.ProblemsFor(keep); len(p) != 0 {
		t.Fatalf("after unticking: %q", p)
	}
}

func TestMarkOther(t *testing.T) {
	f, err := Parse("example.com", []byte("www IN A 192.0.2.1\nx.dyn IN A 192.0.2.2\n"))
	if err != nil {
		t.Fatal(err)
	}
	f.MarkOther(func(name string) string {
		if strings.HasSuffix(name, "dyn.example.com.") {
			return "dyn.example.com"
		}
		return "example.com"
	})
	if r := byName(f, "x.dyn", "A"); r.Flag != FlagOther || r.Keep || r.Importable() {
		t.Fatalf("child record: %+v", r)
	}
	if len(f.Selected(map[int]bool{1: true, 2: true})) != 1 {
		t.Fatal("a child zone's record was selected")
	}
}
