package service

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestPrettyRR(t *testing.T) {
	for in, want := range map[string]string{
		`x. 60 IN TXT "\206\186\206\177\206\187\206\183\206\188\206\173\207\129\206\177"`: `x. 60 IN TXT "καλημέρα"`,
		`x. 60 IN TXT "say \"hi\" \\o/"`:  `x. 60 IN TXT "say \"hi\" \\o/"`,  // ASCII escapes untouched
		`x. 60 IN TXT "a\\206\186"`:       `x. 60 IN TXT "a\\206\186"`,       // \\ then "206", then a lone byte
		`x. 60 IN TXT "\000\009\127"`:     `x. 60 IN TXT "\000\009\127"`,     // control bytes stay escaped
		`x. 60 IN TXT "\255\254"`:         `x. 60 IN TXT "\255\254"`,         // invalid UTF-8 stays escaped
		`x. 60 IN TXT "\226\128\174evil"`: `x. 60 IN TXT "\226\128\174evil"`, // U+202E (bidi override) not shown raw
		`www.example. 60 IN A 192.0.2.1`:  `www.example. 60 IN A 192.0.2.1`,
	} {
		if got := PrettyRR(in); got != want {
			t.Errorf("%s\n got  %s\n want %s", in, got, want)
		}
	}
}

// The edit form shows Greek as itself, and saving it unchanged writes the
// same bytes.
func TestTXTFieldUTF8RoundTrip(t *testing.T) {
	for _, line := range []string{
		`example.com. 300 IN TXT "καλημέρα"`,
		`example.com. 300 IN TXT "say \"γεια\" σου"`,
		`example.com. 300 IN TXT "α" "β"`,
		`example.com. 300 IN TXT "\226\128\174x"`,
	} {
		want, _ := dns.NewRR(line)
		f := FormFromRR("example.com", want)
		if strings.Contains(line, "καλημέρα") && f.F["text"] != "καλημέρα" {
			t.Errorf("form text: %q", f.F["text"])
		}
		got, err := BuildRecord("example.com", f)
		if err != nil {
			t.Fatalf("%s: %v (form %q)", line, err, f.F["text"])
		}
		rr, _ := dns.NewRR(got)
		if !dns.IsDuplicate(rr, want) || strings.Join(rr.(*dns.TXT).Txt, "|") != strings.Join(want.(*dns.TXT).Txt, "|") {
			t.Errorf("round trip changed the record:\n got  %v\n want %v (form %q)", rr, want, f.F["text"])
		}
	}
}
