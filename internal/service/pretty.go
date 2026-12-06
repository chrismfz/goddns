package service

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PrettyRR shows a record's zone-file text with its non-ASCII text readable:
// runs of \DDD escapes that form valid UTF-8 (a TXT in Greek: \206\186… → κ)
// become the characters. Everything else is left exactly as it was — escaped
// quotes and backslashes, ASCII control bytes, invalid UTF-8, and characters
// that aren't printable (e.g. bidi overrides, which could disguise the text).
// For display only: the zone-file form is what goes back to a write.
func PrettyRR(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		// a run of \DDD escapes of bytes >= 0x80
		j, raw := i, []byte(nil)
		for j+3 < len(s) && s[j] == '\\' && isDDD(s[j+1:j+4]) {
			v, _ := strconv.Atoi(s[j+1 : j+4])
			if v < 0x80 || v > 0xff {
				break
			}
			raw = append(raw, byte(v))
			j += 4
		}
		if len(raw) == 0 { // another escape (\" \\ \DDD < 0x80): copy it whole
			n := 2
			if i+3 < len(s) && isDDD(s[i+1:i+4]) {
				n = 4
			}
			b.WriteString(s[i : i+n])
			i += n
			continue
		}
		// decode the run, keeping as escapes whatever isn't a printable rune
		for k := 0; k < len(raw); {
			r, size := utf8.DecodeRune(raw[k:])
			if r == utf8.RuneError || !unicode.IsPrint(r) {
				b.WriteString(`\` + leftPad3(raw[k]))
				k++
				continue
			}
			b.WriteString(string(raw[k : k+size]))
			k += size
		}
		i = j
	}
	return b.String()
}

func isDDD(s string) bool {
	return len(s) == 3 && s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9' && s[2] >= '0' && s[2] <= '9'
}

func leftPad3(c byte) string {
	s := strconv.Itoa(int(c))
	return strings.Repeat("0", 3-len(s)) + s
}
