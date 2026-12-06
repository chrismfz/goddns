package config

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Setting is one effective config value as Describe reports it.
type Setting struct {
	Key    string // TOML key, e.g. "listen" or "admin.session_ttl"
	Value  string // TOML-ish rendering; secrets are redacted
	InFile bool   // set in goddns.conf (false: a default)
}

// Describe loads path like Load and reports every top-level and [admin]
// setting with its effective value and whether goddns.conf sets it — so an
// operator can see what a line does, and check that deleting a line that only
// repeats a default changes nothing (compare the values before and after).
// Proxy vhosts are summarised by count. Read-only.
func Describe(path string) ([]Setting, error) {
	c, err := Load(path)
	if err != nil {
		return nil, err
	}
	var md toml.MetaData
	if path != "" {
		var raw map[string]any
		md, _ = toml.DecodeFile(path, &raw)
	}
	var out []Setting
	add := func(prefix []string, v reflect.Value, t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := strings.Split(f.Tag.Get("toml"), ",")[0]
			if tag == "" || tag == "-" || !f.IsExported() {
				continue
			}
			if tag == "proxy" || tag == "admin" {
				continue // handled separately
			}
			key := append(append([]string{}, prefix...), tag)
			out = append(out, Setting{
				Key:    strings.Join(key, "."),
				Value:  render(tag, v.Field(i)),
				InFile: md.IsDefined(key...),
			})
		}
	}
	add(nil, reflect.ValueOf(*c), reflect.TypeOf(*c))
	add([]string{"admin"}, reflect.ValueOf(c.Admin), reflect.TypeOf(c.Admin))
	hosts := c.ProxyHosts()
	sort.Strings(hosts)
	val := fmt.Sprintf("%d vhost(s) %v", len(hosts), hosts)
	if off := c.DisabledProxyHosts(); len(off) > 0 { // the line stays as it was while none is disabled
		val += fmt.Sprintf(" + %d disabled %v", len(off), off)
	}
	out = append(out, Setting{Key: "proxy", Value: val, InFile: md.IsDefined("proxy")})
	return out, nil
}

// render prints a value; anything secret-bearing (TSIG secrets, bcrypt
// lines) is replaced by a count/marker, never echoed.
func render(tag string, v reflect.Value) string {
	secret := strings.Contains(tag, "secret") || tag == "users" || tag == "basic_auth"
	switch v.Kind() {
	case reflect.String:
		if secret && v.String() != "" {
			return `"<redacted>"`
		}
		return fmt.Sprintf("%q", v.String())
	case reflect.Slice:
		if secret {
			return fmt.Sprintf("[<%d redacted>]", v.Len())
		}
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = fmt.Sprintf("%q", fmt.Sprint(v.Index(i).Interface()))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprint(v.Interface())
	}
}
