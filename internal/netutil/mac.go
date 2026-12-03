package netutil

import "strings"

// macSeps turns the usual MAC separators into colons ("-") or drops them (Cisco's "."), built
// once because NormMAC runs for every client of every poll.
var macSeps = strings.NewReplacer("-", ":", ".", "")

// NormMAC lower-cases a MAC and uses colons: AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff and aabbccddeeff
// all become aa:bb:cc:dd:ee:ff. Anything else is returned trimmed and lower-cased; use
// ValidMAC to reject it.
func NormMAC(m string) string {
	m = macSeps.Replace(strings.ToLower(strings.TrimSpace(m)))
	if len(m) != 12 || strings.Contains(m, ":") {
		return m
	}
	var b strings.Builder
	b.Grow(17)
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(m[i : i+2])
	}
	return b.String()
}

// ValidMAC reports whether m is a MAC in NormMAC's form: aa:bb:cc:dd:ee:ff.
func ValidMAC(m string) bool {
	if len(m) != 17 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
