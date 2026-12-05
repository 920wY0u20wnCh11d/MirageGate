package sanitize

import (
	"net/netip"
	"regexp"
	"strings"
)

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func CleanText(s string, maxLen int) string {
	out := ansiPattern.ReplaceAllString(s, "")
	out = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, out)
	if len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

func CleanIP(ip string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "", false
	}
	return addr.String(), true
}
