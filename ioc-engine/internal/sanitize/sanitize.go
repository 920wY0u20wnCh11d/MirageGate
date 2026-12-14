// Package sanitize neutralizes untrusted HTTP fields before they are written to
// SQLite, webhooks, EDL/STIX feeds or OCSF logs.
package sanitize

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

var ansiPattern = regexp.MustCompile("\x1b(?:\\][^\x07]*\x07|\\[[0-9;?]*[ -/]*[@-~]|[()][A-Za-z0-9])")

var htmlReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	"`", "&#96;",
)

func isInvisible(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x206F:
		return true
	case r == 0xFEFF:
		return true
	}
	return false
}

// CleanText removes ANSI/OSC escapes, control characters, CR/LF, zero-width and
// bidi characters, escapes HTML metacharacters, collapses whitespace, and caps
// the result on a rune boundary.
func CleanText(s string, maxLen int) string {
	s = ansiPattern.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || isInvisible(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := htmlReplacer.Replace(b.String())
	out = strings.Join(strings.Fields(out), " ")
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(out)
	if len(runes) > maxLen {
		runes = runes[:maxLen]
	}
	return string(runes)
}

// CleanIP strictly parses an IP address and returns its canonical form.
func CleanIP(value string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

// CleanTier accepts only the five tier labels.
func CleanTier(value string) (string, bool) {
	tier := strings.ToUpper(strings.TrimSpace(value))
	switch tier {
	case "T0", "T1", "T2", "T3", "T4":
		return tier, true
	}
	return "", false
}

// CleanSessionID keeps identifier-safe characters only.
func CleanSessionID(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

// CleanHost normalizes and sanitizes a request Host header (domain or IP).
// Strips control/HTML characters, lowercases, drops a numeric :port and a
// trailing dot, and caps length at 253 runes.
func CleanHost(value string) string {
	cleaned := strings.ToLower(strings.TrimSpace(CleanText(value, 253)))
	if cleaned == "" {
		return ""
	}
	// Strip optional numeric :port on hostname/IPv4 (not bare IPv6 with multiple colons).
	if idx := strings.LastIndex(cleaned, ":"); idx > 0 && strings.Count(cleaned, ":") == 1 {
		port := cleaned[idx+1:]
		allDigits := len(port) > 0 && len(port) <= 5
		for _, r := range port {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			cleaned = cleaned[:idx]
		}
	}
	cleaned = strings.TrimSuffix(cleaned, ".")
	if len(cleaned) > 253 {
		cleaned = cleaned[:253]
	}
	return cleaned
}
