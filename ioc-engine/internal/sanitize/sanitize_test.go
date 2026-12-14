package sanitize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanTextNeutralizesEscapesAndMarkup(t *testing.T) {
	in := "ok\r\n\x1b[31mBAD\x1b[0m<script>alert(1)</script>\u202e\u200b"
	out := CleanText(in, 200)
	for _, bad := range []string{"\r", "\n", "\x1b", "<", ">", "\u202e", "\u200b"} {
		if strings.Contains(out, bad) {
			t.Fatalf("sanitized output still contains %q: %q", bad, out)
		}
	}
	if !strings.Contains(out, "script") {
		t.Fatalf("expected readable text to remain, got %q", out)
	}
	if strings.Contains(out, "  ") {
		t.Fatalf("expected collapsed whitespace, got %q", out)
	}
}

func TestCleanTextTruncatesOnRuneBoundary(t *testing.T) {
	in := strings.Repeat("\u00e9", 40)
	out := CleanText(in, 10)
	if utf8.RuneCountInString(out) != 10 {
		t.Fatalf("expected 10 runes, got %d (%q)", utf8.RuneCountInString(out), out)
	}
	if !utf8.ValidString(out) {
		t.Fatalf("output is not valid UTF-8")
	}
}

func TestCleanTextEmpty(t *testing.T) {
	if got := CleanText("", 10); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
}

func TestCleanIP(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":       "127.0.0.1",
		" 8.8.8.8 ":       "8.8.8.8",
		"::ffff:10.0.0.1": "10.0.0.1",
		"2001:db8::1":     "2001:db8::1",
	}
	for in, want := range cases {
		got, ok := CleanIP(in)
		if !ok || got != want {
			t.Fatalf("CleanIP(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "not-an-ip", "1.2.3.4; DROP", "300.1.1.1", "1.2.3.4\x00"} {
		if got, ok := CleanIP(bad); ok {
			t.Fatalf("CleanIP(%q) unexpectedly accepted as %q", bad, got)
		}
	}
}

func TestCleanTier(t *testing.T) {
	for _, tier := range []string{"t0", "T1", " T2 ", "t3", "T4"} {
		if _, ok := CleanTier(tier); !ok {
			t.Fatalf("expected %q to be valid", tier)
		}
	}
	for _, tier := range []string{"", "T5", "admin", "T1;DROP"} {
		if _, ok := CleanTier(tier); ok {
			t.Fatalf("expected %q to be invalid", tier)
		}
	}
}

func TestCleanSessionID(t *testing.T) {
	if got := CleanSessionID("abc-123_XY.z"); got != "abc-123_XY.z" {
		t.Fatalf("unexpected id: %q", got)
	}
	if got := CleanSessionID("<script>"); got != "script" {
		t.Fatalf("unexpected sanitized id: %q", got)
	}
	if got := CleanSessionID(strings.Repeat("a", 100)); len(got) != 64 {
		t.Fatalf("expected 64 char cap, got %d", len(got))
	}
}

func TestCleanHost(t *testing.T) {
	cases := map[string]string{
		"Decoy.Example.COM:8443": "decoy.example.com",
		"decoy.example.com.":     "decoy.example.com",
		"10.0.0.5:8080":          "10.0.0.5",
		"  ":                     "",
		"a.example.com\r\nEvil":  "a.example.com evil",
	}
	for in, want := range cases {
		if got := CleanHost(in); got != want {
			t.Fatalf("CleanHost(%q) = %q, want %q", in, got, want)
		}
	}
}
