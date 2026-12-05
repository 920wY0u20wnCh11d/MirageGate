package sanitize

import "testing"

func TestCleanText(t *testing.T) {
	in := "ok\r\n\x1b[31mBAD\x1b[0m<script>"
	out := CleanText(in, 20)
	if out == in {
		t.Fatalf("expected sanitized text")
	}
}

func TestCleanIP(t *testing.T) {
	if _, ok := CleanIP("not-an-ip"); ok {
		t.Fatalf("expected invalid ip")
	}
	if ip, ok := CleanIP("127.0.0.1"); !ok || ip != "127.0.0.1" {
		t.Fatalf("expected valid ip")
	}
}
