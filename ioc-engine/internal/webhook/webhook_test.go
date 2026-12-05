package webhook

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestDenyIP(t *testing.T) {
	tests := []string{"127.0.0.1", "169.254.169.254", "10.0.0.1"}
	for _, tt := range tests {
		ip := netip.MustParseAddr(tt)
		if !denyIP(ip) {
			t.Fatalf("expected blocked ip: %s", tt)
		}
	}
}

func TestSendBlocksLocalhost(t *testing.T) {
	s := NewSender(100*time.Millisecond, "secret")
	err := s.Send(context.Background(), "http://127.0.0.1:8080/hook", map[string]string{"ok": "1"})
	if err == nil {
		t.Fatal("expected localhost webhook to be blocked")
	}
}

func TestSign(t *testing.T) {
	sig := sign("k", "t", []byte("b"))
	if len(sig) != 64 {
		t.Fatalf("unexpected sig len: %d", len(sig))
	}
}
