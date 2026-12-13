package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miragegate/ioc-engine/internal/store"
)

func TestDenyIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "169.254.169.254", "10.0.0.1", "172.16.0.1",
		"192.168.1.1", "fd00::1", "fe80::1", "100.64.0.1", "0.0.0.0",
		"224.0.0.1", "198.18.0.1", "203.0.113.10",
	}
	for _, raw := range blocked {
		if !denyIP(netip.MustParseAddr(raw)) {
			t.Fatalf("expected %s to be blocked", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"} {
		if denyIP(netip.MustParseAddr(raw)) {
			t.Fatalf("expected %s to be allowed", raw)
		}
	}
}

func TestSendSignsPayload(t *testing.T) {
	const secret = "test-secret"
	var gotBody []byte
	var gotTS, gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		gotTS = r.Header.Get("X-MirageGate-Timestamp")
		gotSig = r.Header.Get("X-MirageGate-Signature-256")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sender := NewSenderWithOptions(Options{Timeout: time.Second, Secret: secret, AllowPrivateTargets: true})
	body, _ := json.Marshal(Payload{Event: "escalation", IP: "1.2.3.4", Tier: "T3", Timestamp: time.Now().Unix()})
	if err := sender.Send(context.Background(), srv.URL, body); err != nil {
		t.Fatal(err)
	}
	if string(gotBody) != string(body) {
		t.Fatalf("body mismatch: %s", gotBody)
	}
	if !Verify(secret, gotTS, gotBody, gotSig) {
		t.Fatalf("signature verification failed (ts=%s sig=%s)", gotTS, gotSig)
	}
	if Verify(secret, gotTS, gotBody, "sha256=deadbeef") {
		t.Fatal("expected bad signature to fail")
	}
}

func TestSendBlocksPrivateTargetByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	sender := NewSender(time.Second, "secret", false)
	if err := sender.Send(context.Background(), srv.URL, []byte(`{}`)); err == nil {
		t.Fatal("expected loopback target to be blocked")
	}
}

func TestSendBlocksHostnameResolvingToLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	// Force a hostname rather than a literal so the block happens at dial time.
	target := "http://localhost:" + fmt.Sprint(srv.Listener.Addr().(*net.TCPAddr).Port) + "/hook"
	sender := NewSender(time.Second, "secret", false)
	if err := sender.Send(context.Background(), target, []byte(`{}`)); err == nil {
		t.Fatal("expected DNS-resolved loopback target to be blocked")
	}
}

func TestSendRejectsRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	sender := NewSenderWithOptions(Options{Timeout: time.Second, Secret: "s", AllowPrivateTargets: true})
	if err := sender.Send(context.Background(), redirector.URL, []byte(`{}`)); err == nil {
		t.Fatal("expected redirect to be refused")
	}
}

func TestSendRejectsBadScheme(t *testing.T) {
	sender := NewSender(time.Second, "s", true)
	for _, target := range []string{"file:///etc/passwd", "gopher://127.0.0.1:70/", "http://user:pass@example.com/x"} {
		if err := sender.Send(context.Background(), target, []byte(`{}`)); err == nil {
			t.Fatalf("expected %q to be rejected", target)
		}
	}
}

func TestWorkerRetriesThenDeadLetters(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	err = st.EnqueueWebhook(ctx, store.WebhookJob{
		IP: "1.2.3.4", Tier: "T3", Target: "http://localhost:1/hook",
		Payload: `{"ip":"1.2.3.4"}`, NextAttempt: time.Now().Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{Store: st, Sender: NewSender(200*time.Millisecond, "s", false), MaxRetries: 2, Base: time.Nanosecond}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	depth, err := st.QueueDepth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if depth["dead"] != 1 {
		t.Fatalf("expected dead-lettered job, got %#v", depth)
	}
}

func TestWorkerZeroRetriesDeadLettersImmediately(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	err = st.EnqueueWebhook(ctx, store.WebhookJob{
		IP: "1.2.3.4", Tier: "T3", Target: "http://localhost:1/hook",
		Payload: `{"ip":"1.2.3.4"}`, NextAttempt: time.Now().Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{Store: st, Sender: NewSender(200*time.Millisecond, "s", false), MaxRetries: 0, Base: time.Nanosecond}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	depth, err := st.QueueDepth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if depth["dead"] != 1 || depth["pending"] != 0 {
		t.Fatalf("max_retries=0 must dead-letter after the first failure, got %#v", depth)
	}
}

func TestWorkerDelivers(t *testing.T) {
	received := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	err = st.EnqueueWebhook(ctx, store.WebhookJob{
		IP: "1.2.3.4", Tier: "T3", Target: srv.URL,
		Payload: `{"ip":"1.2.3.4"}`, NextAttempt: time.Now().Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{Store: st, Sender: NewSenderWithOptions(Options{Timeout: time.Second, Secret: "s", AllowPrivateTargets: true}), MaxRetries: 3, Base: 0}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("webhook was not delivered")
	}
	depth, _ := st.QueueDepth(ctx)
	if depth["sent"] != 1 {
		t.Fatalf("expected sent job, got %#v", depth)
	}
}

func TestScopedAllowedPrivateHosts(t *testing.T) {
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer allowedSrv.Close()

	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer blockedSrv.Close()

	hostPort := strings.TrimPrefix(allowedSrv.URL, "http://")
	sender := NewSenderWithOptions(Options{
		Timeout:             time.Second,
		Secret:              "secret",
		AllowPrivateTargets: false,
		AllowedPrivateHosts: []string{hostPort},
	})
	if err := sender.Send(context.Background(), allowedSrv.URL+"/hook", []byte(`{"tier":"T3"}`)); err != nil {
		t.Fatalf("expected allowlisted private host %s to succeed: %v", hostPort, err)
	}
	if err := sender.Send(context.Background(), blockedSrv.URL+"/hook", []byte(`{"tier":"T3"}`)); err == nil {
		t.Fatalf("expected non-allowlisted private host %s to be blocked", blockedSrv.URL)
	}
}
