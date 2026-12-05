package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

type Sender struct {
	client *http.Client
	secret string
}

func NewSender(timeout time.Duration, secret string) *Sender {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return nil
			}
			if denyIP(ip) {
				return errors.New("blocked private or loopback address")
			}
			return nil
		},
	}
	tr := &http.Transport{
		DialContext:       dialer.DialContext,
		TLSHandshakeTimeout: timeout,
	}
	return &Sender{
		client: &http.Client{Timeout: timeout, Transport: tr},
		secret: secret,
	}
}

func (s *Sender) Send(ctx context.Context, target string, payload any) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil && denyIP(ip) {
		return errors.New("blocked webhook host")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	sig := sign(s.secret, ts, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-MirageGate-Timestamp", ts)
	req.Header.Set("X-MirageGate-Signature-256", "sha256="+sig)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

func sign(secret, ts string, body []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(ts))
	h.Write([]byte("."))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func denyIP(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified()
}
