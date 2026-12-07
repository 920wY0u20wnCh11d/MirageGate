// Package webhook implements SSRF-safe, HMAC-signed, retryable webhook delivery.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxPayloadBytes = 64 << 10

// Payload is the state-transition event sent to configured webhook targets.
type Payload struct {
	Event        string         `json:"event"`
	IP           string         `json:"ip"`
	Tier         string         `json:"tier"`
	PreviousTier string         `json:"previous_tier"`
	SessionID    string         `json:"session_id,omitempty"`
	Seed         string         `json:"seed,omitempty"`
	URI          string         `json:"uri,omitempty"`
	Signals      string         `json:"signals,omitempty"`
	SignalCounts map[string]int `json:"signal_counts,omitempty"`
	Score        int            `json:"score"`
	Independent  int            `json:"independent,omitempty"`
	Turns        int            `json:"turns,omitempty"`
	RequestID    string         `json:"request_id,omitempty"`
	RotationHint bool           `json:"rotation_hint"`
	// Evidence-based confidence (0-99); Band is low/medium/high.
	Confidence        int    `json:"confidence"`
	ConfidenceBand    string `json:"confidence_band,omitempty"`
	RequestConfidence int    `json:"request_confidence,omitempty"`
	Timestamp         int64  `json:"timestamp"`
}

type Options struct {
	Timeout             time.Duration
	Secret              string
	AllowPrivateTargets bool
	// Control injects a dial-time address check for tests. Nil uses the
	// production SSRF policy.
	Control func(network, address string) error
}

type Sender struct {
	client       *http.Client
	secret       string
	allowPrivate bool
}

func NewSender(timeout time.Duration, secret string, allowPrivate bool) *Sender {
	return NewSenderWithOptions(Options{Timeout: timeout, Secret: secret, AllowPrivateTargets: allowPrivate})
}

func NewSenderWithOptions(opts Options) *Sender {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	control := opts.Control
	if control == nil {
		if opts.AllowPrivateTargets {
			control = func(_, _ string) error { return nil }
		} else {
			control = func(_, address string) error {
				return checkDialAddress(address)
			}
		}
	}
	dialer := &net.Dialer{
		Timeout:   opts.Timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			return control("tcp", address)
		},
	}
	transport := &http.Transport{
		Proxy:                 nil, // never honour HTTP_PROXY for SSRF-sensitive calls
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		ForceAttemptHTTP2:     true,
	}
	return &Sender{
		allowPrivate: opts.AllowPrivateTargets,
		client: &http.Client{
			Timeout:   opts.Timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("webhook redirects are not allowed")
			},
		},
		secret: opts.Secret,
	}
}

func checkDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	host = strings.TrimSuffix(host, ".")
	if zone := strings.LastIndex(host, "%"); zone > 0 {
		host = host[:zone]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("webhook dial target is not an IP address")
	}
	if denyIP(addr) {
		return errors.New("webhook target resolves to a blocked private, loopback, link-local or reserved address")
	}
	return nil
}

func denyIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("::/128"),          // unspecified
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local
	netip.MustParsePrefix("ff00::/8"),        // multicast
}

// Send delivers body to target with an HMAC-SHA256 signature over
// "timestamp.body". Redirects are refused and the resolved IP is re-checked at
// dial time to defeat DNS rebinding.
func (s *Sender) Send(ctx context.Context, target string, body []byte) error {
	if len(body) > maxPayloadBytes {
		return fmt.Errorf("webhook payload too large (%d bytes)", len(body))
	}
	u, err := url.Parse(target)
	if err != nil {
		return fmt.Errorf("invalid webhook target: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("webhook target must use http or https")
	}
	if u.Host == "" || u.User != nil {
		return errors.New("webhook target must have a host and no userinfo")
	}
	if !s.allowPrivate {
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil && denyIP(addr) {
			return errors.New("webhook target is a blocked address")
		}
	}

	ts := time.Now().UTC()
	tsString := strconv.FormatInt(ts.Unix(), 10)
	signature := Sign(s.secret, tsString, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MirageGate-Webhook/1.0")
	req.Header.Set("X-MirageGate-Event", "state-transition")
	req.Header.Set("X-MirageGate-Timestamp", tsString)
	req.Header.Set("X-MirageGate-Signature-256", "sha256="+signature)

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook endpoint returned status %d", resp.StatusCode)
	}
	return nil
}

// Sign returns the hex HMAC-SHA256 of timestamp + "." + body.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify checks an X-MirageGate-Signature-256 header value (with or without
// the sha256= prefix) against the timestamp and body.
func Verify(secret, timestamp string, body []byte, header string) bool {
	header = strings.TrimPrefix(header, "sha256=")
	got, err := hex.DecodeString(header)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(Sign(secret, timestamp, body))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}
