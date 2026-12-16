package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type ipsTestClock struct {
	mu sync.Mutex
	t  time.Time
}

func (clock *ipsTestClock) now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.t
}

func (clock *ipsTestClock) advance(duration time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.t = clock.t.Add(duration)
}

func TestInlineIntrusionPrevention(t *testing.T) {
	h := proofNewHarness(t, proofOptions{realConnector: "spiffe://northstar.test/edge/a"})
	clock := &ipsTestClock{t: time.Now()}
	h.server.Handler.(*gatewayServer).ips.now = clock.now
	h.snapshot.Devices = append(h.snapshot.Devices, proofDevice{Thumbprint: h.other.thumb, Subject: proofSubject, Compliant: true})
	h.writeSnapshot(t, h.snapshot)
	token := h.token(t, 0)
	otherClaims := h.claims(0)
	otherClaims["cnf"] = map[string]any{"x5t#S256": h.other.thumb}
	otherToken := h.sign(t, otherClaims, jwt.SigningMethodRS256, "at+jwt")
	client := proofHTTPClient(proofSource(0), &h.device.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, "")
	defer client.CloseIdleConnections()
	client.Transport.(*http.Transport).DisableKeepAlives = false

	released := 0
	originMatches := func() bool {
		return strings.Count(h.origins[0].audit.text(), "\n") == released &&
			h.origins[1].audit.text() == "" && h.origins[2].audit.text() == ""
	}
	requests := 0
	send := func(path string, status int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://"+h.addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", requests+1))
		req.Header.Set("X-Device-ID", "same-claimed-device")
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != status || reused != (requests > 0) {
			t.Fatalf("status=%d want=%d reused=%t request=%d read=%v", resp.StatusCode, status, reused, requests, err)
		}
		if status == http.StatusOK {
			released++
		}
		if (strings.Contains(string(body), `"classification":"restricted-finance"`) != (status == http.StatusOK)) || !originMatches() {
			t.Fatal("intrusion decision forwarded an unexpected request")
		}
		requests++
	}

	send("/ledger", http.StatusOK)
	for i := range ipsDistinctPaths {
		send(fmt.Sprintf("/missing-service-%d", i), http.StatusNotFound)
	}
	send("/ledger", http.StatusTooManyRequests)
	other := h.requestAs(t, &h.other.pair, "/ledger", proofSource(0), otherToken, func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		r.Header.Set("X-Device-ID", "same-claimed-device")
	})
	released++
	if other.status != http.StatusOK || !strings.Contains(other.body, `"classification":"restricted-finance"`) || !originMatches() {
		t.Fatal("another verified certificate did not reach the origin")
	}
	clock.advance(ipsQuarantine - time.Nanosecond)
	send("/ledger", http.StatusTooManyRequests)
	clock.advance(time.Nanosecond)
	send("/ledger", http.StatusOK)

	h.stop(t)
	text := h.audit.text()
	for _, secret := range []string{token, otherToken, proofSubject, h.device.thumb, h.other.thumb, "missing-service", "same-claimed-device", "192.0.2."} {
		if strings.Contains(text, secret) {
			t.Fatal("intrusion audit included private request or identity material")
		}
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	want := []gatewayDecision{{Decision: "allow", Status: 200, Reason: "authorized", App: "/ledger"}}
	for range ipsDistinctPaths {
		want = append(want, gatewayDecision{Decision: "deny", Status: 404, Reason: "path"})
	}
	want = append(want,
		gatewayDecision{Decision: "deny", Status: 429, Reason: "ips_quarantine", App: "/ledger"},
		gatewayDecision{Decision: "allow", Status: 200, Reason: "authorized", App: "/ledger"},
		gatewayDecision{Decision: "deny", Status: 429, Reason: "ips_quarantine", App: "/ledger"},
		gatewayDecision{Decision: "allow", Status: 200, Reason: "authorized", App: "/ledger"},
	)
	if len(lines) != len(want) {
		t.Fatalf("got %d audit records, want %d", len(lines), len(want))
	}
	for i, line := range lines {
		var fields map[string]json.RawMessage
		var record gatewayDecision
		if err := json.Unmarshal([]byte(line), &fields); err != nil || len(fields) != 6 {
			t.Fatalf("audit record %d does not have exactly six fields", i)
		}
		for _, key := range []string{"time", "decision", "status", "reason", "app", "duration_ms"} {
			if _, ok := fields[key]; !ok {
				t.Fatalf("audit record %d lacks %s", i, key)
			}
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if _, err := time.Parse(time.RFC3339, record.Time); err != nil || !strings.HasSuffix(record.Time, "Z") || record.DurationMS < 0 {
			t.Fatalf("audit record %d has an invalid UTC timestamp or duration", i)
		}
		if record.Decision != want[i].Decision || record.Status != want[i].Status || record.Reason != want[i].Reason || record.App != want[i].App {
			t.Fatalf("audit record %d = %s, want %+v", i, line, want[i])
		}
		t.Log("ips-evidence", line)
	}
}

func TestIPSIndependentEdges(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	second, err := newServer(h.dir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- second.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := second.Shutdown(ctx); err != nil {
			t.Errorf("shutdown second edge: %v", err)
			_ = second.Close()
		}
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve second edge: %v", err)
		}
	})
	token := h.token(t, 0)
	for i := range ipsDistinctPaths {
		if resp := h.deny(t, fmt.Sprintf("/first-edge-%d", i), proofSource(0), token, nil); resp.status != http.StatusNotFound {
			t.Fatal("first edge did not record an unknown-path denial")
		}
	}
	if resp := h.deny(t, "/ledger", proofSource(0), token, nil); resp.status != http.StatusTooManyRequests {
		t.Fatal("first edge did not quarantine the certificate")
	}
	client := proofHTTPClient(proofSource(0), &h.device.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, "")
	defer client.CloseIdleConnections()
	send := func(path string, status int) {
		t.Helper()
		before := h.counts()
		req, err := http.NewRequest(http.MethodGet, "https://"+listener.Addr().String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if status == http.StatusOK {
			before[0]++
		}
		if err != nil || resp.StatusCode != status || h.counts() != before ||
			(string(body) == h.origins[0].marker) != (status == http.StatusOK) {
			t.Fatalf("second edge status=%d want=%d read=%v", resp.StatusCode, status, err)
		}
	}
	send("/ledger", http.StatusOK)
	for i := range ipsDistinctPaths {
		send(fmt.Sprintf("/second-edge-%d", i), http.StatusNotFound)
	}
	send("/ledger", http.StatusTooManyRequests)
}

func TestIPSWindowAndQuarantineExpiry(t *testing.T) {
	clock := &ipsTestClock{t: time.Now()}
	ips := newGatewayIPS()
	ips.now = clock.now
	cert := []byte("window-device")
	check := func(path string, unknown bool, want ipsResult) {
		t.Helper()
		if got := ips.check(cert, path, unknown); got != want {
			t.Fatalf("path=%q got %d want %d", path, got, want)
		}
	}
	check("/a", true, ipsAllowed)
	for range 100 {
		check("/a", true, ipsAllowed)
	}
	clock.advance(30 * time.Second)
	check("/b", true, ipsAllowed)
	clock.advance(29 * time.Second)
	check("/a", true, ipsAllowed)
	clock.advance(2 * time.Second)
	check("/c", true, ipsAllowed)
	check("/d", true, ipsAllowed)
	check("", false, ipsAllowed)
	check("/e", true, ipsAllowed)
	check("", false, ipsBlocked)
	clock.advance(ipsQuarantine - time.Nanosecond)
	check("/f", true, ipsBlocked)
	clock.advance(time.Nanosecond)
	check("", false, ipsAllowed)
	for _, path := range []string{"/a", "/b", "/c", "/d"} {
		check(path, true, ipsAllowed)
	}
	clock.advance(ipsWindow)
	check("/e", true, ipsAllowed)
	check("", false, ipsAllowed)

	other := []byte("partial-window-device")
	ips.check(other, "/old", true)
	clock.advance(30 * time.Second)
	ips.check(other, "/recent", true)
	clock.advance(30 * time.Second)
	for _, path := range []string{"/new-1", "/new-2", "/new-3"} {
		if got := ips.check(other, path, true); got != ipsAllowed {
			t.Fatalf("expired path counted toward threshold: %d", got)
		}
	}
	if ips.check(other, "", false) != ipsAllowed {
		t.Fatal("one expired path triggered quarantine")
	}
	ips.check(other, "/new-4", true)
	if ips.check(other, "", false) != ipsBlocked {
		t.Fatal("five current paths did not trigger quarantine")
	}
}

func TestIPSCapacityFailsClosedAndRecovers(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	clock := &ipsTestClock{t: time.Now()}
	ips := h.server.Handler.(*gatewayServer).ips
	ips.now = clock.now
	quarantined := []byte("tracked-device")
	for i := range ipsDistinctPaths {
		if got := ips.check(quarantined, fmt.Sprintf("/unknown-%d", i), true); got != ipsAllowed {
			t.Fatalf("trigger result=%d", got)
		}
	}
	for i := range ipsMaxDevices - 1 {
		if got := ips.check([]byte(fmt.Sprintf("device-%d", i)), "/unknown", true); got != ipsAllowed {
			t.Fatalf("fill %d result=%d", i, got)
		}
	}
	if len(ips.devices) != ipsMaxDevices || ips.check(quarantined, "", false) != ipsBlocked {
		t.Fatal("tracking cap evicted an active quarantine")
	}
	token := h.token(t, 0)
	if resp := h.deny(t, "/new-service", proofSource(0), token, nil); resp.status != http.StatusNotFound {
		t.Fatalf("untracked unknown path status=%d", resp.status)
	}
	if resp := h.deny(t, "/ledger", proofSource(0), token, nil); resp.status != http.StatusServiceUnavailable {
		t.Fatalf("untracked authorized request status=%d", resp.status)
	}
	lines := strings.Split(strings.TrimSpace(h.audit.text()), "\n")
	var unknown, capacity gatewayDecision
	if err := json.Unmarshal([]byte(lines[len(lines)-2]), &unknown); err != nil ||
		unknown.Decision != "deny" || unknown.Status != http.StatusNotFound || unknown.Reason != "path" {
		t.Fatal("tracking exhaustion changed the unknown-path denial")
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &capacity); err != nil ||
		capacity.Decision != "error" || capacity.Status != http.StatusServiceUnavailable || capacity.Reason != "ips_capacity" {
		t.Fatal("tracking exhaustion was not reported as ips_capacity")
	}
	if resp := h.deny(t, "/ledger", proofSource(0), "", nil); resp.status != http.StatusUnauthorized {
		t.Fatal("tracking exhaustion masked another authorization denial")
	}
	if ips.check([]byte("another-device"), "/unknown", true) != ipsFull || len(ips.devices) != ipsMaxDevices {
		t.Fatal("full tracking table grew or accepted an untracked device")
	}
	clock.advance(ipsWindow)
	if ips.check(quarantined, "", false) != ipsBlocked {
		t.Fatal("active quarantine ended with the observation window")
	}
	h.allow(t, 0)
	if ips.check([]byte("another-device"), "/unknown", true) != ipsAllowed {
		t.Fatal("expired entries did not release tracking capacity")
	}
}

func TestIPSConcurrentDistinctPathsAndDuplicates(t *testing.T) {
	clock := &ipsTestClock{t: time.Now()}
	ips := newGatewayIPS()
	ips.now = clock.now
	run := func(cert string, distinct bool) [3]int {
		const concurrency = 128
		start := make(chan struct{})
		results := make(chan ipsResult, concurrency)
		var group sync.WaitGroup
		for i := range concurrency {
			group.Add(1)
			go func(i int) {
				defer group.Done()
				<-start
				path := "/same"
				if distinct {
					path = fmt.Sprintf("/unknown-%d", i)
				}
				results <- ips.check([]byte(cert), path, true)
			}(i)
		}
		close(start)
		group.Wait()
		close(results)
		var counts [3]int
		for result := range results {
			counts[result]++
		}
		return counts
	}
	if got := run("duplicate-device", false); got != [3]int{128, 0, 0} {
		t.Fatalf("duplicate results=%v", got)
	}
	if got := run("distinct-device", true); got != [3]int{ipsDistinctPaths, 128 - ipsDistinctPaths, 0} {
		t.Fatalf("distinct results=%v", got)
	}
}

func TestIPSConcurrentCapacity(t *testing.T) {
	const remaining = 8
	const concurrency = 64
	clock := &ipsTestClock{t: time.Now()}
	ips := newGatewayIPS()
	ips.now = clock.now
	quarantined := []byte("quarantined-device")
	for i := range ipsDistinctPaths {
		ips.check(quarantined, fmt.Sprintf("/unknown-%d", i), true)
	}
	for i := range ipsMaxDevices - remaining - 1 {
		ips.check([]byte(fmt.Sprintf("existing-%d", i)), "/unknown", true)
	}
	start := make(chan struct{})
	results := make(chan ipsResult, concurrency)
	var group sync.WaitGroup
	for i := range concurrency {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			<-start
			results <- ips.check([]byte(fmt.Sprintf("new-%d", i)), "/unknown", true)
		}(i)
	}
	close(start)
	group.Wait()
	close(results)
	var counts [3]int
	for result := range results {
		counts[result]++
	}
	if counts != [3]int{remaining, 0, concurrency - remaining} || len(ips.devices) != ipsMaxDevices {
		t.Fatalf("concurrent capacity results=%v devices=%d", counts, len(ips.devices))
	}
	if ips.check(quarantined, "", false) != ipsBlocked {
		t.Fatal("concurrent admissions evicted an active quarantine")
	}
}

func TestIPSExcludesOtherDenials(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	token := h.token(t, 0)
	lastReason := func(want string) {
		t.Helper()
		lines := strings.Split(strings.TrimSpace(h.audit.text()), "\n")
		var record gatewayDecision
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &record); err != nil || record.Reason != want {
			t.Fatalf("last audit reason=%q want=%q err=%v", record.Reason, want, err)
		}
	}
	for i := range ipsDistinctPaths + 1 {
		if r := h.deny(t, fmt.Sprintf("/bad-%d?private=1", i), proofSource(0), token, nil); r.status != http.StatusBadRequest {
			t.Fatal("query denial changed")
		}
		lastReason("request")
		if r := h.deny(t, fmt.Sprintf("/bad-%d", i), proofSource(0), token, func(r *http.Request) { r.Method = http.MethodPost }); r.status != http.StatusMethodNotAllowed {
			t.Fatal("method denial changed")
		}
		lastReason("method")
		if r := h.deny(t, fmt.Sprintf("/bad//%d", i), proofSource(0), token, nil); r.status != http.StatusNotFound {
			t.Fatal("noncanonical path denial changed")
		}
		lastReason("path")
		if r := h.deny(t, "/ledger", proofSource(0), "", nil); r.status != http.StatusUnauthorized {
			t.Fatal("authorization denial changed")
		}
		lastReason("authorization")
	}
	h.allow(t, 0)
	for i := range ipsDistinctPaths {
		if r := h.deny(t, fmt.Sprintf("/missing-%d", i), proofSource(0), token, nil); r.status != http.StatusNotFound {
			t.Fatal("triggering path did not retain its denial")
		}
		lastReason("path")
	}
	if r := h.deny(t, "/ledger", proofSource(0), "", nil); r.status != http.StatusUnauthorized {
		t.Fatal("quarantine masked authorization denial")
	}
	lastReason("authorization")
	if r := h.deny(t, "/ledger", proofSource(1), token, nil); r.status != http.StatusForbidden {
		t.Fatal("quarantine masked source denial")
	}
	lastReason("source")
	if r := h.deny(t, "/ledger?private=1", proofSource(0), token, nil); r.status != http.StatusBadRequest {
		t.Fatal("quarantine masked malformed request")
	}
	lastReason("request")
	revoked := h.snapshot
	revoked.Revoked = []string{proofJTI}
	h.writeSnapshot(t, revoked)
	if r := h.deny(t, "/ledger", proofSource(0), token, nil); r.status != http.StatusForbidden {
		t.Fatal("quarantine masked revocation denial")
	}
	lastReason("posture_or_revocation")
	h.writeSnapshot(t, h.snapshot)
	if r := h.deny(t, "/ledger", proofSource(0), token, nil); r.status != http.StatusTooManyRequests {
		t.Fatal("quarantine did not block an otherwise authorized request")
	}
	lastReason("ips_quarantine")
}

func TestIPSRequiresCurrentlyVerifiedCertificate(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	gateway := h.server.Handler.(*gatewayServer)
	valid, err := x509.ParseCertificate(h.device.pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiredIdentity := h.deviceCA.issueDuring(t, x509.ExtKeyUsageClientAuth, false, now.Add(-2*time.Hour), now.Add(-time.Hour))
	expired, err := x509.ParseCertificate(expiredIdentity.pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := x509.ParseCertificate(h.rogue.pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	states := []*tls.ConnectionState{
		nil,
		{PeerCertificates: []*x509.Certificate{valid}},
		{PeerCertificates: []*x509.Certificate{expired}, VerifiedChains: [][]*x509.Certificate{{expired, h.deviceCA.cert}}},
		{PeerCertificates: []*x509.Certificate{rogue}, VerifiedChains: [][]*x509.Certificate{{rogue, h.rogueCA.cert}}},
	}
	for _, state := range states {
		for i := range ipsDistinctPaths + 1 {
			path := fmt.Sprintf("/untrusted-%d", i)
			req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.RequestURI = path
			req.TLS = state
			if decision := gateway.authorize(req); decision.Reason != "path" || decision.Status != http.StatusNotFound {
				t.Fatal("unverified unknown-path denial changed")
			}
		}
	}
	gateway.ips.mu.Lock()
	count := len(gateway.ips.devices)
	gateway.ips.mu.Unlock()
	if count != 0 {
		t.Fatal("an unverified or expired certificate entered tracking")
	}
	h.allow(t, 0)
}
