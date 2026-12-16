package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestProofRoleResourceNetworkAndHeaders(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	for app := range h.policy.Apps {
		h.allow(t, app)
		for other := range h.policy.Apps {
			if other == app {
				continue
			}
			t.Run(fmt.Sprintf("%s_rejects_%s_role", h.policy.Apps[app].Role, h.policy.Apps[other].Role), func(t *testing.T) {
				claims := h.claims(app)
				claims["role"] = h.policy.Apps[other].Role
				h.deny(t, h.policy.Apps[app].Path, proofSource(app), h.sign(t, claims, jwt.SigningMethodRS256, "at+jwt"), nil)
			})
			t.Run(fmt.Sprintf("%s_rejects_%s_network", h.policy.Apps[app].Role, h.policy.Apps[other].Role), func(t *testing.T) {
				h.deny(t, h.policy.Apps[app].Path, proofSource(other), h.token(t, app), func(r *http.Request) {
					r.Header.Set("X-Forwarded-For", proofSource(app))
					r.Header.Set("Forwarded", "for="+proofSource(app))
				})
			})
		}
		h.allow(t, app)
	}
	h.deny(t, "/ledger", "127.0.99.2", h.token(t, 0), func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", proofSource(0))
	})
	h.allow(t, 0)

	claims := h.claims(0)
	claims["scope"] = "other:read ledger:read another:read"
	token := h.sign(t, claims, jwt.SigningMethodRS256, "at+jwt")
	before := h.counts()
	resp := h.request(t, "/ledger", proofSource(0), token, func(r *http.Request) {
		r.Header.Set("X-Access-Subject", "spoofed-subject")
		r.Header.Set("X-Access-Role", "spoofed-role")
		r.Header.Set("X-Forwarded-For", "203.0.113.20")
		r.Header.Set("X-Forwarded-Host", "untrusted.invalid")
		r.Header.Set("X-Forwarded-Proto", "http")
		r.Header.Set("X-Forwarded-User", "spoofed-user")
		r.Header.Set("X-Forwarded-Email", "spoofed@example.invalid")
		r.Header.Set("X-Forwarded-Client-Cert", "spoofed-certificate")
		r.Header.Set("X-SSL-Client-Cert", "spoofed-certificate")
		r.Header.Set("X-Remote-User", "spoofed-user")
		r.Header.Set("X-Real-IP", "203.0.113.20")
		r.Header.Set("Forwarded", "for=203.0.113.20")
		r.Header.Set("Proxy-Authorization", "Basic synthetic-secret")
		r.Header.Set("Cookie", "synthetic-session=secret")
	})
	if resp.status != http.StatusOK || resp.body != h.origins[0].marker {
		t.Fatalf("sanitized request: status=%d body=%q", resp.status, resp.body)
	}
	before[0]++
	if got := h.counts(); got != before {
		t.Fatalf("sanitized request reached wrong origin: got %v, want %v", got, before)
	}
	_, observed := h.origins[0].observed()
	if observed.method != http.MethodGet || observed.path != "/ledger" {
		t.Errorf("origin request method/path = %s %s", observed.method, observed.path)
	}
	if observed.peerThumb != h.connector.thumb {
		t.Error("origin did not receive the dedicated connector certificate")
	}
	if observed.header.Get("X-Access-Subject") != proofSubject || observed.header.Get("X-Access-Role") != "finance" {
		t.Errorf("origin did not receive token-derived subject and role")
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Client-Cert", "X-SSL-Client-Cert", "X-Remote-User", "X-Real-IP"} {
		if observed.header.Get(name) != "" {
			t.Errorf("origin received untrusted %s header", name)
		}
	}
}

func TestProofTokenClaimsAndRequestShape(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.allow(t, 0)
	type tokenCase struct {
		name     string
		claims   func(jwt.MapClaims)
		method   jwt.SigningMethod
		typ      string
		omitType bool
		corrupt  bool
		request  func(*http.Request)
	}
	cases := []tokenCase{
		{name: "missing_authorization", request: func(r *http.Request) { r.Header.Del("Authorization") }},
		{name: "duplicate_authorization", request: func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }},
		{name: "wrong_scheme", request: func(r *http.Request) { r.Header.Set("Authorization", "Basic synthetic") }},
		{name: "malformed_token", request: func(r *http.Request) { r.Header.Set("Authorization", "Bearer malformed") }},
		{name: "invalid_signature", corrupt: true},
		{name: "non_rs256_algorithm", method: jwt.SigningMethodRS384},
		{name: "wrong_type", typ: "JWT"},
		{name: "missing_type", omitType: true},
		{name: "missing_issuer", claims: func(c jwt.MapClaims) { delete(c, "iss") }},
		{name: "wrong_issuer", claims: func(c jwt.MapClaims) { c["iss"] = "https://other.invalid" }},
		{name: "missing_audience", claims: func(c jwt.MapClaims) { delete(c, "aud") }},
		{name: "wrong_audience", claims: func(c jwt.MapClaims) { c["aud"] = "urn:other" }},
		{name: "missing_client_id", claims: func(c jwt.MapClaims) { delete(c, "client_id") }},
		{name: "wrong_client_id", claims: func(c jwt.MapClaims) { c["client_id"] = "other-client" }},
		{name: "missing_subject", claims: func(c jwt.MapClaims) { delete(c, "sub") }},
		{name: "wrong_subject", claims: func(c jwt.MapClaims) { c["sub"] = "other-subject" }},
		{name: "missing_jti", claims: func(c jwt.MapClaims) { delete(c, "jti") }},
		{name: "missing_expiry", claims: func(c jwt.MapClaims) { delete(c, "exp") }},
		{name: "expired", claims: func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{name: "non_numeric_expiry", claims: func(c jwt.MapClaims) { c["exp"] = "tomorrow" }},
		{name: "missing_issued_at", claims: func(c jwt.MapClaims) { delete(c, "iat") }},
		{name: "future_issued_at", claims: func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Minute).Unix() }},
		{name: "non_numeric_issued_at", claims: func(c jwt.MapClaims) { c["iat"] = "yesterday" }},
		{name: "excessive_lifetime", claims: func(c jwt.MapClaims) { c["exp"] = c["iat"].(int64) + 301 }},
		{name: "not_yet_valid", claims: func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(time.Minute).Unix() }},
		{name: "missing_auth_time", claims: func(c jwt.MapClaims) { delete(c, "auth_time") }},
		{name: "stale_auth_time", claims: func(c jwt.MapClaims) { c["auth_time"] = time.Now().Add(-16 * time.Minute).Unix() }},
		{name: "future_auth_time", claims: func(c jwt.MapClaims) { c["auth_time"] = time.Now().Add(time.Minute).Unix() }},
		{name: "non_numeric_auth_time", claims: func(c jwt.MapClaims) { c["auth_time"] = "recent" }},
		{name: "missing_amr", claims: func(c jwt.MapClaims) { delete(c, "amr") }},
		{name: "no_mfa", claims: func(c jwt.MapClaims) { c["amr"] = []string{"pwd"} }},
		{name: "amr_not_array", claims: func(c jwt.MapClaims) { c["amr"] = "mfa" }},
		{name: "missing_role", claims: func(c jwt.MapClaims) { delete(c, "role") }},
		{name: "role_array", claims: func(c jwt.MapClaims) { c["role"] = []string{"finance"} }},
		{name: "missing_scope", claims: func(c jwt.MapClaims) { delete(c, "scope") }},
		{name: "scope_substring", claims: func(c jwt.MapClaims) { c["scope"] = "not-ledger:read" }},
		{name: "scope_not_string", claims: func(c jwt.MapClaims) { c["scope"] = []string{"ledger:read"} }},
		{name: "missing_confirmation", claims: func(c jwt.MapClaims) { delete(c, "cnf") }},
		{name: "malformed_confirmation", claims: func(c jwt.MapClaims) { c["cnf"] = "invalid" }},
		{name: "certificate_confirmation_mismatch", claims: func(c jwt.MapClaims) { c["cnf"] = map[string]any{"x5t#S256": h.other.thumb} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := h.claims(0)
			if tc.claims != nil {
				tc.claims(claims)
			}
			method := tc.method
			if method == nil {
				method = jwt.SigningMethodRS256
			}
			typ := tc.typ
			if typ == "" && !tc.omitType {
				typ = "at+jwt"
			}
			token := h.sign(t, claims, method, typ)
			if tc.corrupt {
				parts := strings.Split(token, ".")
				parts[2] = strings.Repeat("A", len(parts[2]))
				token = strings.Join(parts, ".")
			}
			h.deny(t, "/ledger", proofSource(0), token, tc.request)
		})
	}

	shapes := []struct {
		name string
		path string
		edit func(*http.Request)
	}{
		{"unknown_app", "/unknown-app", nil},
		{"path_suffix", "/ledger/extra", nil},
		{"encoded_path", "/ledger%2F", nil},
		{"query", "/ledger?download=1", nil},
		{"post", "/ledger", func(r *http.Request) { r.Method = http.MethodPost }},
		{"head", "/ledger", func(r *http.Request) { r.Method = http.MethodHead }},
		{"connect", "/ledger", func(r *http.Request) { r.Method = http.MethodConnect }},
		{"get_with_body", "/ledger", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("unexpected body"))
			r.ContentLength = int64(len("unexpected body"))
		}},
		{"upgrade", "/ledger", func(r *http.Request) {
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
		}},
	}
	for _, tc := range shapes {
		t.Run(tc.name, func(t *testing.T) {
			h.deny(t, tc.path, proofSource(0), h.token(t, 0), tc.edit)
		})
	}
	h.allow(t, 0)
}

func TestSameConnectionReauthorization(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	client := proofHTTPClient(proofSource(0), &h.device.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, "")
	defer client.CloseIdleConnections()
	transport := client.Transport.(*http.Transport)
	transport.DisableKeepAlives = false
	transport.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	token := h.token(t, 0)
	before := h.counts()
	var statuses []int
	var reused []bool
	read := func(credential string, want int, sameConnection bool) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://"+h.addr+"/ledger", nil)
		if err != nil {
			t.Fatal(err)
		}
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		var reuse bool
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reuse = info.Reused }}
		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != want || reuse != sameConnection || resp.TLS.DidResume {
			t.Fatalf("status=%d reused=%t resumed=%t read=%v", resp.StatusCode, reuse, resp.TLS.DidResume, err)
		}
		if want == http.StatusOK {
			before[0]++
		}
		if (string(body) == h.origins[0].marker) != (want == http.StatusOK) || h.counts() != before {
			t.Fatal("authorization mismatch on a persistent connection")
		}
		statuses = append(statuses, resp.StatusCode)
		reused = append(reused, reuse)
	}
	read(token, http.StatusOK, false)
	read("", http.StatusUnauthorized, true)
	revoked := h.snapshot
	revoked.Revoked = []string{proofJTI}
	h.writeSnapshot(t, revoked)
	read(token, http.StatusForbidden, true)
	h.writeSnapshot(t, h.snapshot)
	read(token, http.StatusOK, true)
	client.CloseIdleConnections()
	read(token, http.StatusOK, false)
	t.Log("session-evidence", string(proofJSON(t, map[string]any{"statuses": statuses, "reused": reused})))
}

func TestProofLiveDeviceRegistry(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.allow(t, 0)
	token := h.token(t, 0)
	base := h.snapshot
	modified := func(change func(*proofSnapshot)) []byte {
		snapshot := base
		snapshot.Devices = append([]proofDevice(nil), base.Devices...)
		snapshot.Revoked = append([]string{}, base.Revoked...)
		change(&snapshot)
		return proofJSON(t, snapshot)
	}
	validJSON := proofJSON(t, base)
	cases := []struct {
		name string
		data []byte
	}{
		{"noncompliant", modified(func(s *proofSnapshot) { s.Devices[0].Compliant = false })},
		{"device_removed", modified(func(s *proofSnapshot) { s.Devices = []proofDevice{} })},
		{"subject_changed", modified(func(s *proofSnapshot) { s.Devices[0].Subject = "different-subject" })},
		{"jti_revoked", modified(func(s *proofSnapshot) { s.Revoked = []string{proofJTI} })},
		{"stale", modified(func(s *proofSnapshot) { s.UpdatedAt = time.Now().Add(-16 * time.Minute).Unix() })},
		{"future", modified(func(s *proofSnapshot) { s.UpdatedAt = time.Now().Add(time.Minute).Unix() })},
		{"missing", nil},
		{"malformed", []byte(`{"updated_at":`)},
		{"trailing_json", append(append([]byte{}, validJSON...), []byte(` {}`)...)},
		{"unknown_field", append(bytes.TrimSuffix(append([]byte{}, validJSON...), []byte("}")), []byte(`,"unexpected":true}`)...)},
		{"duplicate_field", []byte(strings.Replace(string(validJSON), `"devices":`, `"devices":[],"devices":`, 1))},
		{"duplicate_device", modified(func(s *proofSnapshot) { s.Devices = append(s.Devices, s.Devices[0]) })},
		{"duplicate_revocation", modified(func(s *proofSnapshot) { s.Revoked = []string{"unrelated", "unrelated"} })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data == nil {
				if err := os.Remove(filepath.Join(h.dir, "devices.json")); err != nil {
					t.Fatal(err)
				}
			} else {
				h.writeRawSnapshot(t, tc.data)
			}
			h.deny(t, "/ledger", proofSource(0), token, nil)
		})
		h.writeSnapshot(t, base)
		h.allow(t, 0)
	}

	claims := h.claims(0)
	claims["cnf"] = map[string]any{"x5t#S256": h.other.thumb}
	otherToken := h.sign(t, claims, jwt.SigningMethodRS256, "at+jwt")
	before := h.counts()
	resp := h.requestAs(t, &h.other.pair, "/ledger", proofSource(0), otherToken, nil)
	if resp.status >= 200 && resp.status < 300 || h.counts() != before {
		t.Fatal("unregistered but CA-trusted device was allowed")
	}
	registered := base
	registered.Devices = []proofDevice{{Thumbprint: h.other.thumb, Subject: proofSubject, Compliant: true}}
	h.writeSnapshot(t, registered)
	resp = h.requestAs(t, &h.other.pair, "/ledger", proofSource(0), otherToken, nil)
	if resp.status != http.StatusOK || resp.body != h.origins[0].marker {
		t.Fatalf("newly registered device: status=%d body=%q", resp.status, resp.body)
	}
	h.writeSnapshot(t, base)
	before = h.counts()
	resp = h.requestAs(t, &h.other.pair, "/ledger", proofSource(0), otherToken, nil)
	if resp.status >= 200 && resp.status < 300 || h.counts() != before {
		t.Fatal("removed device retained access")
	}
	h.allow(t, 0)
}

func TestProofMissingOrStaleRegistryAtStartup(t *testing.T) {
	for _, state := range []string{"missing", "stale"} {
		t.Run(state, func(t *testing.T) {
			h := proofNewHarness(t, proofOptions{snapshot: state})
			h.deny(t, "/ledger", proofSource(0), h.token(t, 0), nil)
			h.writeSnapshot(t, h.snapshot)
			h.allow(t, 0)
		})
	}
}

func TestProofUpstreamTLSAndRedirect(t *testing.T) {
	h := proofNewHarness(t, proofOptions{untrustedOrigin: 2, untrustedConnector: 3})
	h.allow(t, 0)
	for _, app := range []int{1, 2} {
		t.Run(h.policy.Apps[app].Role, func(t *testing.T) {
			before := h.counts()
			resp := h.request(t, h.policy.Apps[app].Path, proofSource(app), h.token(t, app), nil)
			if resp.status >= 200 && resp.status < 300 {
				t.Fatalf("untrusted upstream TLS returned %d", resp.status)
			}
			if got := h.counts(); got != before {
				t.Fatalf("untrusted upstream TLS reached an origin: before=%v after=%v", before, got)
			}
		})
		h.allow(t, 0)
	}

	h.origins[0].redirect("https://" + h.origins[0].addr + "/redirect-target")
	before := h.counts()
	resp := h.request(t, "/ledger", proofSource(0), h.token(t, 0), nil)
	before[0]++
	if resp.status < 400 || resp.header.Get("Location") != "" {
		t.Errorf("unsafe upstream redirect escaped gateway: status=%d", resp.status)
	}
	if got := h.counts(); got != before {
		t.Errorf("gateway followed upstream redirect: origin calls=%v, want %v", got, before)
	}
	h.origins[0].redirect("")
	h.allow(t, 0)
}

func TestProofUnavailableOriginDoesNotFallBack(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.allow(t, 1)
	h.origins[1].stop(t)
	before := h.counts()
	resp := h.request(t, "/stock", proofSource(1), h.token(t, 1), nil)
	if resp.status >= 200 && resp.status < 300 || h.counts() != before {
		t.Fatal("unavailable origin succeeded or fell back to another origin")
	}
	h.allow(t, 0)
	h.allow(t, 2)
}

func TestProofClientTLSBoundaries(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.allow(t, 0)
	now := time.Now()
	expired := h.deviceCA.issueDuring(t, x509.ExtKeyUsageClientAuth, false, now.Add(-2*time.Hour), now.Add(-time.Hour))
	cases := []struct {
		name       string
		cert       *tls.Certificate
		roots      *x509.CertPool
		minVersion uint16
		maxVersion uint16
		serverName string
	}{
		{"missing_client_certificate", nil, h.gatewayCA.pool(), tls.VersionTLS13, 0, ""},
		{"untrusted_client_certificate", &h.rogue.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, ""},
		{"expired_client_certificate", &expired.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, ""},
		{"untrusted_gateway_certificate", &h.device.pair, h.rogueCA.pool(), tls.VersionTLS13, 0, ""},
		{"wrong_gateway_name", &h.device.pair, h.gatewayCA.pool(), tls.VersionTLS13, 0, "wrong-gateway.invalid"},
		{"tls_12", &h.device.pair, h.gatewayCA.pool(), tls.VersionTLS12, tls.VersionTLS12, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := h.counts()
			client := proofHTTPClient(proofSource(0), tc.cert, tc.roots, tc.minVersion, tc.maxVersion, tc.serverName)
			defer client.CloseIdleConnections()
			req, err := http.NewRequest(http.MethodGet, "https://"+h.addr+"/ledger", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+h.token(t, 0))
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
				t.Fatalf("TLS boundary returned an HTTP response: %d", resp.StatusCode)
			}
			if h.counts() != before {
				t.Fatal("failed TLS handshake reached an origin")
			}
		})
	}
	h.allow(t, 0)
}

func TestProofMinimalAudit(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	token := h.token(t, 0)
	baseline := h.request(t, "/ledger", proofSource(0), token, nil)
	if baseline.status != http.StatusOK || baseline.body != h.origins[0].marker {
		t.Fatalf("audit baseline status=%d", baseline.status)
	}
	resp := h.request(t, "/ledger", proofSource(0), token, func(r *http.Request) {
		r.Header.Set("X-Test-Private", "proof-private-header-792")
		r.Header.Set("Cookie", "proof-private-cookie-792=1")
	})
	if resp.status != http.StatusOK {
		t.Fatalf("audit baseline status=%d", resp.status)
	}
	denied := h.deny(t, "/ledger?proof-private-query-792=yes", proofSource(0), token, nil)
	if !strings.Contains(strings.ToLower(denied.header.Get("Cache-Control")), "no-store") {
		t.Error("denial missing Cache-Control no-store")
	}
	h.deny(t, "/proof-private-path-792", proofSource(0), token, nil)
	h.deny(t, "/ledger", proofSource(0), token, func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader("proof-private-body-792"))
		r.ContentLength = int64(len("proof-private-body-792"))
	})
	h.origins[1].stop(t)
	stockToken := h.token(t, 1)
	failed := h.request(t, "/stock", proofSource(1), stockToken, nil)
	if failed.status >= 200 && failed.status < 300 {
		t.Fatal("unavailable origin unexpectedly succeeded")
	}
	h.stop(t)

	text := h.audit.text()
	block, _ := pem.Decode(h.device.certPEM)
	if block == nil {
		t.Fatal("test certificate PEM is invalid")
	}
	for _, secret := range []string{token, stockToken, "Bearer ", proofSubject, "proof-private-header-792", "proof-private-cookie-792", "proof-private-query-792", "proof-private-path-792", "proof-private-body-792", string(h.device.certPEM), base64.StdEncoding.EncodeToString(block.Bytes)} {
		if strings.Contains(text, secret) {
			t.Errorf("audit included private request or certificate material")
		}
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) < 6 {
		t.Fatalf("got %d audit records for six requests", len(lines))
	}
	seenAllow, seenFailure := false, false
	for _, line := range lines {
		var record struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
			Status   int    `json:"status"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("audit line is not a JSON record: %v", err)
		}
		if record.Decision != "allow" && record.Decision != "deny" && record.Decision != "error" {
			t.Errorf("invalid audit decision %q", record.Decision)
		}
		if record.Reason == "" || record.Status < 100 || record.Status > 599 {
			t.Errorf("audit record lacks reason or HTTP status")
		}
		if record.Status == http.StatusOK && record.Decision == "allow" {
			seenAllow = true
		}
		if record.Status >= 300 && record.Decision != "allow" {
			seenFailure = true
		}
	}
	if !seenAllow || !seenFailure {
		t.Error("audit did not distinguish allowed and unsuccessful requests")
	}
}

func TestProofRejectsUnsafeAppConfiguration(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	cases := []struct {
		name   string
		change func(*proofPolicy)
	}{
		{"duplicate_path", func(p *proofPolicy) { p.Apps[1].Path = p.Apps[0].Path }},
		{"wildcard_path", func(p *proofPolicy) { p.Apps[0].Path = "/ledger/*" }},
		{"noncanonical_path", func(p *proofPolicy) { p.Apps[0].Path = "/ledger/../stock" }},
		{"http_origin", func(p *proofPolicy) { p.Apps[0].Origin = "http://127.0.0.1" }},
		{"hostname_origin", func(p *proofPolicy) { p.Apps[0].Origin = "https://localhost" }},
		{"public_origin", func(p *proofPolicy) { p.Apps[0].Origin = "https://203.0.113.7" }},
		{"origin_credentials", func(p *proofPolicy) { p.Apps[0].Origin = "https://user@127.0.0.1" }},
		{"origin_path", func(p *proofPolicy) { p.Apps[0].Origin = "https://127.0.0.1/path" }},
		{"origin_query", func(p *proofPolicy) { p.Apps[0].Origin = "https://127.0.0.1?x=1" }},
		{"origin_fragment", func(p *proofPolicy) { p.Apps[0].Origin = "https://127.0.0.1#fragment" }},
		{"invalid_source", func(p *proofPolicy) { p.Apps[0].Sources[0].Prefix = "not-an-ipv4-prefix" }},
		{"all_networks", func(p *proofPolicy) { p.Apps[0].Sources[0].Prefix = "0.0.0.0/0" }},
		{"overlapping_roles", func(p *proofPolicy) { p.Apps[0].Sources[0].Prefix = "127.0.0.0/16" }},
		{"shared_origin", func(p *proofPolicy) { p.Apps[0].Origin = p.Apps[2].Origin }},
		{"reused_scope", func(p *proofPolicy) { p.Apps[0].Scope = p.Apps[1].Scope }},
		{"reused_role", func(p *proofPolicy) { p.Apps[0].Role = p.Apps[1].Role }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := h.policy
			policy.Apps = append([]proofApp(nil), h.policy.Apps...)
			for i := range policy.Apps {
				policy.Apps[i].Sources = append([]proofSourceEntry(nil), h.policy.Apps[i].Sources...)
			}
			tc.change(&policy)
			proofWriteFile(t, filepath.Join(h.dir, "policy.json"), proofJSON(t, policy))
			server, err := newServer(h.dir, io.Discard)
			if err == nil {
				_ = server.Close()
				t.Fatal("unsafe app configuration accepted")
			}
		})
	}
}
