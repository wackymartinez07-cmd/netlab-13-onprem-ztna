package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func portalFiles(t *testing.T, dir string, identity proofIdentity, policy string) {
	t.Helper()
	proofWriteFile(t, filepath.Join(dir, "portal.crt"), identity.certPEM)
	proofWriteFile(t, filepath.Join(dir, "portal.key"), identity.keyPEM)
	proofWriteFile(t, filepath.Join(dir, "policy.json"), []byte(policy))
}

func TestPortalLoopbackTLS(t *testing.T) {
	ca := proofNewAuthority(t, "portal CA")
	identity := ca.issue(t, x509.ExtKeyUsageServerAuth, true)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policy, err := json.Marshal(portalPolicy{Listen: listener.Addr().String(), PublishedIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	portalFiles(t, dir, identity, string(policy))
	var audit proofAudit
	srv, err := newPortal(dir, &audit)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Errorf("server: %v", err)
		}
	})
	url := "https://" + listener.Addr().String()
	client := proofHTTPClient("127.0.0.1", nil, ca.pool(), tls.VersionTLS13, tls.VersionTLS13, "")
	t.Cleanup(client.CloseIdleConnections)
	cases := []struct {
		name, method, path, body, header, value string
		status                                  int
	}{
		{"visitor", "GET", "/", "", "", "", http.StatusOK},
		{"browser", "GET", "/", "", "Upgrade-Insecure-Requests", "1", http.StatusOK},
		{"post", "POST", "/", "", "", "", http.StatusMethodNotAllowed},
		{"head", "HEAD", "/", "", "", "", http.StatusMethodNotAllowed},
		{"console", "GET", "/console", "", "", "", http.StatusNotFound},
		{"ledger", "GET", "/ledger", "", "", "", http.StatusNotFound},
		{"stock", "GET", "/stock", "", "", "", http.StatusNotFound},
		{"private with credentials", "GET", "/console", "", "Authorization", "Bearer private-secret", http.StatusNotFound},
		{"escaped path", "GET", "/%63onsole", "", "", "", http.StatusBadRequest},
		{"query", "GET", "/?token=private-secret", "", "", "", http.StatusBadRequest},
		{"empty query", "GET", "/?", "", "", "", http.StatusBadRequest},
		{"body", "GET", "/", "private-secret", "", "", http.StatusBadRequest},
		{"authorization", "GET", "/", "", "Authorization", "Bearer private-secret", http.StatusBadRequest},
		{"proxy authorization", "GET", "/", "", "Proxy-Authorization", "private-secret", http.StatusBadRequest},
		{"cookie", "GET", "/", "", "Cookie", "session=private-secret", http.StatusBadRequest},
		{"forwarded", "GET", "/", "", "X-Forwarded-User", "private-secret", http.StatusBadRequest},
		{"origin", "GET", "/", "", "Origin", "https://private-secret", http.StatusBadRequest},
		{"device", "GET", "/", "", "X-Device-Id", "private-secret", http.StatusBadRequest},
		{"upgrade", "GET", "/", "", "Upgrade", "websocket", http.StatusBadRequest},
		{"connection upgrade", "GET", "/", "", "Connection", "upgrade", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, url+tc.path, body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.status)
			}
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Error("missing no-store")
			}
			if tc.status == http.StatusOK && (!strings.Contains(string(data), "public help") || !strings.Contains(string(data), "contact")) {
				t.Fatalf("missing help: %q", data)
			}
			if tc.status != http.StatusOK && strings.Contains(string(data), "Northstar public help") {
				t.Error("denial disclosed help")
			}
			for _, secret := range []string{"private-secret", proofSubject, "proof-origin", "internal_ref"} {
				if strings.Contains(string(data), secret) {
					t.Errorf("response disclosed %q", secret)
				}
			}
		})
	}
	for _, secret := range []string{"private-secret", proofSubject, "proof-origin", "internal_ref", "/console"} {
		if strings.Contains(audit.text(), secret) {
			t.Errorf("audit disclosed %q", secret)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(audit.text()), "\n") {
		var event gatewayDecision
		if err := json.Unmarshal([]byte(line), &event); err != nil || event.Time == "" || event.Decision == "" || event.Status == 0 || event.Reason == "" {
			t.Errorf("invalid audit: %s", line)
		}
		t.Log("source-evidence", "portal", line)
	}
	untrusted := proofHTTPClient("127.0.0.1", nil, proofNewAuthority(t, "other CA").pool(), tls.VersionTLS13, tls.VersionTLS13, "")
	defer untrusted.CloseIdleConnections()
	if res, err := untrusted.Get(url); err == nil {
		_ = res.Body.Close()
		t.Error("untrusted certificate accepted")
	}
	wrongName := proofHTTPClient("127.0.0.1", nil, ca.pool(), tls.VersionTLS13, tls.VersionTLS13, "wrong.example")
	defer wrongName.CloseIdleConnections()
	if res, err := wrongName.Get(url); err == nil {
		_ = res.Body.Close()
		t.Error("wrong certificate name accepted")
	}
	oldTLS := proofHTTPClient("127.0.0.1", nil, ca.pool(), tls.VersionTLS12, tls.VersionTLS12, "")
	defer oldTLS.CloseIdleConnections()
	if res, err := oldTLS.Get(url); err == nil {
		_ = res.Body.Close()
		t.Error("TLS 1.2 accepted")
	}
}

func TestPortalBadConfig(t *testing.T) {
	ca := proofNewAuthority(t, "portal config CA")
	identity := ca.issue(t, x509.ExtKeyUsageServerAuth, true)
	cases := []string{
		`{}`,
		`{"listen":"127.0.0.1:443","published_ip":"127.0.0.1","extra":true}`,
		`{"listen":"127.0.0.1:443","listen":"127.0.0.1:443","published_ip":"127.0.0.1"}`,
		`{"listen":"0.0.0.0:443","published_ip":"127.0.0.1"}`,
		`{"listen":"198.51.100.1:443","published_ip":"127.0.0.1"}`,
		`{"listen":"127.0.0.1:0","published_ip":"127.0.0.1"}`,
		`{"listen":"127.0.0.1:443","published_ip":"10.13.52.10"}`,
		`{"listen":"127.0.0.1:443","published_ip":"0.0.0.0"}`,
		`{"listen":"127.0.0.1:443","published_ip":"224.0.0.1"}`,
		`{"listen":"127.0.0.1:443","published_ip":"::1"}`,
		`{"listen":"127.0.0.1:443","published_ip":"198.51.100.12"}`,
	}
	for _, policy := range cases {
		t.Run(policy, func(t *testing.T) {
			dir := t.TempDir()
			portalFiles(t, dir, identity, policy)
			if _, err := newPortal(dir, io.Discard); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	t.Run("wrong certificate usage", func(t *testing.T) {
		dir := t.TempDir()
		clientCert := ca.issue(t, x509.ExtKeyUsageClientAuth, true)
		portalFiles(t, dir, clientCert, `{"listen":"127.0.0.1:443","published_ip":"127.0.0.1"}`)
		if _, err := newPortal(dir, io.Discard); err == nil {
			t.Fatal("client certificate accepted for server")
		}
	})
	t.Run("missing key", func(t *testing.T) {
		dir := t.TempDir()
		proofWriteFile(t, filepath.Join(dir, "policy.json"), []byte(`{"listen":"127.0.0.1:443","published_ip":"127.0.0.1"}`))
		proofWriteFile(t, filepath.Join(dir, "portal.crt"), identity.certPEM)
		if _, err := newPortal(dir, io.Discard); err == nil {
			t.Fatal("missing key accepted")
		}
	})
}
