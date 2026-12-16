package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	proofIssuer   = "https://id.corp.test"
	proofAudience = "urn:branch:access"
	proofClientID = "branch-client"
	proofSubject  = "proof-private-subject-723"
	proofJTI      = "proof-token-id"
)

type proofAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

type proofIdentity struct {
	certPEM []byte
	keyPEM  []byte
	pair    tls.Certificate
	thumb   string
}

func proofSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial
}

func proofNewAuthority(t *testing.T, name string) *proofAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          proofSerial(t),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &proofAuthority{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *proofAuthority) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

func (ca *proofAuthority) issue(t *testing.T, usage x509.ExtKeyUsage, server bool) proofIdentity {
	t.Helper()
	now := time.Now()
	return ca.issueDuring(t, usage, server, now.Add(-time.Hour), now.Add(time.Hour))
}

func (ca *proofAuthority) issueDuring(t *testing.T, usage x509.ExtKeyUsage, server bool, notBefore, notAfter time.Time, identities ...string) proofIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          proofSerial(t),
		Subject:               pkix.Name{CommonName: "ephemeral-test-identity"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	if server {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	for _, name := range identities {
		u, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, u)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	return proofIdentity{certPEM: certPEM, keyPEM: keyPEM, pair: pair, thumb: base64.RawURLEncoding.EncodeToString(digest[:])}
}

type proofSourceEntry struct {
	Site   string `json:"site"`
	Prefix string `json:"prefix"`
}

type proofApp struct {
	Path    string             `json:"path"`
	Role    string             `json:"role"`
	Sources []proofSourceEntry `json:"sources"`
	Scope   string             `json:"scope"`
	Origin  string             `json:"origin"`
}

type proofPolicy struct {
	Listen      string     `json:"listen"`
	PublishedIP string     `json:"published_ip"`
	Issuer      string     `json:"issuer"`
	Audience    string     `json:"audience"`
	ClientID    string     `json:"client_id"`
	Apps        []proofApp `json:"apps"`
}

type proofDevice struct {
	Thumbprint string `json:"thumbprint"`
	Subject    string `json:"subject"`
	Compliant  bool   `json:"compliant"`
}

type proofSnapshot struct {
	UpdatedAt int64         `json:"updated_at"`
	Devices   []proofDevice `json:"devices"`
	Revoked   []string      `json:"revoked"`
}

type proofAudit struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (a *proofAudit) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.b.Write(p)
}

func (a *proofAudit) text() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.b.String()
}

type proofObserved struct {
	method    string
	path      string
	header    http.Header
	peerThumb string
}

type proofOrigin struct {
	dir      string
	audit    proofAudit
	mu       sync.Mutex
	count    int
	last     proofObserved
	location string
	marker   string
	addr     string
	server   *http.Server
	done     chan error
	stopOnce sync.Once
}

func proofNewOrigin(t *testing.T, serverCA, connectorCA *proofAuthority, marker string) *proofOrigin {
	t.Helper()
	identity := serverCA.issue(t, x509.ExtKeyUsageServerAuth, true)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &proofOrigin{marker: marker, addr: listener.Addr().String(), done: make(chan error, 1)}
	o.server = &http.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{identity.pair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    connectorCA.pool(),
			MinVersion:   tls.VersionTLS12,
		},
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			digest := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
			o.mu.Lock()
			o.count++
			o.last = proofObserved{method: r.Method, path: r.URL.EscapedPath(), header: r.Header.Clone(), peerThumb: base64.RawURLEncoding.EncodeToString(digest[:])}
			location := o.location
			o.mu.Unlock()
			if location != "" {
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, o.marker)
		}),
	}
	go func() { o.done <- o.server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { o.stop(t) })
	return o
}

func (o *proofOrigin) stop(t *testing.T) {
	t.Helper()
	o.stopOnce.Do(func() {
		if err := o.server.Close(); err != nil {
			t.Errorf("close origin: %v", err)
		}
		if err := <-o.done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve origin: %v", err)
		}
	})
}

func (o *proofOrigin) observed() (int, proofObserved) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.count, o.last
}

func (o *proofOrigin) redirect(location string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.location = location
}

type proofOptions struct {
	realConnector      string
	snapshot           string
	untrustedOrigin    int // One-based app index; zero leaves all origins trusted.
	untrustedConnector int
}

type proofHarness struct {
	dir       string
	addr      string
	policy    proofPolicy
	snapshot  proofSnapshot
	device    proofIdentity
	other     proofIdentity
	rogue     proofIdentity
	connector proofIdentity
	gatewayCA *proofAuthority
	deviceCA  *proofAuthority
	rogueCA   *proofAuthority
	signer    *rsa.PrivateKey
	origins   [3]*proofOrigin
	audit     *proofAudit
	server    *http.Server
	done      chan error
	stopOnce  sync.Once
}

func proofWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func proofJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func proofNewHarness(t *testing.T, options proofOptions) *proofHarness {
	t.Helper()
	h := &proofHarness{dir: t.TempDir(), audit: &proofAudit{}, done: make(chan error, 1)}
	h.gatewayCA = proofNewAuthority(t, "gateway-root")
	h.deviceCA = proofNewAuthority(t, "device-root")
	originCA := proofNewAuthority(t, "origin-root")
	connectorCA := proofNewAuthority(t, "connector-root")
	h.rogueCA = proofNewAuthority(t, "untrusted-root")
	gateway := h.gatewayCA.issue(t, x509.ExtKeyUsageServerAuth, true)
	h.device = h.deviceCA.issue(t, x509.ExtKeyUsageClientAuth, false)
	h.other = h.deviceCA.issue(t, x509.ExtKeyUsageClientAuth, false)
	h.rogue = h.rogueCA.issue(t, x509.ExtKeyUsageClientAuth, false)
	if options.realConnector != "" {
		now := time.Now()
		h.connector = connectorCA.issueDuring(t, x509.ExtKeyUsageClientAuth, false, now.Add(-time.Hour), now.Add(time.Hour), options.realConnector)
	} else {
		h.connector = connectorCA.issue(t, x509.ExtKeyUsageClientAuth, false)
	}
	var err error
	h.signer, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&h.signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"gateway.crt":    gateway.certPEM,
		"gateway.key":    gateway.keyPEM,
		"devices-ca.crt": h.deviceCA.pem,
		"issuer.pem":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}),
		"origins-ca.crt": originCA.pem,
		"connector.crt":  h.connector.certPEM,
		"connector.key":  h.connector.keyPEM,
	}
	for name, data := range files {
		proofWriteFile(t, filepath.Join(h.dir, name), data)
	}
	roles := []struct {
		path, role, scope string
		sources           []proofSourceEntry
	}{
		{"/ledger", "finance", "ledger:read", []proofSourceEntry{
			{"hq", "127.0.10.0/24"}, {"chicago", "127.0.11.0/24"},
			{"dallas", "127.0.12.0/24"}, {"remote", "127.0.110.11/32"},
		}},
		{"/stock", "operations", "stock:read", []proofSourceEntry{
			{"hq", "127.0.20.0/24"}, {"chicago", "127.0.21.0/24"},
			{"dallas", "127.0.22.0/24"}, {"remote", "127.0.120.75/32"},
		}},
		{"/console", "it-admin", "console:read", []proofSourceEntry{{"hq", "127.0.30.0/24"}}},
	}
	h.policy = proofPolicy{Listen: "127.0.0.1:443", PublishedIP: "127.0.0.1", Issuer: proofIssuer, Audience: proofAudience, ClientID: proofClientID}
	for i, role := range roles {
		serverCA, acceptedCA := originCA, connectorCA
		if options.untrustedOrigin == i+1 {
			serverCA = h.rogueCA
		}
		if options.untrustedConnector == i+1 {
			acceptedCA = h.rogueCA
		}
		if options.realConnector != "" {
			h.origins[i] = protectedOrigin(t, serverCA, acceptedCA, role.path, role.role)
		} else {
			h.origins[i] = proofNewOrigin(t, serverCA, acceptedCA, "proof-origin-"+role.role)
		}
		h.policy.Apps = append(h.policy.Apps, proofApp{Path: role.path, Role: role.role, Sources: role.sources, Scope: role.scope, Origin: "https://" + h.origins[i].addr})
	}
	proofWriteFile(t, filepath.Join(h.dir, "policy.json"), proofJSON(t, h.policy))
	h.snapshot = proofSnapshot{
		UpdatedAt: time.Now().Unix(),
		Devices:   []proofDevice{{Thumbprint: h.device.thumb, Subject: proofSubject, Compliant: true}},
		Revoked:   []string{},
	}
	switch options.snapshot {
	case "missing":
	case "stale":
		stale := h.snapshot
		stale.UpdatedAt = time.Now().Add(-16 * time.Minute).Unix()
		h.writeSnapshot(t, stale)
	default:
		h.writeSnapshot(t, h.snapshot)
	}
	h.server, err = newServer(h.dir, h.audit)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = listener.Addr().String()
	go func() { h.done <- h.server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { h.stop(t) })
	return h
}

func (h *proofHarness) stop(t *testing.T) {
	t.Helper()
	h.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.server.Shutdown(ctx); err != nil {
			t.Errorf("shutdown gateway: %v", err)
			_ = h.server.Close()
		}
		if err := <-h.done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve gateway: %v", err)
		}
	})
}

func (h *proofHarness) writeRawSnapshot(t *testing.T, data []byte) {
	t.Helper()
	tmp := filepath.Join(h.dir, "devices.next")
	proofWriteFile(t, tmp, data)
	if err := os.Rename(tmp, filepath.Join(h.dir, "devices.json")); err != nil {
		t.Fatal(err)
	}
}

func (h *proofHarness) writeSnapshot(t *testing.T, snapshot proofSnapshot) {
	t.Helper()
	h.writeRawSnapshot(t, proofJSON(t, snapshot))
}

func (h *proofHarness) claims(app int) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":       proofIssuer,
		"aud":       proofAudience,
		"client_id": proofClientID,
		"sub":       proofSubject,
		"jti":       proofJTI,
		"iat":       now.Add(-time.Minute).Unix(),
		"exp":       now.Add(3 * time.Minute).Unix(),
		"nbf":       now.Add(-time.Minute).Unix(),
		"auth_time": now.Add(-time.Minute).Unix(),
		"amr":       []string{"pwd", "mfa"},
		"site":      "hq",
		"role":      h.policy.Apps[app].Role,
		"scope":     h.policy.Apps[app].Scope,
		"cnf":       map[string]any{"x5t#S256": h.device.thumb},
	}
}

func (h *proofHarness) sign(t *testing.T, claims jwt.MapClaims, method jwt.SigningMethod, typ string) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	if typ == "" {
		delete(token.Header, "typ")
	} else {
		token.Header["typ"] = typ
	}
	signed, err := token.SignedString(h.signer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (h *proofHarness) token(t *testing.T, app int) string {
	t.Helper()
	return h.sign(t, h.claims(app), jwt.SigningMethodRS256, "at+jwt")
}

func proofHTTPClient(source string, cert *tls.Certificate, roots *x509.CertPool, minVersion, maxVersion uint16, serverName string) *http.Client {
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: minVersion, MaxVersion: maxVersion, ServerName: serverName}
	if cert != nil {
		tlsConfig.Certificates = []tls.Certificate{*cert}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	return &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, DialContext: dialer.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type proofResponse struct {
	status int
	header http.Header
	body   string
}

func (h *proofHarness) request(t *testing.T, path, source, token string, edit func(*http.Request)) proofResponse {
	t.Helper()
	return h.requestAs(t, &h.device.pair, path, source, token, edit)
}

func (h *proofHarness) requestAs(t *testing.T, cert *tls.Certificate, path, source, token string, edit func(*http.Request)) proofResponse {
	t.Helper()
	client := proofHTTPClient(source, cert, h.gatewayCA.pool(), tls.VersionTLS13, 0, "")
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, "https://"+h.addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if edit != nil {
		edit(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		t.Fatal(err)
	}
	return proofResponse{status: resp.StatusCode, header: resp.Header.Clone(), body: string(body)}
}

func (h *proofHarness) counts() [3]int {
	var counts [3]int
	for i, origin := range h.origins {
		counts[i], _ = origin.observed()
	}
	return counts
}

func proofSource(app int) string {
	return fmt.Sprintf("127.0.%d.2", (app+1)*10)
}

func (h *proofHarness) allow(t *testing.T, app int) proofResponse {
	t.Helper()
	before := h.counts()
	resp := h.request(t, h.policy.Apps[app].Path, proofSource(app), h.token(t, app), nil)
	if resp.status != http.StatusOK || resp.body != h.origins[app].marker {
		t.Fatalf("allow %s: status=%d body=%q", h.policy.Apps[app].Path, resp.status, resp.body)
	}
	if !strings.Contains(strings.ToLower(resp.header.Get("Cache-Control")), "no-store") {
		t.Errorf("allow %s: missing Cache-Control no-store", h.policy.Apps[app].Path)
	}
	before[app]++
	if got := h.counts(); got != before {
		t.Fatalf("allow %s: origin calls=%v, want %v", h.policy.Apps[app].Path, got, before)
	}
	return resp
}

func (h *proofHarness) deny(t *testing.T, path, source, token string, edit func(*http.Request)) proofResponse {
	t.Helper()
	before := h.counts()
	resp := h.request(t, path, source, token, edit)
	if resp.status >= 200 && resp.status < 300 {
		t.Fatalf("denied request %s returned %d", path, resp.status)
	}
	if got := h.counts(); got != before {
		t.Fatalf("denied request %s reached an origin: before=%v after=%v", path, before, got)
	}
	return resp
}
