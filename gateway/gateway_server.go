package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const gatewayResponseLimit = 1 << 20

type gatewayAudit struct {
	writer io.Writer
	mutex  sync.Mutex
}

type gatewayDecision struct {
	Time       string `json:"time"`
	Decision   string `json:"decision"`
	Status     int    `json:"status"`
	Reason     string `json:"reason"`
	App        string `json:"app"`
	DurationMS int64  `json:"duration_ms"`

	body        []byte
	contentType string
}

func (a *gatewayAudit) record(decision gatewayDecision) error {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	return json.NewEncoder(a.writer).Encode(decision)
}

type gatewayServer struct {
	dir       string
	policy    *gatewayPolicy
	apps      map[string]*gatewayApp
	issuer    *rsa.PublicKey
	clientCAs *x509.CertPool
	transport *http.Transport
	audit     gatewayAudit
	requests  chan struct{}
	ips       *gatewayIPS
}

func gatewayDeny(reason string, status int) gatewayDecision {
	return gatewayDecision{Decision: "deny", Reason: reason, Status: status, body: []byte("request denied\n")}
}

func gatewayError(reason string, status int) gatewayDecision {
	return gatewayDecision{Decision: "error", Reason: reason, Status: status, body: []byte("service unavailable\n")}
}

func (g *gatewayServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var decision gatewayDecision
	select {
	case g.requests <- struct{}{}:
		decision = g.authorize(r)
		<-g.requests
	default:
		decision = gatewayError("capacity", http.StatusServiceUnavailable)
	}
	decision.Time = started.UTC().Format(time.RFC3339)
	decision.DurationMS = time.Since(started).Milliseconds()
	if r.URL != nil && r.RequestURI == r.URL.Path {
		if app := g.apps[r.URL.Path]; app != nil {
			decision.App = app.Path
		}
	}
	if err := g.audit.record(decision); err != nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if decision.contentType != "" {
		w.Header().Set("Content-Type", decision.contentType)
	}
	w.WriteHeader(decision.Status)
	_, _ = w.Write(decision.body)
}

func (g *gatewayServer) authorize(r *http.Request) gatewayDecision {
	if r.Method != http.MethodGet {
		return gatewayDeny("method", http.StatusMethodNotAllowed)
	}
	if r.URL == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.RequestURI != r.URL.Path || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 || len(r.Header.Values("Expect")) != 0 ||
		len(r.Header.Values("Upgrade")) != 0 {
		return gatewayDeny("request", http.StatusBadRequest)
	}
	for _, value := range r.Header.Values("Connection") {
		for _, option := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(option), "upgrade") {
				return gatewayDeny("request", http.StatusBadRequest)
			}
		}
	}
	app := g.apps[r.URL.Path]
	if app == nil {
		if gatewayPath(r.URL.Path) {
			if cert := g.clientCertificate(r, time.Now()); cert != nil {
				if decision, blocked := g.ipsDecision(cert, r.URL.Path, true); blocked {
					return decision
				}
			}
		}
		return gatewayDeny("path", http.StatusNotFound)
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return gatewayDeny("source", http.StatusForbidden)
	}
	address, err := netip.ParseAddr(peer)
	if err != nil {
		return gatewayDeny("source", http.StatusForbidden)
	}
	address = address.Unmap()
	site := ""
	for _, source := range app.Sources {
		if source.network.Contains(address) {
			site = source.Site
			break
		}
	}
	if site == "" {
		return gatewayDeny("source", http.StatusForbidden)
	}
	now := time.Now()
	cert := g.clientCertificate(r, now)
	if cert == nil {
		return gatewayDeny("client_certificate", http.StatusUnauthorized)
	}
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 {
		return gatewayDeny("authorization", http.StatusUnauthorized)
	}
	scheme, encoded, ok := strings.Cut(authorization[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || encoded == "" {
		return gatewayDeny("authorization", http.StatusUnauthorized)
	}
	claims, err := gatewayVerifyToken(encoded, g.policy, app, site, g.issuer, cert, now)
	if err != nil {
		return gatewayDeny("authorization", http.StatusUnauthorized)
	}
	if err := gatewayCheckSnapshot(g.dir, cert, claims, time.Now()); err != nil {
		return gatewayDeny("posture_or_revocation", http.StatusForbidden)
	}
	if decision, blocked := g.ipsDecision(cert, "", false); blocked {
		return decision
	}
	return g.forward(r, app, claims)
}

func (g *gatewayServer) clientCertificate(r *http.Request, now time.Time) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return nil
	}
	cert := r.TLS.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, intermediate := range r.TLS.PeerCertificates[1:] {
		intermediates.AddCert(intermediate)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         g.clientCAs,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime:   now,
	}); err != nil {
		return nil
	}
	return cert
}

func (g *gatewayServer) forward(incoming *http.Request, app *gatewayApp, claims gatewayClaims) gatewayDecision {
	ctx, cancel := context.WithTimeout(incoming.Context(), 8*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, app.origin.String()+app.Path, nil)
	if err != nil {
		return gatewayError("origin_request", http.StatusBadGateway)
	}
	request.Header.Set("X-Access-Subject", claims.subject)
	request.Header.Set("X-Access-Role", claims.role)
	request.Header["User-Agent"] = nil
	response, err := g.transport.RoundTrip(request)
	if err != nil {
		return gatewayError("origin_unavailable", http.StatusBadGateway)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > gatewayResponseLimit {
		return gatewayError("origin_response", http.StatusBadGateway)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, gatewayResponseLimit+1))
	if err != nil || len(body) > gatewayResponseLimit {
		return gatewayError("origin_response", http.StatusBadGateway)
	}
	contentType := ""
	if types := response.Header.Values("Content-Type"); len(types) == 1 {
		if mediaType, _, err := mime.ParseMediaType(types[0]); err == nil && mediaType == "application/json" {
			contentType = "application/json"
		}
	}
	return gatewayDecision{Decision: "allow", Reason: "authorized", Status: http.StatusOK, body: body, contentType: contentType}
}

func newServer(dir string, audit io.Writer) (*http.Server, error) {
	if strings.TrimSpace(dir) == "" || audit == nil {
		return nil, errors.New("configuration directory and audit writer are required")
	}
	policy, err := gatewayLoadPolicy(dir)
	if err != nil {
		return nil, err
	}
	frontend, err := gatewayLoadPair(dir, "gateway", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, fmt.Errorf("load gateway certificate: %w", err)
	}
	host, _, _ := net.SplitHostPort(policy.Listen)
	if frontend.Leaf.VerifyHostname(host) != nil {
		return nil, errors.New("gateway certificate does not cover listen address")
	}
	if frontend.Leaf.VerifyHostname(policy.PublishedIP) != nil {
		return nil, errors.New("gateway certificate does not cover published address")
	}
	clientCAs, err := gatewayLoadCAs(filepath.Join(dir, "devices-ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("load device trust: %w", err)
	}
	issuer, err := gatewayLoadIssuer(filepath.Join(dir, "issuer.pem"))
	if err != nil {
		return nil, fmt.Errorf("load issuer key: %w", err)
	}
	originCAs, err := gatewayLoadCAs(filepath.Join(dir, "origins-ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("load origin trust: %w", err)
	}
	connector, err := gatewayLoadPair(dir, "connector", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, fmt.Errorf("load connector certificate: %w", err)
	}
	if bytes.Equal(frontend.Leaf.RawSubjectPublicKeyInfo, connector.Leaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("gateway and connector must use distinct keys")
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: originCAs, Certificates: []tls.Certificate{connector}},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConns:           64,
		MaxIdleConnsPerHost:    8,
		MaxConnsPerHost:        64,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     true,
	}
	gateway := &gatewayServer{
		dir:       dir,
		policy:    policy,
		apps:      make(map[string]*gatewayApp, len(policy.Apps)),
		issuer:    issuer,
		clientCAs: clientCAs,
		transport: transport,
		audit:     gatewayAudit{writer: audit},
		requests:  make(chan struct{}, 128),
		ips:       newGatewayIPS(),
	}
	for i := range policy.Apps {
		gateway.apps[policy.Apps[i].Path] = &policy.Apps[i]
	}
	server := protectedServer(policy.Listen, gateway, frontend, clientCAs)
	server.RegisterOnShutdown(transport.CloseIdleConnections)
	return server, nil
}

func protectedServer(addr string, handler http.Handler, frontend tls.Certificate, clientCAs *x509.CertPool) *http.Server {
	var connections atomic.Int64
	return &http.Server{
		Addr:    addr,
		Handler: handler,
		TLSConfig: &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			Certificates:           []tls.Certificate{frontend},
			ClientAuth:             tls.RequireAndVerifyClientCert,
			ClientCAs:              clientCAs,
			NextProtos:             []string{"http/1.1"},
		},
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(conn net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if connections.Add(1) > 256 {
					_ = conn.Close()
				}
			case http.StateClosed, http.StateHijacked:
				connections.Add(-1)
			}
		},
	}
}

func gatewayServiceLog(event, reason string) {
	_ = json.NewEncoder(os.Stdout).Encode(struct {
		Event  string `json:"event"`
		Reason string `json:"reason"`
	}{Event: event, Reason: reason})
}

func main() {
	dir := flag.String("dir", "/etc/branch-access", "private configuration directory")
	mode := flag.String("mode", "edge", "edge, origin, portal, or seal (stdin JSON to stdout ciphertext)")
	check := flag.Bool("check", false, "validate configuration without listening")
	flag.Parse()
	if flag.NArg() != 0 || strings.TrimSpace(*dir) == "" {
		gatewayServiceLog("error", "invalid arguments")
		os.Exit(2)
	}
	var server *http.Server
	var err error
	switch *mode {
	case "edge":
		server, err = newServer(*dir, os.Stdout)
		if err == nil && *check {
			var snapshot gatewaySnapshot
			if snapshot.load(*dir, time.Now()) != nil {
				err = errors.New("missing, malformed or stale device snapshot")
			}
		}
	case "origin":
		server, err = newOrigin(*dir, os.Stdout)
	case "portal":
		server, err = newPortal(*dir, os.Stdout)
	case "seal":
		if *check || sealReport(*dir, os.Stdin, os.Stdout) != nil {
			fmt.Fprintln(os.Stderr, "cannot seal report")
			os.Exit(1)
		}
		return
	default:
		gatewayServiceLog("error", "invalid mode")
		os.Exit(2)
	}
	if err != nil {
		gatewayServiceLog("error", err.Error())
		os.Exit(1)
	}
	if *check {
		gatewayServiceLog("configuration", "valid")
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
		close(done)
	}()
	if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		gatewayServiceLog("error", "listener failed")
		os.Exit(1)
	}
	if ctx.Err() != nil {
		<-done
	}
}
