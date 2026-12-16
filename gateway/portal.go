package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type portalPolicy struct {
	Listen      string `json:"listen"`
	PublishedIP string `json:"published_ip"`
}

func newPortal(dir string, writer io.Writer) (*http.Server, error) {
	data, err := gatewayReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return nil, err
	}
	var policy portalPolicy
	if err := gatewayDecodeJSON(data, &policy); err != nil {
		return nil, err
	}
	if err := gatewayFields(data, "listen", "published_ip"); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(policy.Listen)
	if err != nil {
		return nil, errors.New("invalid portal listen address")
	}
	ip, err := netip.ParseAddr(host)
	n, portErr := strconv.Atoi(port)
	if err != nil || !ip.Is4() || !(ip.IsPrivate() || ip.IsLoopback()) || portErr != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid portal listen address")
	}
	if !publicationAddress(policy.PublishedIP) {
		return nil, errors.New("invalid portal published address")
	}
	cert, err := gatewayLoadPair(dir, "portal", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	if err := cert.Leaf.VerifyHostname(policy.PublishedIP); err != nil {
		return nil, errors.New("portal certificate does not cover published address")
	}
	audit := gatewayAudit{writer: writer}
	requests := make(chan struct{}, 256)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		d := gatewayError("capacity", http.StatusServiceUnavailable)
		select {
		case requests <- struct{}{}:
			defer func() { <-requests }()
			d = portalDecision(r)
		default:
		}
		d.Time, d.DurationMS = start.UTC().Format(time.RFC3339), time.Since(start).Milliseconds()
		if d.Status == http.StatusOK {
			d.App = "/"
		}
		if audit.record(d) != nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(d.Status)
		_, _ = w.Write(d.body)
	})
	srv := protectedServer(policy.Listen, handler, cert, nil)
	srv.TLSConfig.ClientAuth = tls.NoClientCert
	srv.TLSConfig.SessionTicketsDisabled = true
	srv.SetKeepAlivesEnabled(false)
	return srv, nil
}

func portalDecision(r *http.Request) gatewayDecision {
	if r.Method != http.MethodGet {
		return gatewayDeny("method", http.StatusMethodNotAllowed)
	}
	if r.URL == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.RequestURI != r.URL.Path ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return gatewayDeny("request", http.StatusBadRequest)
	}
	if r.URL.Path != "/" {
		return gatewayDeny("path", http.StatusNotFound)
	}
	for name := range r.Header {
		switch strings.ToLower(name) {
		case "accept", "accept-encoding", "accept-language", "user-agent", "sec-fetch-dest",
			"sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile",
			"sec-ch-ua-platform", "upgrade-insecure-requests", "cache-control", "pragma", "priority", "dnt":
		case "connection":
			for _, value := range r.Header.Values(name) {
				for _, option := range strings.Split(value, ",") {
					if !strings.EqualFold(strings.TrimSpace(option), "close") && !strings.EqualFold(strings.TrimSpace(option), "keep-alive") {
						return gatewayDeny("request", http.StatusBadRequest)
					}
				}
			}
		default:
			return gatewayDeny("request", http.StatusBadRequest)
		}
	}
	return gatewayDecision{Decision: "allow", Reason: "public_help", Status: http.StatusOK, body: []byte("Northstar public help\nFor assistance, contact your Northstar representative.\n")}
}
