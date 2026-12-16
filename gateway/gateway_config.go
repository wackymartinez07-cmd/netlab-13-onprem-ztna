package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type gatewaySource struct {
	Site    string `json:"site"`
	Prefix  string `json:"prefix"`
	network netip.Prefix
}

type gatewayApp struct {
	Path    string          `json:"path"`
	Role    string          `json:"role"`
	Sources []gatewaySource `json:"sources"`
	Scope   string          `json:"scope"`
	Origin  string          `json:"origin"`

	origin *url.URL
}

type gatewayPolicy struct {
	Listen      string       `json:"listen"`
	PublishedIP string       `json:"published_ip"`
	Issuer      string       `json:"issuer"`
	Audience    string       `json:"audience"`
	ClientID    string       `json:"client_id"`
	Apps        []gatewayApp `json:"apps"`
}

func gatewayIdentity(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' || s[i] == ',' || s[i] == '"' || s[i] == '\\' {
			return false
		}
	}
	return true
}

func gatewayPath(s string) bool {
	if len(s) < 2 || len(s) > 256 || s[0] != '/' || path.Clean(s) != s {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || strings.ContainsRune("/-._~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func gatewayOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, errors.New("invalid origin URL")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip.Zone() != "" || ip.Is4In6() || (!ip.IsLoopback() && !(ip.Is4() && ip.IsPrivate())) {
		return nil, errors.New("origin must be a private IPv4 or loopback IP address")
	}
	port := u.Port()
	if port == "" {
		host := ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
		if u.Host != host {
			return nil, errors.New("invalid origin host")
		}
	} else {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || u.Host != net.JoinHostPort(ip.String(), port) {
			return nil, errors.New("invalid origin port")
		}
	}
	return u, nil
}

func gatewayLoadPolicy(dir string) (*gatewayPolicy, error) {
	data, err := gatewayReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	var policy gatewayPolicy
	if err := gatewayDecodeJSON(data, &policy); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	if err := gatewayFields(data, "listen", "published_ip", "issuer", "audience", "client_id", "apps"); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	var raw struct {
		Apps []json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if len(policy.Apps) == 0 || len(policy.Apps) > 128 {
		return nil, errors.New("policy must contain 1 to 128 applications")
	}
	host, port, err := net.SplitHostPort(policy.Listen)
	if err != nil {
		return nil, errors.New("invalid listen address")
	}
	listenIP, err := netip.ParseAddr(host)
	if err != nil || !listenIP.Is4() || !(listenIP.IsPrivate() || listenIP.IsLoopback()) {
		return nil, errors.New("listen address must be an explicit IP")
	}
	if !publicationAddress(policy.PublishedIP) {
		return nil, errors.New("invalid published IP")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("invalid listen port")
	}
	issuer, err := url.Parse(policy.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil ||
		issuer.Opaque != "" || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" ||
		strings.ContainsAny(policy.Issuer, "?#") || !gatewayIdentity(policy.Issuer) ||
		!gatewayIdentity(policy.Audience) || !gatewayIdentity(policy.ClientID) {
		return nil, errors.New("invalid issuer, audience, or client ID")
	}
	paths := make(map[string]bool, len(policy.Apps))
	var networks []netip.Prefix
	for i := range policy.Apps {
		app := &policy.Apps[i]
		if err := gatewayFields(raw.Apps[i], "path", "role", "sources", "scope", "origin"); err != nil {
			return nil, fmt.Errorf("application %d: %w", i, err)
		}
		if !gatewayPath(app.Path) || paths[app.Path] || !gatewayIdentity(app.Role) || !gatewayIdentity(app.Scope) {
			return nil, fmt.Errorf("application %d has an invalid path, role, or scope", i)
		}
		paths[app.Path] = true
		for _, other := range policy.Apps[:i] {
			if app.Role == other.Role || app.Scope == other.Scope || app.Origin == other.Origin {
				return nil, fmt.Errorf("application %d shares a role, scope or origin", i)
			}
		}
		var rawApp struct {
			Sources []json.RawMessage `json:"sources"`
		}
		if err := json.Unmarshal(raw.Apps[i], &rawApp); err != nil || len(app.Sources) == 0 || len(app.Sources) > 4 {
			return nil, fmt.Errorf("application %d has invalid sources", i)
		}
		sites := make(map[string]bool, len(app.Sources))
		for j := range app.Sources {
			source := &app.Sources[j]
			if err := gatewayFields(rawApp.Sources[j], "site", "prefix"); err != nil {
				return nil, fmt.Errorf("application %d source %d: %w", i, j, err)
			}
			switch source.Site {
			case "hq", "chicago", "dallas", "remote":
			default:
				return nil, fmt.Errorf("application %d source %d has an invalid site", i, j)
			}
			if sites[source.Site] || ((app.Path == "/console" || app.Role == "it-admin") && source.Site != "hq") {
				return nil, fmt.Errorf("application %d source %d has a duplicate or unauthorized site", i, j)
			}
			sites[source.Site] = true
			prefix, err := netip.ParsePrefix(source.Prefix)
			if err != nil || prefix != prefix.Masked() || !prefix.Addr().Is4() {
				return nil, fmt.Errorf("application %d source %d has an invalid prefix", i, j)
			}
			address := prefix.Addr()
			if source.Site == "remote" {
				if prefix.Bits() != 32 || !(address.IsLoopback() || (address.IsGlobalUnicast() && !address.IsPrivate())) {
					return nil, fmt.Errorf("application %d source %d has an invalid remote prefix", i, j)
				}
			} else if !((address.IsPrivate() && prefix.Bits() >= 16) || (address.IsLoopback() && prefix.Bits() >= 8)) {
				return nil, fmt.Errorf("application %d source %d has an invalid site prefix", i, j)
			}
			for _, other := range networks {
				if prefix.Overlaps(other) {
					return nil, fmt.Errorf("application %d source %d overlaps another source", i, j)
				}
			}
			source.network = prefix
			networks = append(networks, prefix)
		}
		if !sites["hq"] {
			return nil, fmt.Errorf("application %d has no HQ source", i)
		}
		app.origin, err = gatewayOrigin(app.Origin)
		if err != nil {
			return nil, fmt.Errorf("application %d: %w", i, err)
		}
	}
	return &policy, nil
}

func publicationAddress(value string) bool {
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.Is4() && (addr.IsLoopback() || (addr.IsGlobalUnicast() && !addr.IsPrivate()))
}

func gatewayLoadCAs(name string) (*x509.CertPool, error) {
	data, err := gatewayReadFile(name)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid certificate bundle")
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid certificate bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, errors.New("invalid CA certificate")
		}
		pool.AddCert(cert)
		count++
		rest = bytes.TrimSpace(remaining)
	}
	if count == 0 {
		return nil, errors.New("empty certificate bundle")
	}
	return pool, nil
}

func gatewayLoadPair(dir, name string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	certPEM, err := gatewayReadFile(filepath.Join(dir, name+".crt"))
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := gatewayReadFile(filepath.Join(dir, name+".key"))
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		(leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return tls.Certificate{}, errors.New("invalid or expired endpoint certificate")
	}
	if len(leaf.ExtKeyUsage) != 0 {
		allowed := false
		for _, item := range leaf.ExtKeyUsage {
			if item == usage || item == x509.ExtKeyUsageAny {
				allowed = true
			}
		}
		if !allowed {
			return tls.Certificate{}, errors.New("certificate has incorrect extended key usage")
		}
	}
	pair.Leaf = leaf
	return pair, nil
}

func gatewayLoadIssuer(name string) (*rsa.PublicKey, error) {
	data, err := gatewayReadFile(name)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) {
		return nil, errors.New("issuer must be a PKIX public key")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("issuer must contain one PKIX public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	public, ok := key.(*rsa.PublicKey)
	if !ok || public.N.BitLen() < 2048 || public.E < 3 || public.E%2 == 0 {
		return nil, errors.New("issuer must be an RSA key of at least 2048 bits")
	}
	return public, nil
}
