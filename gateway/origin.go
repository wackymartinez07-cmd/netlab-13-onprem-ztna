package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// Each on-premises origin serves exactly one labelled, read-only report.
type originPolicy struct {
	Listen         string   `json:"listen"`
	Path           string   `json:"path"`
	Role           string   `json:"role"`
	Classification string   `json:"classification"`
	Connectors     []string `json:"connectors"`
}

type report struct {
	AsOf        string  `json:"as_of"`
	Total       *uint64 `json:"total"`
	Exceptions  *uint64 `json:"exceptions"`
	InternalRef string  `json:"internal_ref"`
}

type vault struct {
	policy originPolicy
	aead   cipher.AEAD
	tag    []byte
	file   string
}

func loadVault(dir string) (*vault, error) {
	data, err := gatewayReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return nil, err
	}
	var p originPolicy
	if gatewayDecodeJSON(data, &p) != nil || gatewayFields(data, "listen", "path", "role", "classification", "connectors") != nil {
		return nil, errors.New("invalid origin policy")
	}
	listen, err := netip.ParseAddrPort(p.Listen)
	label := regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	if err != nil || !listen.Addr().Is4() || !(listen.Addr().IsPrivate() || listen.Addr().IsLoopback()) ||
		listen.Port() == 0 || !gatewayPath(p.Path) || !label.MatchString(p.Role) || !label.MatchString(p.Classification) ||
		len(p.Connectors) != 2 || p.Connectors[0] == p.Connectors[1] {
		return nil, errors.New("invalid origin boundary")
	}
	workload := regexp.MustCompile(`^spiffe://[a-z0-9.-]+/edge/[a-z0-9-]+$`)
	for _, id := range p.Connectors {
		if !workload.MatchString(id) {
			return nil, errors.New("invalid connector URI")
		}
	}
	key, err := gatewayReadFile(filepath.Join(dir, "data.key"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("expected a 32-byte data key")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	// A report copied to a different resource, role or classification must not open.
	tag := []byte("northstar/v1\x00" + p.Path + "\x00" + p.Role + "\x00" + p.Classification)
	return &vault{p, aead, tag, filepath.Join(dir, "report.sealed")}, nil
}

func readReport(data []byte) (report, error) {
	var r report
	if gatewayDecodeJSON(data, &r) != nil || gatewayFields(data, "as_of", "total", "exceptions", "internal_ref") != nil ||
		r.Total == nil || r.Exceptions == nil || *r.Exceptions > *r.Total || len(r.InternalRef) == 0 || len(r.InternalRef) > 256 {
		return report{}, errors.New("invalid aggregate report")
	}
	if _, err := time.Parse(time.DateOnly, r.AsOf); err != nil {
		return report{}, errors.New("invalid report date")
	}
	return r, nil
}

func sealReport(dir string, input io.Reader, output io.Writer) error {
	v, err := loadVault(dir)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(input, 4097))
	defer clear(data)
	if err != nil || len(data) > 4096 {
		return errors.New("invalid input size")
	}
	if _, err := readReport(data); err != nil {
		return err
	}
	_, err = output.Write(v.aead.Seal(nil, nil, data, v.tag))
	return err
}

func (v *vault) summary() ([]byte, error) {
	sealed, err := gatewayReadFile(v.file)
	if err != nil {
		return nil, err
	}
	plain, err := v.aead.Open(nil, nil, sealed, v.tag)
	if err != nil {
		return nil, errors.New("report authentication failed")
	}
	defer clear(plain)
	r, err := readReport(plain)
	if err != nil {
		return nil, err
	}
	// Positive projection: never serialize the stored object or the internal reference.
	return json.Marshal(struct {
		Classification string `json:"classification"`
		AsOf           string `json:"as_of"`
		Total          uint64 `json:"total"`
		Exceptions     uint64 `json:"exceptions"`
	}{v.policy.Classification, r.AsOf, *r.Total, *r.Exceptions})
}

func newOrigin(dir string, writer io.Writer) (*http.Server, error) {
	v, err := loadVault(dir)
	if err != nil {
		return nil, err
	}
	if _, err := v.summary(); err != nil {
		return nil, err
	}
	cert, err := gatewayLoadPair(dir, "origin", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	addr, _ := netip.ParseAddrPort(v.policy.Listen)
	if err := cert.Leaf.VerifyHostname(addr.Addr().String()); err != nil {
		return nil, errors.New("origin certificate does not cover listen address")
	}
	clients, err := gatewayLoadCAs(filepath.Join(dir, "connectors-ca.crt"))
	if err != nil {
		return nil, err
	}
	audit := gatewayAudit{writer: writer}
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		d := gatewayDeny("workload_boundary", http.StatusForbidden)
		if r.Method == http.MethodGet && r.RequestURI == v.policy.Path && r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
			len(r.Header.Values("X-Access-Role")) == 1 && r.Header.Get("X-Access-Role") == v.policy.Role &&
			len(r.Header.Values("X-Access-Subject")) == 1 && gatewayIdentity(r.Header.Get("X-Access-Subject")) {
			body, err := v.summary()
			if err != nil {
				d = gatewayError("report_unavailable", http.StatusServiceUnavailable)
			} else {
				d = gatewayDecision{Status: http.StatusOK, Decision: "allow", Reason: "summary_released", body: body}
			}
		}
		d.Time, d.App, d.DurationMS = start.UTC().Format(time.RFC3339), v.policy.Path, time.Since(start).Milliseconds()
		if audit.record(d) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if d.Status == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(d.Status)
		_, _ = w.Write(d.body)
	})
	srv := protectedServer(v.policy.Listen, serve, cert, clients)
	srv.SetKeepAlivesEnabled(false)
	srv.TLSConfig.SessionTicketsDisabled = true
	srv.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 {
			return errors.New("unverified client")
		}
		leaf := state.PeerCertificates[0]
		if leaf.IsCA || len(leaf.URIs) != 1 || !slices.Contains(v.policy.Connectors, leaf.URIs[0].String()) {
			return errors.New("unapproved connector")
		}
		return nil
	}
	return srv, nil
}
