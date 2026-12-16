package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const privateReport = `{"as_of":"2026-05-18","total":97,"exceptions":3,"internal_ref":"not-for-release-33"}`

func protectedOrigin(t *testing.T, serverCA, connectorCA *proofAuthority, path, role string) *proofOrigin {
	t.Helper()
	identity := serverCA.issue(t, x509.ExtKeyUsageServerAuth, true)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	o := &proofOrigin{dir: t.TempDir(), addr: listener.Addr().String(), done: make(chan error, 1)}
	p := originPolicy{Listen: o.addr, Path: path, Role: role, Classification: "restricted-" + role,
		Connectors: []string{"spiffe://northstar.test/edge/a", "spiffe://northstar.test/edge/b"}}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"policy.json": proofJSON(t, p), "origin.crt": identity.certPEM,
		"origin.key": identity.keyPEM, "connectors-ca.crt": connectorCA.pem, "data.key": key} {
		proofWriteFile(t, filepath.Join(o.dir, name), data)
	}
	var sealed bytes.Buffer
	if err := sealReport(o.dir, strings.NewReader(privateReport), &sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Bytes(), []byte("not-for-release")) {
		t.Fatal("plaintext reached storage")
	}
	proofWriteFile(t, filepath.Join(o.dir, "report.sealed"), sealed.Bytes())
	o.server, err = newOrigin(o.dir, &o.audit)
	if err != nil {
		t.Fatal(err)
	}
	go func() { o.done <- o.server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { o.stop(t) })
	return o
}

func TestClassifiedReleaseAndContainment(t *testing.T) {
	h := proofNewHarness(t, proofOptions{realConnector: "spiffe://northstar.test/edge/a"})
	for i, app := range h.policy.Apps {
		resp := h.request(t, app.Path, proofSource(i), h.token(t, i), nil)
		var body map[string]any
		if resp.status != 200 || resp.header.Get("Content-Type") != "application/json" || resp.header.Get("Cache-Control") != "no-store" ||
			json.Unmarshal([]byte(resp.body), &body) != nil || len(body) != 4 || body["total"] != float64(97) || body["exceptions"] != float64(3) ||
			body["as_of"] != "2026-05-18" || body["classification"] != "restricted-"+app.Role || strings.Contains(resp.body, "not-for-release") {
			t.Fatalf("unexpected release for %s, status %d", app.Path, resp.status)
		}
	}
	// Containment must immediately invalidate the same, still-unexpired credential.
	token := h.token(t, 0)
	get := func() proofResponse { return h.request(t, "/ledger", proofSource(0), token, nil) }
	if get().status != 200 {
		t.Fatal("valid pre-containment read failed")
	}
	cmd := exec.Command("python3", "../ops.py", "quarantine", "--apply", "--", filepath.Join(h.dir, "devices.json"), h.device.thumb)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("containment: %s: %v", out, err)
	}
	for range 5 {
		if resp := get(); resp.status != http.StatusForbidden || strings.Contains(resp.body, "classification") {
			t.Fatal("revoked device read the report")
		}
	}
	h.writeSnapshot(t, h.snapshot)
	if get().status != 200 {
		t.Fatal("fresh posture did not restore access")
	}
	file := filepath.Join(h.origins[0].dir, "report.sealed")
	sealed, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(sealed)
	altered[len(altered)-1] ^= 1
	proofWriteFile(t, file, altered)
	if resp := get(); resp.status != 502 || strings.Contains(resp.body, "restricted") {
		t.Fatal("corrupted ciphertext did not fail closed")
	}
	proofWriteFile(t, file, sealed)
	if get().status != 200 {
		t.Fatal("known-good recovery failed")
	}
	log := h.audit.text()
	for _, private := range []string{token, proofSubject, h.device.thumb, "not-for-release", "internal_ref", "restricted-finance"} {
		if strings.Contains(log, private) {
			t.Fatal("sensitive value reached log")
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		t.Log("decision-evidence", line)
	}
	for i, origin := range h.origins {
		for _, line := range strings.Split(strings.TrimSpace(origin.audit.text()), "\n") {
			if strings.Contains(line, "not-for-release") || strings.Contains(line, proofSubject) {
				t.Fatal("origin audit disclosed a report or identity")
			}
			t.Log("source-evidence", "origin-"+strings.TrimPrefix(h.policy.Apps[i].Path, "/"), line)
		}
	}
}

func TestLabelBindingAndWorkloadIdentity(t *testing.T) {
	h := proofNewHarness(t, proofOptions{realConnector: "spiffe://northstar.test/edge/b"})
	if h.request(t, "/ledger", proofSource(0), h.token(t, 0), nil).status != 200 {
		t.Fatal("second authorized edge not usable")
	}
	t.Log("source-evidence", "edge-b", strings.TrimSpace(h.audit.text()))
	dir := h.origins[0].dir
	path := filepath.Join(dir, "policy.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p originPolicy
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	p.Classification = "less-restricted"
	proofWriteFile(t, path, proofJSON(t, p))
	v, err := loadVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.summary(); err == nil {
		t.Fatal("report opened after relabelling")
	}
	rogue := proofNewHarness(t, proofOptions{realConnector: "spiffe://northstar.test/edge/not-approved"})
	if resp := rogue.request(t, "/ledger", proofSource(0), rogue.token(t, 0), nil); resp.status != 502 || strings.Contains(resp.body, "restricted") {
		t.Fatal("unapproved workload reached protected data")
	}
}

func TestMalformedInputDoesNotCreateReport(t *testing.T) {
	h := proofNewHarness(t, proofOptions{realConnector: "spiffe://northstar.test/edge/a"})
	for _, data := range []string{strings.Replace(privateReport, "97", "0", 1), strings.Replace(privateReport, `"total"`, `"other":1,"total"`, 1), strings.Repeat(" ", 4096) + privateReport, strings.Replace(privateReport, "2026-05-18", "2026-02-31", 1)} {
		var dst bytes.Buffer
		if err := sealReport(h.origins[0].dir, strings.NewReader(data), &dst); err == nil || dst.Len() > 0 {
			t.Fatal("accepted invalid report")
		}
	}
}

func TestExpiredSnapshotCannotBeFreshenedByQuarantine(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.snapshot.UpdatedAt = time.Now().Add(-time.Hour).Unix()
	h.writeSnapshot(t, h.snapshot)
	file := filepath.Join(h.dir, "devices.json")
	cmd := exec.Command("python3", "../ops.py", "quarantine", "--apply", "--", file, h.device.thumb)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("quarantine: %s: %v", out, err)
	}
	var updated proofSnapshot
	data, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(data, &updated) != nil || updated.UpdatedAt != h.snapshot.UpdatedAt || updated.Devices[0].Compliant {
		t.Fatal("containment refreshed or failed to remove authorization")
	}
}
