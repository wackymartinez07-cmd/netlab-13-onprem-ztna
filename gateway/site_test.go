package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func proofSiteAddress(t *testing.T, h *proofHarness, app int, site string) string {
	t.Helper()
	for _, source := range h.policy.Apps[app].Sources {
		if source.Site == site {
			prefix := netip.MustParsePrefix(source.Prefix)
			if prefix.Bits() == 32 {
				return prefix.Addr().String()
			}
			return prefix.Addr().Next().Next().String()
		}
	}
	t.Fatalf("no %s source for %s", site, h.policy.Apps[app].Path)
	return ""
}

func proofSiteClaims(h *proofHarness, app int, site string) jwt.MapClaims {
	claims := h.claims(app)
	claims["site"] = site
	if site == "remote" {
		claims["amr"] = []string{"pwd", "mfa", "hwk"}
	}
	return claims
}

func proofSiteToken(t *testing.T, h *proofHarness, claims jwt.MapClaims) string {
	t.Helper()
	return h.sign(t, claims, jwt.SigningMethodRS256, "at+jwt")
}

type proofDuplicateSiteClaims struct {
	jwt.MapClaims
}

func (claims proofDuplicateSiteClaims) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(claims.MapClaims)
	if err != nil {
		return nil, err
	}
	return append(data[:len(data)-1], []byte(`,"site":"chicago"}`)...), nil
}

func TestSiteEvidenceAndBoundaries(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	for _, tc := range []struct {
		site string
		app  int
	}{
		{"hq", 0}, {"hq", 1}, {"hq", 2},
		{"chicago", 0}, {"chicago", 1},
		{"dallas", 0}, {"dallas", 1},
		{"remote", 0}, {"remote", 1},
	} {
		t.Run(tc.site+"_"+h.policy.Apps[tc.app].Role, func(t *testing.T) {
			app := h.policy.Apps[tc.app]
			address := proofSiteAddress(t, h, tc.app, tc.site)
			claims := proofSiteClaims(h, tc.app, tc.site)
			before := h.counts()
			resp := h.request(t, app.Path, address, proofSiteToken(t, h, claims), nil)
			before[tc.app]++
			if resp.status != http.StatusOK || resp.body != h.origins[tc.app].marker || h.counts() != before {
				t.Fatalf("valid %s/%s request returned status %d, body %q or wrong origin counts", tc.site, app.Path, resp.status, resp.body)
			}
			evidence := struct {
				Site   string `json:"site"`
				App    string `json:"app"`
				Status int    `json:"status"`
			}{tc.site, app.Path, resp.status}
			t.Log("site-evidence", string(proofJSON(t, evidence)))

			for _, otherSite := range []string{"hq", "chicago", "dallas", "remote"} {
				if otherSite == tc.site {
					continue
				}
				wrong := proofSiteClaims(h, tc.app, tc.site)
				wrong["site"] = otherSite
				wrong["amr"] = []string{"pwd", "mfa", "hwk"}
				denied := h.deny(t, app.Path, address, proofSiteToken(t, h, wrong), func(r *http.Request) {
					for _, source := range app.Sources {
						if source.Site == otherSite {
							spoofed := proofSiteAddress(t, h, tc.app, otherSite)
							r.Header.Set("X-Forwarded-For", spoofed)
							r.Header.Set("Forwarded", "for="+spoofed)
						}
					}
				})
				if denied.status != http.StatusUnauthorized {
					t.Errorf("%s peer with %s claim: got %d", tc.site, otherSite, denied.status)
				}
			}
			for other := range h.policy.Apps {
				if other == tc.app {
					continue
				}
				wrong := proofSiteClaims(h, tc.app, tc.site)
				wrong["role"] = h.policy.Apps[other].Role
				denied := h.deny(t, app.Path, address, proofSiteToken(t, h, wrong), nil)
				if denied.status != http.StatusUnauthorized {
					t.Errorf("%s peer with %s role: got %d", tc.site, h.policy.Apps[other].Role, denied.status)
				}
			}
		})
	}

	for app := range h.policy.Apps {
		t.Run("visitor_cannot_access_"+h.policy.Apps[app].Role, func(t *testing.T) {
			address := proofSiteAddress(t, h, app, "hq")
			resp := h.deny(t, h.policy.Apps[app].Path, "127.0.99.2", h.token(t, app), func(r *http.Request) {
				r.Header.Set("X-Forwarded-For", address)
				r.Header.Set("Forwarded", "for="+address)
			})
			if resp.status != http.StatusForbidden {
				t.Errorf("visitor request returned %d", resp.status)
			}
		})
	}

	for _, site := range []string{"chicago", "dallas", "remote"} {
		for _, role := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s_%s_cannot_access_console", site, h.policy.Apps[role].Role), func(t *testing.T) {
				address := proofSiteAddress(t, h, role, site)
				claims := proofSiteClaims(h, 2, site)
				resp := h.deny(t, "/console", address, proofSiteToken(t, h, claims), func(r *http.Request) {
					r.Header.Set("X-Forwarded-For", proofSiteAddress(t, h, 2, "hq"))
					r.Header.Set("Forwarded", "for="+proofSiteAddress(t, h, 2, "hq"))
				})
				if resp.status != http.StatusForbidden {
					t.Errorf("non-HQ console request returned %d", resp.status)
				}
			})
		}
	}

	for _, site := range []string{"hq", "chicago", "dallas", "remote"} {
		for _, app := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s_%s_cannot_use_other_network", site, h.policy.Apps[app].Role), func(t *testing.T) {
				other := 1 - app
				address := proofSiteAddress(t, h, other, site)
				claims := proofSiteClaims(h, app, site)
				resp := h.deny(t, h.policy.Apps[app].Path, address, proofSiteToken(t, h, claims), func(r *http.Request) {
					r.Header.Set("X-Forwarded-For", proofSiteAddress(t, h, app, site))
					r.Header.Set("Forwarded", "for="+proofSiteAddress(t, h, app, site))
				})
				if resp.status != http.StatusForbidden {
					t.Errorf("wrong role network returned %d", resp.status)
				}
			})
		}
	}
}

func TestSiteClaimAndRemoteAssurance(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	duplicate := jwt.NewWithClaims(jwt.SigningMethodRS256, proofDuplicateSiteClaims{h.claims(0)})
	duplicate.Header["typ"] = "at+jwt"
	signed, err := duplicate.SignedString(h.signer)
	if err != nil {
		t.Fatal(err)
	}
	if resp := h.deny(t, "/ledger", proofSiteAddress(t, h, 0, "chicago"), signed, nil); resp.status != http.StatusUnauthorized {
		t.Errorf("signed duplicate site claim returned %d", resp.status)
	}
	for _, tc := range []struct {
		name   string
		change func(jwt.MapClaims)
	}{
		{"missing", func(c jwt.MapClaims) { delete(c, "site") }},
		{"null", func(c jwt.MapClaims) { c["site"] = nil }},
		{"array", func(c jwt.MapClaims) { c["site"] = []string{"hq"} }},
		{"number", func(c jwt.MapClaims) { c["site"] = 1 }},
		{"unknown", func(c jwt.MapClaims) { c["site"] = "unknown" }},
		{"case", func(c jwt.MapClaims) { c["site"] = "HQ" }},
		{"whitespace", func(c jwt.MapClaims) { c["site"] = "hq " }},
	} {
		t.Run("site_"+tc.name, func(t *testing.T) {
			claims := h.claims(0)
			tc.change(claims)
			resp := h.deny(t, "/ledger", proofSiteAddress(t, h, 0, "hq"), proofSiteToken(t, h, claims), nil)
			if resp.status != http.StatusUnauthorized {
				t.Errorf("invalid site claim returned %d", resp.status)
			}
		})
	}

	for _, app := range []int{0, 1} {
		for _, tc := range []struct {
			name   string
			change func(jwt.MapClaims)
		}{
			{"no_hardware", func(c jwt.MapClaims) { c["amr"] = []string{"pwd", "mfa"} }},
			{"no_mfa", func(c jwt.MapClaims) { c["amr"] = []string{"pwd", "hwk"} }},
			{"missing_amr", func(c jwt.MapClaims) { delete(c, "amr") }},
			{"string_amr", func(c jwt.MapClaims) { c["amr"] = "mfa hwk" }},
			{"invalid_amr_member", func(c jwt.MapClaims) { c["amr"] = []any{"mfa", "hwk", 1} }},
			{"stale_authentication", func(c jwt.MapClaims) { c["auth_time"] = time.Now().Add(-301 * time.Second).Unix() }},
		} {
			t.Run(h.policy.Apps[app].Role+"_remote_"+tc.name, func(t *testing.T) {
				claims := proofSiteClaims(h, app, "remote")
				tc.change(claims)
				resp := h.deny(t, h.policy.Apps[app].Path, proofSiteAddress(t, h, app, "remote"), proofSiteToken(t, h, claims), nil)
				if resp.status != http.StatusUnauthorized {
					t.Errorf("invalid remote assurance returned %d", resp.status)
				}
			})
		}
		t.Run(h.policy.Apps[app].Role+"_remote_exact_peer", func(t *testing.T) {
			address := netip.MustParseAddr(proofSiteAddress(t, h, app, "remote"))
			claims := proofSiteClaims(h, app, "remote")
			resp := h.deny(t, h.policy.Apps[app].Path, address.Next().String(), proofSiteToken(t, h, claims), func(r *http.Request) {
				r.Header.Set("X-Forwarded-For", address.String())
				r.Header.Set("Forwarded", "for="+address.String())
			})
			if resp.status != http.StatusForbidden {
				t.Errorf("different remote peer returned %d", resp.status)
			}
		})
		t.Run(h.policy.Apps[app].Role+"_remote_device_binding_and_posture", func(t *testing.T) {
			address := proofSiteAddress(t, h, app, "remote")
			token := proofSiteToken(t, h, proofSiteClaims(h, app, "remote"))
			before := h.counts()
			resp := h.requestAs(t, &h.other.pair, h.policy.Apps[app].Path, address, token, nil)
			if resp.status != http.StatusUnauthorized || h.counts() != before {
				t.Fatal("remote request with another device certificate was not rejected")
			}
			snapshot := h.snapshot
			snapshot.Devices = append([]proofDevice(nil), snapshot.Devices...)
			snapshot.Devices[0].Compliant = false
			h.writeSnapshot(t, snapshot)
			defer h.writeSnapshot(t, h.snapshot)
			resp = h.deny(t, h.policy.Apps[app].Path, address, token, nil)
			if resp.status != http.StatusForbidden {
				t.Errorf("noncompliant remote device returned %d", resp.status)
			}
		})
	}

	for _, site := range []string{"hq", "chicago", "dallas", "remote"} {
		t.Run(site+"_freshness_window", func(t *testing.T) {
			claims := proofSiteClaims(h, 0, site)
			age := 14 * time.Minute
			if site == "remote" {
				age = 4 * time.Minute
			}
			claims["auth_time"] = time.Now().Add(-age).Unix()
			before := h.counts()
			resp := h.request(t, "/ledger", proofSiteAddress(t, h, 0, site), proofSiteToken(t, h, claims), nil)
			before[0]++
			if resp.status != http.StatusOK || resp.body != h.origins[0].marker || h.counts() != before {
				t.Fatalf("%s valid authentication age returned %d or wrong origin", site, resp.status)
			}
		})
	}
}

func TestSiteAssuranceAgeBoundaries(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	policy, err := gatewayLoadPolicy(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(h.device.pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(time.Now().Unix(), 0)
	for _, tc := range []struct {
		site  string
		age   time.Duration
		allow bool
	}{
		{"remote", 300 * time.Second, true},
		{"remote", 301 * time.Second, false},
		{"hq", 900 * time.Second, true},
		{"hq", 901 * time.Second, false},
		{"chicago", 900 * time.Second, true},
		{"dallas", 900 * time.Second, true},
	} {
		t.Run(fmt.Sprintf("%s_%d_seconds", tc.site, int(tc.age.Seconds())), func(t *testing.T) {
			claims := proofSiteClaims(h, 0, tc.site)
			claims["iat"] = now.Add(-time.Minute).Unix()
			claims["exp"] = now.Add(2 * time.Minute).Unix()
			claims["nbf"] = now.Add(-time.Minute).Unix()
			claims["auth_time"] = now.Add(-tc.age).Unix()
			token := proofSiteToken(t, h, claims)
			_, err := gatewayVerifyToken(token, policy, &policy.Apps[0], tc.site, &h.signer.PublicKey, cert, now)
			if (err == nil) != tc.allow {
				t.Fatalf("authentication age %s: allowed=%t, error=%v", tc.age, err == nil, err)
			}
		})
	}
}

func TestPublishedEdgeRequiresMatchingSAN(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	h.policy.PublishedIP = "198.51.100.10"
	proofWriteFile(t, filepath.Join(h.dir, "policy.json"), proofJSON(t, h.policy))
	if _, err := newServer(h.dir, io.Discard); err == nil || !strings.Contains(err.Error(), "published address") {
		t.Fatalf("edge failed to detect a private-only certificate: %v", err)
	}
}

func TestSitePolicyRejectsAmbiguity(t *testing.T) {
	h := proofNewHarness(t, proofOptions{})
	file := filepath.Join(h.dir, "policy.json")
	clone := func() proofPolicy {
		policy := h.policy
		policy.Apps = append([]proofApp(nil), h.policy.Apps...)
		for i := range policy.Apps {
			policy.Apps[i].Sources = append([]proofSourceEntry(nil), h.policy.Apps[i].Sources...)
		}
		return policy
	}
	valid := clone()
	valid.Apps[0].Sources = []proofSourceEntry{{"hq", "10.13.10.0/24"}, {"chicago", "10.13.11.0/24"}, {"dallas", "10.13.12.0/24"}, {"remote", "192.0.2.11/32"}}
	valid.Apps[1].Sources = []proofSourceEntry{{"hq", "10.13.20.0/24"}, {"chicago", "10.13.21.0/24"}, {"dallas", "10.13.22.0/24"}, {"remote", "192.0.2.75/32"}}
	valid.Apps[2].Sources = []proofSourceEntry{{"hq", "10.13.30.0/24"}}
	proofWriteFile(t, file, proofJSON(t, valid))
	if _, err := gatewayLoadPolicy(h.dir); err != nil {
		t.Fatalf("valid private and TEST-NET sources rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		change func(*proofPolicy)
	}{
		{"private_publication", func(p *proofPolicy) { p.PublishedIP = "10.13.50.10" }},
		{"empty_sources", func(p *proofPolicy) { p.Apps[0].Sources = nil }},
		{"missing_hq", func(p *proofPolicy) { p.Apps[0].Sources = p.Apps[0].Sources[1:] }},
		{"unknown_site", func(p *proofPolicy) { p.Apps[0].Sources[1].Site = "branch" }},
		{"site_case", func(p *proofPolicy) { p.Apps[0].Sources[1].Site = "Chicago" }},
		{"duplicate_site", func(p *proofPolicy) { p.Apps[0].Sources[1].Site = "hq" }},
		{"overlap_within_app", func(p *proofPolicy) { p.Apps[0].Sources[1].Prefix = p.Apps[0].Sources[0].Prefix }},
		{"overlap_between_apps", func(p *proofPolicy) { p.Apps[1].Sources[1].Prefix = p.Apps[0].Sources[0].Prefix }},
		{"overlap_remote_between_apps", func(p *proofPolicy) { p.Apps[1].Sources[3].Prefix = p.Apps[0].Sources[3].Prefix }},
		{"noncanonical_prefix", func(p *proofPolicy) { p.Apps[0].Sources[1].Prefix = "127.0.11.1/24" }},
		{"broad_private_prefix", func(p *proofPolicy) { p.Apps[0].Sources[1].Prefix = "10.0.0.0/8" }},
		{"public_branch", func(p *proofPolicy) { p.Apps[0].Sources[1].Prefix = "192.0.2.11/32" }},
		{"private_remote", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "10.1.2.3/32" }},
		{"remote_subnet", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "192.0.2.0/24" }},
		{"remote_loopback_subnet", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "127.0.110.0/24" }},
		{"remote_unspecified", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "0.0.0.0/32" }},
		{"remote_multicast", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "224.0.0.1/32" }},
		{"remote_link_local", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "169.254.1.1/32" }},
		{"remote_ipv6", func(p *proofPolicy) { p.Apps[0].Sources[3].Prefix = "::1/128" }},
		{"chicago_console", func(p *proofPolicy) {
			p.Apps[2].Sources = append(p.Apps[2].Sources, proofSourceEntry{"chicago", "127.0.31.0/24"})
		}},
		{"dallas_console", func(p *proofPolicy) {
			p.Apps[2].Sources = append(p.Apps[2].Sources, proofSourceEntry{"dallas", "127.0.32.0/24"})
		}},
		{"remote_console", func(p *proofPolicy) {
			p.Apps[2].Sources = append(p.Apps[2].Sources, proofSourceEntry{"remote", "127.0.130.5/32"})
		}},
		{"remote_admin_other_path", func(p *proofPolicy) {
			p.Apps[2].Path = "/admin"
			p.Apps[2].Sources = append(p.Apps[2].Sources, proofSourceEntry{"remote", "127.0.130.5/32"})
		}},
		{"remote_console_other_role", func(p *proofPolicy) {
			p.Apps[2].Role = "other-admin"
			p.Apps[2].Sources = append(p.Apps[2].Sources, proofSourceEntry{"remote", "127.0.130.5/32"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := clone()
			tc.change(&policy)
			proofWriteFile(t, file, proofJSON(t, policy))
			if _, err := gatewayLoadPolicy(h.dir); err == nil {
				t.Fatal("unsafe site policy accepted")
			}
		})
	}

	original := string(proofJSON(t, h.policy))
	source := string(proofJSON(t, h.policy.Apps[0].Sources[0]))
	for _, tc := range []struct {
		name string
		data string
	}{
		{"legacy_source", strings.Replace(original, `"sources":`, `"source":`, 1)},
		{"duplicate_source_field", strings.Replace(original, source, strings.Replace(source, `{`, `{"site":"dallas",`, 1), 1)},
		{"missing_source_field", strings.Replace(original, source, `{"site":"hq"}`, 1)},
		{"extra_source_field", strings.Replace(original, source, strings.TrimSuffix(source, `}`)+`,"extra":true}`, 1)},
		{"wrong_field_case", strings.Replace(original, source, strings.Replace(source, `"site":`, `"Site":`, 1), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data == original || !json.Valid([]byte(tc.data)) {
				t.Fatal("invalid test mutation")
			}
			proofWriteFile(t, file, []byte(tc.data))
			if _, err := gatewayLoadPolicy(h.dir); err == nil {
				t.Fatal("ambiguous source JSON accepted")
			}
		})
	}
}
