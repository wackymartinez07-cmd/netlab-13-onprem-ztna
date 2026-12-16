# Northstar | Branch offices, remote workers and a screened DMZ

**Payroll closes at 17:00.** Chicago needs the ledger. Dallas is clearing stock exceptions. Two employees are working from home, and a visitor needs help enrolling a device. Give each person the right application without giving anyone a route into the data centre.

Open [lab.pkt](lab.pkt) in Packet Tracer for the network exercise. Run `make verify` on Linux for real TLS, identity, workload, data and containment checks. Both use [the same intent](intent.json), but Linux traffic does **not** run through the simulator. The simulated sites, public addresses, identities and reports are synthetic.

![Northstar: two home workers and a visitor, both branches, the three DMZ services, dual HQ gateways and the private server room](evidence/topology.png)

**A three-minute demo**

1. From home laptop LT1, open `https://198.51.100.10` and `.11` in turn. Look for `northstar-edge-a` and `northstar-edge-b`. Try the ledger directly at `https://10.13.60.10`: that path is closed.
2. From visitor PC9, open `https://198.51.100.12`. The public help page works. Trying `.10` or `.11` must increase `show access-lists 199` on R5. From the help server SRV6, try the ledger: check ACL 152 on the active core. A timeout alone is not proof.
3. Compare PC5 in Chicago and PC8 in Dallas. Each reaches both **private** edge IPs, but neither can open an origin or reach the other office. In [the authenticated exercise](evidence/access.json), Chicago Finance reads `/ledger`, Dallas Operations reads `/stock`, and only HQ IT can use `/console`.

## Access matrix

| Source | Finance · `ledger:read` | Operations · `stock:read` | IT · `console:read` | How the request enters |
|---|---|---|---|---|
| HQ · SW1 | PC1 · VLAN 10 | PC2 · VLAN 20 | PC3 · VLAN 30 | Either private edge |
| Chicago · SW4, R3 | PC5 · VLAN 11 | PC6 · VLAN 21 | Denied | Dedicated handoff 91, two edge host routes |
| Dallas · SW5, R4 | PC7 · VLAN 12 | PC8 · VLAN 22 | Denied | Dedicated handoff 92, two edge host routes |
| Remote · SW6, R6 | LT1 · `192.0.2.11/32` | LT2 · `192.0.2.75/32` | Denied | Either published edge; hardware-key MFA and a five-minute authentication window |
| Visitor PC9 · `192.0.2.139` | Denied | Denied | Denied | Public help only |
| Local guest PC4 · VLAN 40 | Denied | Denied | Denied | Its own gateway responds to ping |

A site is a constraint, not an identity. Both edges require the direct TCP peer to match the signed `site` and the application's source list. The issuer, role, scope, device certificate, token binding, compliance and revocation checks still apply. The two `/32` addresses model **stable, dedicated remote egress**, not unrestricted roaming. Shared household NAT or a changing public IP needs a different managed access design, not a wider allowlist. There is no site-wide remote VPN.

## Address and cable map

| Zone | Packet Tracer connections | Routed boundary |
|---|---|---|
| HQ users | SW1 F0/1–4 → PC1–4 | VLANs 10, 20, 30, 40; client `.11` |
| On-premises server room | SW2 F0/1–3 → SRV3 Ledger, SRV4 Stock, SRV5 Console | `10.13.60.10`, `10.13.70.10`, `10.13.80.10`; new HTTPS sessions only from the edges |
| DMZ gateways | SW3 F0/1–2 → SRV1 and SRV2 | R5 translates `198.51.100.10` → `10.13.50.10`, `198.51.100.11` → `10.13.51.10` |
| DMZ public help | SW3 F0/3 → SRV6 | `198.51.100.12` → `10.13.52.10`; no connector, private route grant, device registry or reports |
| Private circuits | SW3 F0/21, F0/22 → Chicago R3, Dallas R4 G0/0 | `10.13.91.0/29`, `10.13.92.0/29`; branch router `.4`; each G0/1 → its local switch G0/1 |
| Perimeter | SW3 F0/23 → R5 G0/0; R5 G0/1 ↔ R6 G0/0 | `10.13.93.0/29` inside, `.4` on R5; `203.0.113.1/30` ↔ `.2` outside |
| Simulated ISP | R6 G0/1 → SW6 G0/1; F0/1–3 → LT1, LT2, PC9 | VLANs 81–83, separate `/26` segments starting at `192.0.2.0`, `.64`, `.128`; the only external static route is the publication prefix |

R1 and R2 use G0/0, G0/1 and G0/2 to SW1, SW2 and SW3 respectively. Each switch uses G0/1 for R1 and G0/2 for R2. The 13 core VLANs use HSRP `.1`, R1 `.2` and R2 `.3`. Branch LANs use `.1` on their local router; switch F0/1 is Finance and F0/2 Operations. Internal endpoint networks use `10.13.<VLAN>.0/24`. The public blocks are [documentation addresses](https://www.rfc-editor.org/rfc/rfc5737), not Internet destinations.

The DMZ **does not share a broadcast domain** with the private origins. Even its two access edges and public help host have distinct VLANs. SW3 also carries isolated routed handoffs, not a shared branch LAN. R5 screens public destinations before static translation. The core rechecks the original source against the private destination. Neither branch has a default or an origin route. Ingress ACLs end in a deny; TCP `established` matches flags, not connection state. Router control exceptions cover HSRP hellos and ICMP between exact adjacent interface addresses, never user transit. This avoids a Packet Tracer loop in which two routers answer each other's denied ICMP errors. VLAN 1 is excluded from trunks. Access ports enforce one MAC, BPDU guard and no CDP. Spare ports and VTY access are closed.

```mermaid
sequenceDiagram
    participant U as Managed workstation
    participant I as External IdP
    participant E as Access A or B
    participant P as Local posture snapshot
    participant O as Private origin
    U->>I: Authenticate with MFA and device certificate
    I-->>U: Short-lived certificate-bound access token
    U->>E: GET one resource over mutual TLS
    E->>E: Match signed site to direct peer; check certificate, authentication age, role and scope
    E->>P: Check subject, device, freshness and revocation
    alt All checks pass
        E->>O: New mTLS request with verified subject and role
        O->>O: Check connector URI and role; authenticate sealed report
        O-->>E: Label, date and aggregate counts only
        E-->>U: Audited non-cacheable response
    else A check fails
        E-->>U: Deny without contacting an origin
    end
```

The issuer and posture publisher are **external dependencies**. Tests generate disposable CAs, a signing key and real signed access tokens; they do not run an identity provider or attest actual laptops. The simulator uses HTTPS marker pages, not a browser-based authentication service. The Linux gateway checks identity independently on every request. Do not infer identity from a VLAN or trust forwarded source headers.

## Seven Zero Trust pillars: release evidence

The [NSA seven-pillar guidance](https://www.nsa.gov/Cybersecurity/ZIG/CSIs/) and [DoD Zero Trust Strategy](https://dodcio.defense.gov/Portals/0/Documents/Library/DoD-ZTStrategy.pdf) organize this design. This is a testable reference, not a claim of DoD authorization, compliance or maturity.

| Pillar | Control in this project | Observable rejection or recovery | Required at a real site |
|---|---|---|---|
| 1 · User | RS256, one audience, issuer and client; signed site; role and scope; remote hardware-key assurance | `TestSiteClaimAndRemoteAssurance` and `TestSiteAssuranceAgeBoundaries` reject the wrong site or a remote authentication older than 300 seconds | Operated issuer, phishing-resistant MFA, offboarding and periodic access review |
| 2 · Device | Verified client certificate, token binding and fresh per-subject device inventory | `TestProofLiveDeviceRegistry` and `TestProofClientTLSBoundaries` reject unregistered, unhealthy or expired clients; quarantine blocks the next request | Enrolled hardware-backed keys, MDM/EDR posture source, revocation and renewal |
| 3 · Applications and Workloads | Exact GET paths, separate origin trust, connector URI allowlist, isolated static public listener | `TestPortalLoopbackTLS` rejects private paths and credentials; `TestLabelBindingAndWorkloadIdentity` denies an unapproved connector | Independent workload CA, rotated connector identity and reviewed release artifacts |
| 4 · Data | Classification bound to role and path with AES-256-GCM; only approved aggregate fields leave the server | `TestClassifiedReleaseAndContainment` rejects changed ciphertext and verifies recovery; relabelling fails, internal references never reach the client | Data owner sign-off, managed key custody, retention, DLP and tested encrypted backups |
| 5 · Network and Environment | 20 VLANs, nine restricted trunks, 13 HSRP groups, 38 inbound ACL bindings and three screened publications | [Network observations](evidence/results.json) include direct, lateral, guest and public-to-private denials with ACL counter changes | Redundant switching, separate management plane, NAC, stateful ingress/egress rules and IPv6 parity |
| 6 · Automation and Orchestration | Terraform address allocation, Python validation, Ansible rendering, gated single-node install, atomic containment | Duplicate IP, policy drift, tag and gateway tests; the same signed token fails after quarantine and succeeds only after a fresh authorized snapshot | Approved pipeline, signed artifacts, coordinated state publication, change control and rollback exercise |
| 7 · Visibility and Analytics | Structured allow/deny/error events with reason, status, known resource and latency; no credentials or raw subject | [Recorded exercise](evidence/access.json): six grants, five posture denials, one origin error; three alerts and final successful read | Protected log forwarding, identity correlation at the issuer, TLS/host telemetry, on-call routing and retention |

## Rebuild and verify offline

Use Linux with Python 3.11+, Bash, GNU Make, `uvx`, Terraform 1.13.5, a current Go toolchain (module minimum 1.26; tested on 1.27.5) and a C compiler for the race detector. Allow package downloads on first use and local TCP on `127.0.0.0/8`. No cloud account, device credentials or administrator access are needed for the tests.

```sh
make verify
```

- `make network` checks the provider-free address module, renders twice with `ansible-core==2.19.5`, compares seven SHA-256 values and requires `changed=0` on the second render. It runs the plan, role, containment and analytics tests and syntax-checks [the rollout play](ops/install.yml) without contacting hosts.
- `make access` verifies module checksums, vets the Go code and runs loopback TLS requests with race detection. It exercises both connectors, all three report services, the portal, the site/role matrix and the incident cases. [verify_access.py](verify_access.py) derives `build/access.json` from actual test events and fails if any of the nine permitted site/application combinations, incident alerts or recovery are missing. Timestamps and latency vary.
- `make package` produces a static Linux executable in `build/northstar` on Linux and prints its hash. For another architecture, build for that target and independently approve the resulting artifact.

To evaluate a changed simulator file before deployment, use `python3 lab.py check build/plan.json` after `python3 lab.py build`. Changing the ordered LAN IDs renumbers the three client networks, guest, two edges and three origins. Only the supplied endpoint IP is allowed per client LAN in the PT ACLs. Regenerate the plans, update the display notes, certificate SANs, inventory and probes together before using a different site. A subnet-wide gateway condition does not widen a host-specific ACL.

## Packet Tracer replay and failure test

Verified on **9.0.1.0858** using the [PTBuilder tools](https://github.com/mats2208/mcp-packet-tracer/blob/main/skill/reference/tools.md). Work on a copy of the `.pkt`. Never replace or clear an occupied session. For a fresh build:

1. Read `pt://guide`, check `pt_bridge_status`, `pt_query_topology`, `pt_project_metadata`, `pt_canvas_info`, and inspect a screenshot. Use a dedicated blank session. Save a blank recovery point in a fresh directory with `pt_save_project(overwrite=false)`. Confirm all five models and exact ports with `pt_list_devices` and `pt_get_device_details`.
2. Pass the complete `build/plan.json` text as `plan_json` to `pt_validate_plan`, then `pt_generate_configs`. Require zero errors or warnings. Inspect HSRP, ACLs, NAT, routes, port security and VLAN lists. Pass the identical string once to `pt_live_deploy`. Use `pt_fast_forward` until **all** groups converge, not just the first. Expect 29 visible devices and 30 links. Ignore only unlinked off-canvas power objects. Use `pt_diff`, `pt_export_topology`, `pt_health_check`, `pt_read_vlans`, `pt_read_routes`, `pt_read_nat` and `pt_read_acl`. Router trunks are unnumbered; their subinterfaces have addresses.
3. Pass each [services.json](services.json) entry to `pt_server_http` on the fresh servers. On each use `pt_server_service(device=...,service=...,enable=false)` for `tftp`, `ftp`, `syslog`, `email`. This bridge has no typed NTP switch. On these six servers only, run the following with `pt_send_raw(wait_result=true)`. Verify six `false` results, then use `pt_read_device_panel` to confirm HTTPS is the only enabled service it reports.

```js
var off = [];
for (var i = 1; i <= 6; i++) {
  var ntp = ipc.network().getDevice("SRV" + i).getProcess("NtpServer");
  ntp.setEnabled(false);
  off.push(ntp.isEnabled());
}
reportResult(JSON.stringify(off));
```

4. Check all 27 positive legs with `pt_web_browser(device=...,url="https://...")`: seven HQ/branch users × two edges, two laptops × three publications, one visitor × help, and two edges × three origins. Require the unique marker, not an old browser page. These are separate connections. For the [denied paths](evidence/results.json) compare `show access-lists <number>` immediately before and after a request or `pt_verify_connectivity`. On the core, the number is 100 + source VLAN. R5 outside uses 199. Check PC4 still pings `10.13.40.1`.
5. Exercise the drills below, restoring each interface with `no shutdown` even if a check fails. On all twelve IOS nodes run `enable`, `write memory` and require `[OK]`. For a **fresh build only**, pass `description` from [presentation.json](presentation.json) to `pt_project_metadata` and its 35 `notes` to `pt_add_note` in order, retaining HTML. Save a new `.pkt` with `overwrite=false`, reopen it with `pt_open_project`, advance time and repeat the inventory, controls, service panels and traffic checks **without** applying configuration. Inspect `pt_screenshot`. Restore the original empty session only if it is still yours.

### Failure drills

| Simulator-only change | Expected failure and surviving paths | Recovery check |
|---|---|---|
| Shut Chicago R3 G0/0 | Chicago loses both edge host routes. Dallas and the published service remain usable. | Restore G0/0. Confirm both `/32` routes via `10.13.91.1` and fetch both markers. |
| Shut perimeter R5 G0/1 | The public addresses become unavailable. Branch users retain their private edge paths. | Restore the link; check the ISP route, the three translations and all three published services. |
| Isolate R1 G0/0, G0/1 **and** G0/2 together | R2 takes all 13 virtual gateways. Check `show ip interface brief`, `show standby brief`, service markers and **R2** deny counters. | Restore all three trunks and verify R1 preempts on every VLAN before saving. |

**Observed:** Chicago lost both edge routes while Dallas and a remote worker still reached their gateways. Shutting the perimeter link withdrew the published route at R6 without breaking private branch access. R2 took all 13 virtual gateways, passed all 27 permitted legs and enforced the 14 selected negative controls. R1 preempted after recovery. The first guest probe at each transition received 3 of 4 replies; the next received 4 of 4.

This was not hitless failover. Packet Tracer continued to display `Active` on the isolated R1 even with all three interfaces administratively down. R2's role, forwarding and deny counters established which router actually handled traffic. A one-sided trunk failure was not tested.

Layout references: [campus role colors](https://github.com/dretcanu/enterprise-campus-network-design/blob/HEAD/diagrams/enterprise-topology.png), [traffic flow tables](https://github.com/dretcanu/enterprise-campus-network-design/blob/HEAD/diagrams/nat-routing-flow.png) and [separate network columns](https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html). The native notes are editable explanations, not live status widgets.

## Provisioning contract

Run the public help service, two edges and three origins on **six separate hosts**. Do not install a production key or inventory in this repository. Use a non-login `northstar` service account and group, a root-owned `/etc/branch-access` directory (`0750`, group `northstar`) and root-owned, group-readable files (`0640`). No service process may write this directory. Block unapproved port 443 traffic at each host and preserve the true client source address. A shared TLS terminator would erase the peer identity. Health-aware clients should try the other edge only for a transport failure, never to bypass a denial.

| Node | Copy as `policy.json` | Provision independently |
|---|---|---|
| Public help | `build/portal.json` | Only `portal.crt` and `portal.key`. Anonymous `GET /` serves static assistance. Private paths, credentials, forwarded identity and request bodies are rejected. |
| Edge A or B | `build/edge-a.json` or `build/edge-b.json` | `gateway.crt`, `gateway.key`, `devices-ca.crt`, `issuer.pem` (PKIX RSA public key, at least 2048 bits), `origins-ca.crt`, `connector.crt`, `connector.key`, `devices.json` |
| Ledger, stock or console | Corresponding `build/origin-*.json` | `origin.crt`, `origin.key`, `connectors-ca.crt`, `data.key` (32 random binary bytes unique to the origin), `report.sealed` |

An edge certificate must cover **both** its private listening IP and its published IP. The portal certificate must cover its published address; each origin certificate covers its listening IP. Use distinct frontend and connector keys. Give each connector certificate exactly one URI SAN, `spiffe://northstar.test/edge/a` or `spiffe://northstar.test/edge/b` in the supplied intent. These are matched URI identities, not a deployed SPIRE control plane. Replace the example issuer, trust domain and identifiers with approved organizational values before any real rollout. The pinned issuer key does not follow JWKS rotation automatically.

**Migration:** regenerate both gateway policies. The old `source` field is no longer accepted. Each app now has a `sources` list of `{site, prefix}` entries and each edge has `published_ip`. Supply the signed `site` claim (`hq`, `chicago`, `dallas` or `remote`) from trusted issuer context. Remote users need **both** `mfa` and `hwk` in `amr`, and `auth_time` no more than 300 seconds ago. Reject missing or mismatched sites. Keep old policy, certificates and binary together for rollback.

The issuer must issue an **RS256 `at+jwt`** token with the configured `iss`, sole `aud` and `client_id`, stable `sub`, unique `jti`, `iat`, `exp` (maximum five-minute lifetime), `auth_time` within 15 minutes and not later than issuance, `amr` containing `mfa`, an exact `role`, a space-delimited `scope` and `cnf["x5t#S256"]` bound to the presented leaf. `nbf` is enforced if present. Synchronize clocks. Require a trusted IdP assertion of MFA; the gateway does not run a second-factor challenge. See [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068#section-4) and [RFC 8705 §3](https://www.rfc-editor.org/rfc/rfc8705#section-3).

A trusted publisher must atomically replace `devices.json` on **both** edges. The UTF-8 JSON object contains `updated_at` (Unix seconds), `devices` (each entry has `thumbprint`, `subject`, `compliant`) and `revoked` (array of token IDs). Thumbprints are unpadded base64url SHA-256 of leaf DER. Bind each device to a single subject. Refresh at least every five minutes; snapshots older than 15 minutes, future-dated, malformed, missing or larger than 1 MiB deny access. Keep revocations until all affected tokens expire. Publishers must serialize with the same directory lock as `ops.py`; an authoritative refresh must preserve active quarantines. A stale snapshot cannot be made fresh by editing its timestamp.

### Prepare a report and validate a release

The reporting pipeline supplies one UTF-8 JSON object on stdin with `as_of` (YYYY-MM-DD), unsigned `total`, unsigned `exceptions` no greater than total, and a private `internal_ref`. The service seals at most 4 KiB, authenticating the path, role and classification. Only the label, date and two counts are released. Store keys separately from backups and rotate under your KMS policy. Never reuse a key across origins or exceed the [Go AES-GCM nonce limit](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce).

```sh
# On a trusted staging host, using protected input, not production data in Git.
umask 077
build/northstar -mode seal -dir "$STAGE" < "$INPUT" > "$STAGE/report.sealed.new"
```

Publish the completed file as `report.sealed` by atomic rename only after a successful seal. Validate each staged directory as the service account with `build/northstar -mode "$MODE" -dir "$STAGE" -check`, choosing `edge`, `portal` or `origin`. Rehearse key and report recovery together: a changed key, tag, role or path requires controlled re-sealing. Do not expose an export endpoint to compensate for a failed report.

[ops/install.yml](ops/install.yml) is an **opt-in** binary rollout, not part of verification. It expects the account, directory, required credentials, Linux/systemd and approved policy to exist. Copy [the inventory example](ops/inventory.example.yml) outside the repository, replace the non-resolving hostnames and approve the SHA-256 out of band. Drain a single node, start with an origin, and use a single-host limit. The following is for an authorized maintenance window only:

```sh
uvx --python 3.13 --from ansible-core==2.19.5 ansible-playbook \
  -i "$APPROVED_INVENTORY" ops/install.yml --limit "$DRAINED_NODE" \
  -e "approved_sha256=$APPROVED_SHA256" -e '{"confirm_rollout":true}'
```

The play checks policy and executable digests, validates the staged service, switches the binary link and checks TCP readiness. It attempts to restore the previous binary on activation failure. That does **not** roll back policy, keys or the service unit. Keep reviewed backups of all three. Do not proceed until an authenticated canary and a known-denied request both behave correctly. On a managed finance client, provide a private `AUTH_HEADER` file containing the single Authorization header supplied by the identity broker. Never place a token in command arguments or logs.

```sh
curl -q --noproxy '*' --proto '=https' --tlsv1.3 --max-time 10 --fail \
  --cacert "$EDGE_CA" --cert "$DEVICE_CERT" --key "$DEVICE_KEY" \
  --header "@$AUTH_HEADER" https://10.13.50.10/ledger
```

Expect a labelled summary, then a rejection for `/console` with the same client. Repeat on the other edge. For branch clients use the private endpoint and a matching site claim; for a remote client use its approved published address and a hardware-key token. Include a quarantined device as a negative control. Never send a token or device key to the help portal: check anonymous `GET /` for help and `GET /ledger` for a 404. If a canary fails, keep the node drained, restore the approved release and matching configuration bundle, rerun `-check` and repeat the probes. Roll out the second edge only after the first passes. No live host was changed by this project.

## Incident response and operational limits

- **Device loss:** verify the leaf thumbprint through inventory. Disable the device at the authoritative source, revoke outstanding token IDs, then preview `python3 ops.py quarantine -- /etc/branch-access/devices.json "$THUMBPRINT"` on each edge. After approval insert `--apply` before `--`. Keep the separator: a valid base64url fingerprint may start with a hyphen. Only that enrollment is disabled; the timestamp, other records and revocations survive. Confirm an already-issued token fails and a healthy peer still works. Restore only from newly assessed posture and an authorized publication, not by rolling back an old allowlist.
- **Observability:** feed only per-request JSON lines from the service's journal into `python3 ops.py summarize`. Exit 0 means no alert, 1 means one or more alerts, 2 means invalid input. In a five-minute window page on a service error, a posture denial, five denials, a request at least two seconds long or no recent decisions. Silence needs correlation with scheduled authenticated probes. Forward TLS handshake failures and host health separately; the HTTP audit begins after TLS succeeds. Restrict log access and set organizational retention before onboarding.
- **Failure drills:** the loopback run disables a device, retries the same token, restores approved posture, damages an encrypted report and restores known-good bytes. The gateway returns an error without releasing the record and then recovers. Quarantine is an explicit operator action, not an automatic lockout based on a noisy counter.
- **Go-live blockers:** the two core routers and two access gateways are not end-to-end HA. Each branch has one circuit, the perimeter and ISP path are single points of failure, and each switch, origin and public help node is a single instance. A separate, restricted management plane is needed for policy delivery, time sync, identity, enrollment and logs. Test real circuit diversity, stateful edge filtering, asymmetric failures, capacity, key rotation, backup recovery and alert ownership before rollout. The play was syntax-checked and all three unit modes verified offline; no real fleet, human MFA enrollment, production installation, load qualification or external security assessment was performed.

Design basis: [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), [NSA data controls](https://media.defense.gov/2024/Apr/09/2003434442/-1/-1/0/CSI-ADVANCING-ZERO-TRUST-MATURITY-THROUGHOUT-THE-DATA-PILLAR.PDF), [NSA automation and orchestration](https://media.defense.gov/2024/Jul/10/2003500250/-1/-1/0/CSI-ZT-AUTOMATION-ORCHESTRATION-PILLAR.PDF).
