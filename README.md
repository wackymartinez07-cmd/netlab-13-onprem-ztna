# Northstar | On-premises application access

**Payroll day.** A finance analyst needs the ledger. The warehouse needs stock counts. IT needs a service console, not payroll access. A visitor connects a personal laptop. Which requests reach a private server, and what happens if a managed device loses compliance mid-session?

Open [lab.pkt](lab.pkt) in Packet Tracer, or run `make verify` on Linux for the identity, workload, data and incident exercises. Neither path deploys to a live site. The two environments share [one intent](intent.json) but do not share a data plane.

![Northstar: role networks, redundant routers, paired access edges, protected origins, and the seven control groups](evidence/topology.png)

**First experiment:** on PC1 open `https://10.13.50.10`. Expect `northstar-edge-a`. Now open `https://10.13.60.10` directly. It must fail even for Finance. On R1, `show access-lists` should show more denies on ACL 110. In the saved run that counter rose from 0 to 7 after reopening. Counts depend on retransmissions. A timeout alone is not evidence of enforcement.

## What grants access?

| Network and endpoint | Attachment | Required role and scope | Only application | Private origin |
|---|---|---|---|---|
| VLAN 10 · PC1 `10.13.10.11` | SW1 F0/1 | `finance` · `ledger:read` | `/ledger` | VLAN 60 · SRV3 `10.13.60.10` · SW2 F0/3 |
| VLAN 20 · PC2 `10.13.20.11` | SW1 F0/2 | `operations` · `stock:read` | `/stock` | VLAN 70 · SRV4 `10.13.70.10` · SW2 F0/4 |
| VLAN 30 · PC3 `10.13.30.11` | SW1 F0/3 | `it-admin` · `console:read` | `/console` | VLAN 80 · SRV5 `10.13.80.10` · SW2 F0/5 |
| VLAN 40 · PC4 `10.13.40.11` | SW1 F0/4 | None | Local VIP diagnostics only | No private access |

Each subnet is `/24`; `.1` is the HSRP virtual gateway, `.2` R1, `.3` R2. Every trusted endpoint can reach **both** access edges on TCP 443: SRV1 `10.13.50.10` (SW2 F0/1) and SRV2 `10.13.51.10` (SW2 F0/2). Only those edges can initiate HTTPS to the origins. R1 and R2 use G0/0 toward SW1 and G0/1 toward SW2. Each switch uses G0/1 for R1 and G0/2 for R2. VLAN 1 is not on the allowed lists. Nine inbound ACLs per router enforce host-specific paths, limited HSRP traffic and a local diagnostic echo; return rules use TCP `established`, not a stateful firewall. Access ports allow one MAC, use BPDU guard and disable CDP. Unused access ports and remote VTY access are closed.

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
    E->>E: Verify peer network, certificate, token, role and scope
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
| 1 · User | RS256 access token; single audience, issuer and client; MFA and short expiry; role plus scope | `TestProofTokenClaimsAndRequestShape` rejects wrong identity, missing MFA, expired tokens and scope mismatches | Operated issuer, phishing-resistant MFA, offboarding and periodic access review |
| 2 · Device | Verified client certificate, token binding and fresh per-subject device inventory | `TestProofLiveDeviceRegistry` and `TestProofClientTLSBoundaries` reject unregistered, unhealthy or expired clients; quarantine blocks the next request | Enrolled hardware-backed keys, MDM/EDR posture source, revocation and renewal |
| 3 · Applications and Workloads | Exact GET paths; fixed origins with separate trust; a connector URI allowlist and role check at each origin | `TestLabelBindingAndWorkloadIdentity` denies a CA-signed but unapproved connector; redirect and origin-failure tests rule out fallback | Independent workload CA, rotated connector identity and reviewed release artifacts |
| 4 · Data | Classification bound to role and path with AES-256-GCM; only approved aggregate fields leave the server | `TestClassifiedReleaseAndContainment` rejects changed ciphertext and verifies recovery; relabelling fails, internal references never reach the client | Data owner sign-off, managed key custody, retention, DLP and tested encrypted backups |
| 5 · Network and Environment | Nine VLANs, two isolated edges, restricted trunks, HSRP and 18 ACL bindings | [132 PT observations](evidence/results.json): direct, lateral and guest access fail while allowed traffic survives R1 isolation | Redundant switching, separate management plane, NAC, stateful ingress/egress rules and IPv6 parity |
| 6 · Automation and Orchestration | Terraform address allocation, Python validation, Ansible rendering, gated single-node install, atomic containment | Duplicate IP, policy drift, tag and gateway tests; the same signed token fails after quarantine and succeeds only after a fresh authorized snapshot | Approved pipeline, signed artifacts, coordinated state publication, change control and rollback exercise |
| 7 · Visibility and Analytics | Structured allow/deny/error events with reason, status, known resource and latency; no credentials or raw subject | [Recorded exercise](evidence/access.json): six grants, five posture denials, one origin error; three alerts and final successful read | Protected log forwarding, identity correlation at the issuer, TLS/host telemetry, on-call routing and retention |

## Rebuild and verify offline

Use Linux with Python 3.11+, Bash, GNU Make, `uvx`, Terraform 1.13.5, a current Go toolchain (module minimum 1.26; tested on 1.27.5) and a C compiler for the race detector. Allow package downloads on first use and local TCP on `127.0.0.0/8`. No cloud account, device credentials or administrator access are needed for the tests.

```sh
make verify
```

- `make network` formats/checks the provider-free address module, renders twice with `ansible-core==2.19.5`, compares six SHA-256 values and requires `changed=0` on the second render. It runs the plan, role, containment and analytics tests and syntax-checks [the rollout play](ops/install.yml) without contacting hosts.
- `make access` verifies the module checksums, vets the Go code and runs real loopback TLS requests with race detection. Both connectors, all three protected report services, the role matrix and incident cases are exercised. [verify_access.py](verify_access.py) derives `build/access.json` from actual test events and fails if the expected alerts or recovery disappear. Timestamps and latency vary.
- `make package` produces a static Linux executable in `build/northstar` on Linux and prints its hash. For another architecture, build for that target and independently approve the resulting artifact.

To evaluate a changed simulator file before deployment, use `python3 lab.py check build/plan.json` after `python3 lab.py build`. Changing the ordered LAN IDs renumbers the three client networks, guest, two edges and three origins. Only the supplied endpoint IP is allowed per client LAN in the PT ACLs. Regenerate the plans, update the display notes, certificate SANs, inventory and probes together before using a different site. A subnet-wide gateway condition does not widen a host-specific ACL.

## Packet Tracer replay and failure test

Verified on **9.0.1.0858** using the [PTBuilder tools](https://github.com/mats2208/mcp-packet-tracer/blob/main/skill/reference/tools.md). Work on a copy of the `.pkt`. Never replace or clear an occupied session. For a fresh build:

1. Read `pt://guide`, check `pt_bridge_status`, `pt_query_topology`, `pt_project_metadata`, `pt_canvas_info`, and inspect a screenshot. Use a dedicated blank session. Save a blank recovery point in a fresh directory with `pt_save_project(overwrite=false)`. Confirm the four models and exact ports with `pt_list_devices` and `pt_get_device_details`.
2. Read the entire `build/plan.json` as a string. Pass it as `plan_json` to `pt_validate_plan`, then `pt_generate_configs`. Require no errors or warnings. Inspect the per-subinterface HSRP, ACLs, port security and allowed VLANs. Pass the same string once to `pt_live_deploy`; advance time with `pt_fast_forward`. Require 13 visible devices and 13 links. One implicit, unlinked power object was present off-canvas. Use `pt_diff`, `pt_export_topology`, `pt_health_check`, `pt_read_vlans` and `pt_read_acl`. The four unnumbered router trunks have numbered subinterfaces.
3. Pass each [services.json](services.json) entry to `pt_server_http` once on the fresh servers. Confirm HTTP off, HTTPS on and `index.html` updated. If both protocols are disabled, follow the installed tool's guidance before changing pages. Use `pt_web_browser(device=...,url="https://...")` for the twelve positive legs: three clients to two edges, then two edges to three origins. These are separate connections. Test all nine direct client-to-origin paths, both guest-to-edge attempts, guest-to-console, client lateral pings, plaintext to the edge, edge-to-edge and server lateral/unsolicited connections. See [exact source/destination pairs](evidence/results.json). Check `show access-lists` before and after each denial, and confirm PC4 can still ping `10.13.40.1`.
4. In privileged `pt_cli`, run `show standby brief` on each router. Expect nine groups with R1 active (priority 110) and R2 standby (100). In the **simulator only**, shut R1 G0/0 and G0/1 together. Advance time, check `show ip interface brief`, R2's active VIPs, service markers and R2 deny increments. Restore both with `no shutdown` and verify preemption. The isolated R1 still printed Active in this build even with all nine subinterfaces administratively down. R2 forwarded traffic. The first guest ping lost one of four packets at each transition; the next lost none. This is not a lossless failover guarantee or a test of one-sided failures.
5. On all four IOS nodes run `enable`, `write memory` and require `[OK]`. For a **fresh build only**, pass `description` from [presentation.json](presentation.json) to `pt_project_metadata` and each of its 17 `notes` directly to `pt_add_note` in order, retaining HTML. Save a new `.pkt` with `overwrite=false`, reopen it with `pt_open_project`, advance time and repeat the inventory, ACL, HSRP and traffic checks without redeploying. Inspect `pt_screenshot`. The captured phases contain 40 baseline, 23 fault, 28 restored and 41 reopened checks. Restore the empty session only if it is still yours.

Layout references: [campus role colors](https://github.com/dretcanu/enterprise-campus-network-design/blob/HEAD/diagrams/enterprise-topology.png), [traffic flow tables](https://github.com/dretcanu/enterprise-campus-network-design/blob/HEAD/diagrams/nat-routing-flow.png) and [separate network columns](https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html). The native notes are editable explanations, not live status widgets.

## Provisioning contract

Run the two edges and three origins on **separate hosts**. Do not install a production key or inventory in this repository. Use a non-login `northstar` service account and group, a root-owned `/etc/branch-access` directory (`0750`, group `northstar`) and root-owned, group-readable files (`0640`). No service process may write this directory. Block unapproved port 443 traffic at each host and preserve the true client source address. A shared TLS terminator would erase the peer identity. Health-aware clients should try the other edge only for a transport failure, never to bypass a denial.

| Node | Copy as `policy.json` | Provision independently |
|---|---|---|
| Edge A or B | `build/edge-a.json` or `build/edge-b.json` | `gateway.crt`, `gateway.key`, `devices-ca.crt`, `issuer.pem` (PKIX RSA public key, at least 2048 bits), `origins-ca.crt`, `connector.crt`, `connector.key`, `devices.json` |
| Ledger, stock or console | Corresponding `build/origin-*.json` | `origin.crt`, `origin.key`, `connectors-ca.crt`, `data.key` (32 random binary bytes unique to the origin), `report.sealed` |

Server certificates must cover the listening IP. Use distinct frontend and connector keys. Give each connector certificate exactly one URI SAN, `spiffe://northstar.test/edge/a` or `spiffe://northstar.test/edge/b` in the supplied intent. These are matched URI identities, not a deployed SPIRE control plane. Replace the example issuer, trust domain and identifiers with approved organizational values before any real rollout. The pinned issuer key does not follow JWKS rotation automatically.

The issuer must issue an **RS256 `at+jwt`** token with the configured `iss`, sole `aud` and `client_id`, stable `sub`, unique `jti`, `iat`, `exp` (maximum five-minute lifetime), `auth_time` within 15 minutes and not later than issuance, `amr` containing `mfa`, an exact `role`, a space-delimited `scope` and `cnf["x5t#S256"]` bound to the presented leaf. `nbf` is enforced if present. Synchronize clocks. Require a trusted IdP assertion of MFA; the gateway does not run a second-factor challenge. See [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068#section-4) and [RFC 8705 §3](https://www.rfc-editor.org/rfc/rfc8705#section-3).

A trusted publisher must atomically replace `devices.json` on **both** edges. The UTF-8 JSON object contains `updated_at` (Unix seconds), `devices` (each entry has `thumbprint`, `subject`, `compliant`) and `revoked` (array of token IDs). Thumbprints are unpadded base64url SHA-256 of leaf DER. Bind each device to a single subject. Refresh at least every five minutes; snapshots older than 15 minutes, future-dated, malformed, missing or larger than 1 MiB deny access. Keep revocations until all affected tokens expire. Publishers must serialize with the same directory lock as `ops.py`; an authoritative refresh must preserve active quarantines. A stale snapshot cannot be made fresh by editing its timestamp.

### Prepare a report and validate a release

The reporting pipeline supplies one UTF-8 JSON object on stdin with `as_of` (YYYY-MM-DD), unsigned `total`, unsigned `exceptions` no greater than total, and a private `internal_ref`. The service seals at most 4 KiB, authenticating the path, role and classification. Only the label, date and two counts are released. Store keys separately from backups and rotate under your KMS policy. Never reuse a key across origins or exceed the [Go AES-GCM nonce limit](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce).

```sh
# On a trusted staging host, using protected input, not production data in Git.
umask 077
build/northstar -mode seal -dir "$STAGE" < "$INPUT" > "$STAGE/report.sealed.new"
```

Publish the completed file as `report.sealed` by atomic rename only after a successful seal. Validate a fully staged directory with `build/northstar -mode origin -dir "$STAGE" -check` or `build/northstar -mode edge -dir "$STAGE" -check`. Validate as the service account. Rehearse key and report recovery together: a changed key, tag, role or path requires controlled re-sealing. Do not expose an export endpoint to compensate for a failed report.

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

Expect a labelled summary, then a rejection for `/console` with the same client. Repeat for the other edge, its legitimate role and a quarantined test device. If a canary fails, keep the node drained, restore the approved release and matching configuration bundle, rerun `-check` and repeat both probes. Roll out the second edge only after the first passes. No live host was changed by this project.

## Incident response and operational limits

- **Device loss:** verify the leaf thumbprint through inventory. Disable the device at the authoritative source, revoke outstanding token IDs, then preview `python3 ops.py quarantine /etc/branch-access/devices.json "$THUMBPRINT"` on each edge. After approval append `--apply`. Only that enrollment is disabled; the timestamp, other records and revocations survive. Confirm an already-issued token fails and a healthy peer still works. Restore only from newly assessed posture and an authorized publication, not by rolling back an old allowlist.
- **Observability:** feed only per-request JSON lines from the service's journal into `python3 ops.py summarize`. Exit 0 means no alert, 1 means one or more alerts, 2 means invalid input. In a five-minute window page on a service error, a posture denial, five denials, a request at least two seconds long or no recent decisions. Silence needs correlation with scheduled authenticated probes. Forward TLS handshake failures and host health separately; the HTTP audit begins after TLS succeeds. Restrict log access and set organizational retention before onboarding.
- **Failure drills:** the loopback run disables a device, retries the same token, restores approved posture, damages an encrypted report and restores known-good bytes. The gateway returns an error without releasing the record and then recovers. Quarantine is an explicit operator action, not an automatic lockout based on a noisy counter.
- **Go-live blockers:** this topology has one switch per side and one instance per application. Two routers and two access edges do not provide end-to-end service HA. Validate asymmetric faults, origin and switch redundancy, capacity, certificate renewal, restored backups, log delivery, response ownership and agreed recovery objectives against the real site. The deployment play was syntax-checked and the units verified offline; there was no real fleet, human MFA enrollment, production installation, load qualification or external security assessment.

Design basis: [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), [NSA data controls](https://media.defense.gov/2024/Apr/09/2003434442/-1/-1/0/CSI-ADVANCING-ZERO-TRUST-MATURITY-THROUGHOUT-THE-DATA-PILLAR.PDF), [NSA automation and orchestration](https://media.defense.gov/2024/Jul/10/2003500250/-1/-1/0/CSI-ZT-AUTOMATION-ORCHESTRATION-PILLAR.PDF).
