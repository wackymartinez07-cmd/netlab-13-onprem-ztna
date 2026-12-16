# Northstar | Branch access and security operations

**Payroll closes at 17:00. ISP-A fails and three sensors report the same signature.** Chicago needs the ledger. Dallas is clearing stock exceptions. Two employees work from home, and a visitor needs enrollment help. Keep the branches online, then work the SOC queue: did any sensor actually block a packet? Would anyone notice if the log receiver stopped?

Open [lab.pkt](lab.pkt) in Packet Tracer for the network exercise. Run `make verify` on Linux for real TLS, identity, workload, data and containment checks. Both use [the same intent](intent.json), but Linux traffic does **not** run through the simulator. The simulated sites, public addresses, identities and reports are synthetic.

![Northstar: two routed carriers, branch VPN hubs with IDS, screened DMZ, inline IPS and three isolated security operations networks](evidence/topology.png)

[Start the SOC drill](#security-operations-drill) · [Recorded analyst desk](evidence/soc.svg) · [Packet Tracer checks](evidence/results.json) · [Replay offline](#rebuild-and-verify-offline)

**Lab only.** The `.pkt` contains disposable training keys. Packet Tracer's ISR4331 accepts IKEv1 with AES-256, SHA-1, DH group 5 and ESP with PFS group 5. It rejected the stronger SHA-256 and group 14 options in this build. Never export this crypto profile or reuse these keys. Use an approved modern IKEv2 profile, authenticated peers, managed key rotation and tested failover on actual equipment.

**A three-minute demo**

1. From home laptop LT1, open `https://198.51.100.10` and `.11` in turn. Look for `northstar-edge-a` and `northstar-edge-b`. Try the ledger directly at `https://10.13.60.10`: that path is closed.
2. From visitor PC9, open `https://198.51.100.12`. Help works. Requests to `.10` or `.11` must raise the PUBLIC default-deny count in `show access-list` on FW-HQ. From SRV6, try the ledger: check ACL 152 on the active core. A timeout alone is not proof.
3. Compare PC5 in Chicago and PC8 in Dallas. Each reaches both **private** edge IPs, but neither can open an origin or reach the other office. In [the authenticated exercise](evidence/access.json), Chicago Finance reads `/ledger`, Dallas Operations reads `/stock`, and only HQ IT can use `/console`.
4. Compare `show crypto ipsec sa` on R3 and HUB-CHI before and after PC5 opens `https://10.13.50.10`. Repeat with R4, HUB-DAL and PC8. Remove ISP-A as described below. Check both the route change **and** new encrypted traffic.

**Cold start in Packet Tracer:** let OSPF and HSRP converge, then initiate one request stream per branch before opening the other applications. Wait for a fresh marker and check `show crypto isakmp sa`. The initial request can time out while ARP and IKE settle. In one cold run, sending all client/edge combinations before the first negotiation completed left some return associations inactive. Reopening the saved copy and establishing one connection per site first restored all paths. Do not count a cached page or a timeout as proof.

## Access matrix

| Source | Finance · `ledger:read` | Operations · `stock:read` | IT · `console:read` | How the request enters |
|---|---|---|---|---|
| HQ · SW1 | PC1 · VLAN 10 | PC2 · VLAN 20 | PC3 · VLAN 30 | Either private edge |
| Chicago · SW4, FW-CHI | PC5 · VLAN 11 | PC6 · VLAN 21 | Denied | R3 → HUB-CHI IPsec, handoff 91 |
| Dallas · SW5, FW-DAL | PC7 · VLAN 12 | PC8 · VLAN 22 | Denied | R4 → HUB-DAL IPsec, handoff 92 |
| Remote · SW6, R6 | LT1 · `192.0.2.11/32` | LT2 · `192.0.2.75/32` | Denied | Either published edge; hardware-key MFA and a five-minute authentication window |
| Visitor PC9 · `192.0.2.139` | Denied | Denied | Denied | Public help only |
| Local guest PC4 · VLAN 40 | Denied | Denied | Denied | Its own gateway responds to ping |
| SOC analyst · VLAN 94 | Denied | Denied | Denied | HTTPS to the SIEM and NMS runbooks, not the business applications |
| Collector and monitor · VLANs 95 and 96 | Denied | Denied | Denied | UDP log intake on SIEM; NMS can send diagnostic echoes, not read reports |

A site is a constraint, not an identity. Both edges require the direct TCP peer to match the signed `site` and the application's source list. The issuer, role, scope, device certificate, token binding, compliance and revocation checks still apply. The two `/32` addresses model **stable, dedicated remote egress**, not unrestricted roaming. Shared household NAT or a changing public IP needs a different managed access design, not a wider allowlist. There is no site-wide remote VPN.

## Address and cable map

| Zone | Packet Tracer connections | Routed boundary |
|---|---|---|
| HQ users | SW1 F0/1–4 → PC1–4 | VLANs 10, 20, 30, 40; client `.11` |
| On-premises server room | SW2 F0/1–3 → SRV3 Ledger, SRV4 Stock, SRV5 Console | `10.13.60.10`, `10.13.70.10`, `10.13.80.10`; new HTTPS sessions only from the edges |
| DMZ gateways | SW3 F0/1–2 → SRV1 and SRV2 | R5 translates `198.51.100.10` → `10.13.50.10`, `198.51.100.11` → `10.13.51.10` |
| DMZ public help | SW3 F0/3 → SRV6 | `198.51.100.12` → `10.13.52.10`; no connector, private route grant, device registry or reports |
| Branch users | SW4 / SW5 F0/1–2 → PCs, F0/23–24 → local ASA G1/1–2 | Finance and Operations have separate routed interfaces, each `.1` on its VLAN. G1/3 faces the local VPN router. |
| Chicago IPsec | FW-CHI → R3 → CE-CHI; CE-HQ → HUB-CHI → SW3 F0/21 | `203.0.113.18` ↔ `203.0.113.6`; dedicated HQ handoff `10.13.91.4/29` |
| Dallas IPsec | FW-DAL → R4 → CE-DAL; CE-HQ → HUB-DAL → SW3 F0/22 | `203.0.113.22` ↔ `203.0.113.10`; dedicated HQ handoff `10.13.92.4/29` |
| Public perimeter | CE-HQ F0/1 → FW-HQ G1/2; FW-HQ G1/1 → R5 G0/1; R5 G0/0 → IPS-HQ G0/0/0 | FW-HQ filters before translation. R5 forwards translated services over `10.13.250.12/30` (`.13` → `.14`); no direct core cable. |
| Inline inspection | IPS-HQ G0/0/1 → SW3 F0/23 | `10.13.93.4/29` → HSRP `10.13.93.1`. Only the published HTTPS pairs, specified log messages and probe responses pass the relevant interface ACLs. |
| Security operations | IPS-HQ G0/0/2 → SW7 G0/1; SW7 F0/1–3 → SOC, SIEM, NMS | Separate VLANs 94, 95, 96. Analyst `10.13.94.11`, receiver `10.13.95.10`, monitor `10.13.96.10`. Each has its own `.1` gateway. |
| ISP-A / ISP-B | F0/1–4 on each provider connect to CE-HQ, CE-CHI, CE-DAL and R6, respectively | Separate routed `/30`s. OSPF 13, area 0. Cost 10 via A, 200 via B. Gateways are passive toward hosts and VPN endpoints. |
| Home and visitor | R6 G0/1 → SW6 G0/1; F0/1–3 → LT1, LT2, PC9 | VLANs 81–83, separate `/26` segments starting at `192.0.2.0`, `.64`, `.128`. R6 G0/0 and G0/2 face A and B. |

R1 and R2 use G0/0, G0/1 and G0/2 to SW1, SW2 and SW3. Each switch uses G0/1 for R1 and G0/2 for R2. The 13 core VLANs use HSRP `.1`, R1 `.2` and R2 `.3`. Internal endpoint networks are `10.13.<VLAN>.0/24`. The public blocks are [documentation addresses](https://www.rfc-editor.org/rfc/rfc5737). The provider switches route traffic; they do not bridge the sites.

The branch ASAs allow named clients to open TCP 443 only to the two private edges. Each VPN has four mirrored host pairs, not a subnet-wide permit. The carriers route the public VPN endpoints but **never the private sites**. Their ingress filters admit IKE and ESP only between each branch and its own hub, plus OSPF from the adjacent router. Separate rules carry remote publication traffic. Switching providers changes the next hop, not the VPN identities. A tunnel is transport, not a grant to an application.

The DMZ services occupy separate VLANs. The active core filters the original source again after decryption or translation. No branch has a default route or an origin route. The simulated ASA needs explicit reverse rules: exact server, source port 443, exact client and destination port above 1023. The exercise proves those ACLs, **not** a production stateful inspection engine. IOS `established` checks TCP flags. IPS-HQ resolves the virtual gateway and counts HSRP hellos separately from default drops. The six server routes on IPS-HQ support the monitor; R5 does not have origin routes.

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
    E->>E: Reject an active certificate quarantine before forwarding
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

## Security operations drill

**Packet Tracer is the sensor and network exercise.** SIEM is a real Server-PT SYSLOG receiver, not a commercial analytics appliance. The pages at `https://10.13.95.10` and `https://10.13.96.10` are short runbooks for the SOC workstation. **Linux runs the SIEM**: [soc.py](soc.py) stores normalized events, correlates signals and records case transitions. [monitor.py](monitor.py) imports measured samples and renders a read-only desk. Neither HTTPS page claims to show live metrics.

![Recorded analyst handover generated from the captured events, not a live feed](evidence/soc.svg)

1. **Prove visibility.** Open SIEM → Services → SYSLOG. On R1, R2, R5, HUB-CHI, HUB-DAL and IPS-HQ, check `show logging`. Enter configuration mode and exit with `end` without changing policy. Verify **new** `%SYS-5-CONFIG_I` lines from `.93.2`, `.93.3`, `.250.13`, `.91.4`, `.92.4` and `.95.1` respectively, all under `10.13`. These six sources are the permitted UDP/514 senders. A configured destination alone is not delivery.
2. **Distinguish detection from prevention.** Use only the lab probes below. Let ARP settle and compare a complete five-echo attempt with the new `%IPS-4-SIGNATURE` entries. On each sensor check `show ip ips all` and `show ip ips signatures sigid 2004 subid 0`. The latter must show enabled and compiled. An alert does **not** say whether a packet passed.
3. **Check isolation.** From SOC open the two HTTPS runbooks. Plain HTTP, direct ledger access and business-user access to the SOC should fail. Look for rising default-deny counters, not just timeouts. From NMS, ping SIEM and the six servers in VLANs 50, 51, 52, 60, 70 and 80. Then try the ledger over HTTPS: ACL 196 on IPS-HQ must deny it. The NMS workstation does not have the analyst's rights.
4. **Exercise the blind spot on a working copy.** Take a baseline poll, turn off SYSLOG only on SIEM, poll, then turn it back on and poll again. The monitor should flag the receiver without declaring all servers down. Acknowledge the incident, confirm fresh delivery from the six senders, and only then close it. Re-enable the receiver even if the exercise fails.

| Probe | Native action on G0/0/0 | Result after neighbor discovery |
|---|---|---|
| R1 → `10.13.91.4` | HUB-CHI, IDS `A`, both directions | 5 replies, 5 fresh alerts |
| R1 → `10.13.92.4` | HUB-DAL, IDS `A`, both directions | 5 replies, 5 fresh alerts |
| R5 → `10.13.250.14` | IPS-HQ, IPS `AD`, inbound from R5 | 0 replies, 5 fresh alerts |

The native rule is **one diagnostic ICMP signature, 2004:0**. The branch sensors face the decrypted handoffs. The public sensor is between NAT and the core. They do not decrypt HTTPS or provide a general threat feed. Business traffic is exercised separately, including during failover.

### Local case handling and live capture

Run `make soc` for a **recorded exercise**, not a fresh poll. It rebuilds the plan, imports [the measured sweeps](evidence/telemetry.json) and [six local service audits](evidence/access.json) into an isolated temporary database, checks sensor alerts and loss of visibility, then writes `build/soc.json` and `build/soc.svg`. The report uses the capture clock. A repeated batch must not create a second incident. It never writes to an analyst database.

For a **live simulator poll**, run `make network` and open this project's packet. In OMP JavaScript Eval from this directory, load the read-only [collector](collect.js) once with `%load collect.js`. Then initialize:

```js
const project = JSON.parse(await read('build/plan.json'))
let cursor = null
```

Run this block once per poll, waiting for a successful import before advancing the cursor. Three minutes is a practical lab interval; take extra polls immediately around each drill.

```js
{
  const sample = await northstarPoll(project, cursor)
  await write('build/poll.json', JSON.stringify(sample.snapshot))
  print(await sh('python3 monitor.py collect --db build/desk.db < build/poll.json'))
  cursor = sample.cursor
}
```

The first poll starts **after** existing messages. The next reads only the new interval and checks overlap at the cursor. A reset, a replaced boundary record or lost overlap in PT's newest 200 records fails the poll. Record the gap before starting with a new cursor. Retry an interrupted import with the **same** saved `build/poll.json`. Keep one poller per database. PT's simulated clock is not UTC: observations use the UTC time of the read. Ignored messages are counted; raw SYSLOG payloads do not enter the database. The cursor remains in memory.

The monitor checks the peer and line/protocol state of 52 cables (the connected peer supplies the reading for 2960 ports), FULL adjacency sets on six OSPF routers, eight HTTPS service switches and the SYSLOG switch. These are **67 checks**, not 67 end-to-end transactions. The separate marker, ping and mTLS exercises verify traffic. A source with no samples is missing. After 300 seconds without a new observation, its last result is stale, not green. A quiet event source may be idle; investigate before declaring a service down.

On Linux, provide each service's **decision-only** UTF-8 NDJSON stream under its trusted source label. Do not include startup messages, HTTP headers, keys, user identifiers or arbitrary journal text. Use a private, owner-controlled directory, a unique stable ID per batch across all sources and the same ID and bytes for retries. The collector accepts `edge-a`, `edge-b`, `portal`, `origin-ledger`, `origin-stock`, `origin-console`, `syslog` and `monitor`.

```sh
umask 077
python3 soc.py --db build/desk.db ingest --source edge-a --batch "$BATCH_ID" < "$DECISION_LOG"
python3 soc.py --db build/desk.db status
python3 monitor.py report --db build/desk.db > build/desk.svg
python3 monitor.py report --db build/desk.db --json > build/desk.json
python3 soc.py --db build/desk.db ack "$INCIDENT_ID" --analyst "$ANALYST"
# After reviewing the evidence and confirming recovery:
python3 soc.py --db build/desk.db close "$INCIDENT_ID" --analyst "$ANALYST"
```

- **Detection:** five denials from one service or four signature alerts from one sensor in five minutes raise cases. Posture or revocation, an unknown path, a two-second request, an application error and an IPS quarantine are separately visible. A configuration or routing event within five minutes of a denial/error is a lead, **not** attribution or proof of causation. A recovered observation clears the current outage alert, not the case history. The JSON report includes the local component map, five-minute service counts and maximum latency, and the latest 100 analyst actions independently of monitor traffic.
- **Prevention:** on each real Go edge, five distinct canonical unknown paths in 60 seconds from one verified client certificate trigger two minutes of local quarantine. The fifth unknown request remains a 404. Subsequent otherwise-authorized requests receive 429 before forwarding. A different valid certificate still works; retries do not extend the timer. Each process tracks up to 4,096 certificates. At capacity, untracked grants fail closed with 503. State is not shared between edges or retained across restarts. This is separate from operator-managed inventory quarantine.
- **Bounds:** 1,000 records per batch, 4,096 bytes per line, UTC only. Event retention is seven days, pruned on ingest. Unresolved cases and batch fingerprints persist. Limits include 300,000 events, 50,000 batch IDs, 2,000 cases and 256 components. Archive and rotate before capacity; the collector rejects excess input. Status shows at most 100 recent cases and 100 timeline entries. Analyst labels are not authenticated identities.
- **Production boundary:** this is a single-operator local SIEM exercise. UDP syslog and sender IPs are not authenticated. Deploy protected forwarding, managed collector identity, access controls, tamper-resistant off-host storage, redundant collection and tested paging before relying on it. The local drill does not install agents on external systems.

## Zero Trust at every OSI layer

The OSI model describes **where** a control acts. The [seven pillars](#seven-zero-trust-pillars-release-evidence) describe **what** the organization protects. They are not a one-to-one mapping. Layers 1–4 use [saved simulator observations](evidence/results.json). Layers 5–7 use [real loopback TLS tests](evidence/access.json), not capabilities attributed to a simulated HTTPS page.

| OSI layer | What is denied by default | How to verify it |
|---|---|---|
| 1 · Physical | Unused wired network ports are administratively shut, not just disconnected. A link failure must not open another access path. | Check `unused physical ports` and `circuit isolation`. Inspect the actual link state before and after each outage. Locks, protected patch panels, power and physically diverse carrier paths require an on-site check. |
| 2 · Data link | One enrolled MAC per access port, violation shutdown, BPDU guard, CDP off, role VLANs and restricted trunks without VLAN 1. | Compare `show port-security address` with the verified cabled peer on every access port. Check `enrolled access ports` and `switch boundary`. Sticky learning is not identity; only learn on this controlled build. Use authenticated NAC on real access ports. |
| 3 · Network | Only selected host pairs enter a tunnel. No cleartext private route, interoffice route or direct path into the server room. | Check both directions of `provider forwarding`, `encrypted site traffic` and `both-isps-down`. After a permitted request, sender encryption, carrier ESP and total peer decryption must agree. |
| 4 · Transport | The simulated application servers accept HTTPS, not plaintext HTTP. The ASAs and IOS filters limit source, destination and port. | Compare `HTTPS marker` with `HTTP denied` and `HTTPS denied`. For a denial, require a failed connection **and** an increase on the correct ACL. |
| 5 · Session | A live connection does not retain a grant. Access tokens, authentication age and device posture are rechecked. TLS session tickets are disabled. | `TestSameConnectionReauthorization`: on one connection expect 200, 401 without a token, 403 after revocation, then 200 after authorized recovery. A reconnect requires a full handshake. `TestSiteAssuranceAgeBoundaries` checks authentication expiry. |
| 6 · Presentation | TLS 1.2, untrusted certificates, bad names, malformed reports, altered ciphertext and changed classification labels fail closed. | `TestProofClientTLSBoundaries`, `TestMalformedInputDoesNotCreateReport` and the sealed-report tests exercise TLS 1.3, strict JSON, AES-256-GCM and release of only approved fields. |
| 7 · Application | A valid connection alone cannot request another role, site, method or resource. Only the help page is anonymous. | `TestSiteEvidenceAndBoundaries`, `TestProofRoleResourceNetworkAndHeaders` and `TestProofLiveDeviceRegistry` check nine allowed site/resource combinations and reject invalid credentials, posture and scope. |

## Seven Zero Trust pillars: release evidence

The [NSA seven-pillar guidance](https://www.nsa.gov/Cybersecurity/ZIG/CSIs/) and [DoD Zero Trust Strategy](https://dodcio.defense.gov/Portals/0/Documents/Library/DoD-ZTStrategy.pdf) organize this design. This is a testable reference, not a claim of DoD authorization, compliance or maturity.

| Pillar | Control in this project | Observable rejection or recovery | Required at a real site |
|---|---|---|---|
| 1 · User | RS256, one audience, issuer and client; signed site; role and scope; remote hardware-key assurance | `TestSiteClaimAndRemoteAssurance` and `TestSiteAssuranceAgeBoundaries` reject the wrong site or a remote authentication older than 300 seconds | Operated issuer, phishing-resistant MFA, offboarding and periodic access review |
| 2 · Device | Verified client certificate, token binding and fresh per-subject device inventory | `TestProofLiveDeviceRegistry` and `TestProofClientTLSBoundaries` reject unregistered, unhealthy or expired clients; quarantine blocks the next request | Enrolled hardware-backed keys, MDM/EDR posture source, revocation and renewal |
| 3 · Applications and Workloads | Exact GET paths, separate origin trust, connector URI allowlist, isolated static public listener | `TestPortalLoopbackTLS` rejects private paths and credentials; `TestLabelBindingAndWorkloadIdentity` denies an unapproved connector | Independent workload CA, rotated connector identity and reviewed release artifacts |
| 4 · Data | Classification bound to role and path with AES-256-GCM; only approved aggregate fields leave the server | `TestClassifiedReleaseAndContainment` rejects changed ciphertext and verifies recovery; relabelling fails, internal references never reach the client | Data owner sign-off, managed key custody, retention, DLP and tested encrypted backups |
| 5 · Network and Environment | 23 VLANs, eight limited trunks, 13 HSRP groups, three ASAs, two carriers, two VPNs and three sensors | [Network observations](evidence/results.json) include ESP counters, firewall blocks, sensor actions, SOC isolation and gateway takeover | Redundant switching, separate management plane, NAC, modern authenticated tunnels, stateful filtering and IPv6 parity |
| 6 · Automation and Orchestration | Terraform address allocation, Python validation, Ansible rendering, gated single-node install, atomic containment | Duplicate IP, policy drift, tag and gateway tests; the same signed token fails after quarantine and succeeds only after a fresh authorized snapshot | Approved pipeline, signed artifacts, coordinated state publication, change control and rollback exercise |
| 7 · Visibility and Analytics | SIEM combines service decisions, native sensor data and monitored states without raw identity or credentials | [Analyst desk](evidence/soc.svg): detection, quarantine, intake failure, acknowledgment, recovery and stale-source test | Protected log forwarding, identity correlation at the issuer, TLS/host telemetry, on-call routing and retention |

## Rebuild and verify offline

Use Linux with Python 3.11+, Bash, GNU Make, `uvx`, Terraform 1.13.5, a current Go toolchain (module minimum 1.26; tested on 1.27.5) and a C compiler for the race detector. Allow package downloads on first use and local TCP on `127.0.0.0/8`. No cloud account, device credentials or administrator access are needed for the tests.

```sh
make verify
```

- `make network` checks the provider-free address module, renders twice with `ansible-core==2.19.5`, compares eight SHA-256 values and requires `changed=0` on the second render. It runs plan, role, containment and analytics tests and syntax-checks [the rollout play](ops/install.yml) without contacting hosts.
- `make layers` runs the network and access checks, then [compares the captured PT evidence](verify_layers.py) with this build and requires evidence for all seven OSI layers. It does not open Packet Tracer. Changing the intent, packet, provisioning or presentation requires a fresh simulation and updated evidence.
- `make access` verifies module checksums, vets the Go code and runs loopback TLS requests with race detection. It exercises both connectors, all three report services, the portal, the site/role matrix and the incident cases. [verify_access.py](verify_access.py) derives `build/access.json` from actual test events and fails if any of the nine permitted site/application combinations, incident alerts or recovery are missing. Timestamps and latency vary.
- `make package` produces a static Linux executable in `build/northstar` on Linux and prints its hash. For another architecture, build for that target and independently approve the resulting artifact.

To evaluate a changed simulator file before deployment, use `python3 lab.py check build/plan.json` after `python3 lab.py build`. Changing the ordered LAN IDs renumbers the three client networks, guest, two edges and three origins. Only the supplied endpoint IP is allowed per client LAN in the PT ACLs. Regenerate the plans, update the display notes, certificate SANs, inventory and probes together before using a different site. A subnet-wide gateway condition does not widen a host-specific ACL.

## Packet Tracer replay and failure test

Verified on **9.0.1.0858** using the [PTBuilder tools](https://github.com/mats2208/mcp-packet-tracer/blob/main/skill/reference/tools.md). Work on a copy of the `.pkt`. Never replace or clear an occupied session. For a fresh build:

1. Read `pt://guide`, check `pt_bridge_status`, `pt_query_topology`, `pt_project_metadata`, `pt_canvas_info` and inspect a screenshot. Use a dedicated blank session. Save a recovery point with `pt_save_project(overwrite=false)`. Confirm the eight models and exact ports with `pt_list_devices` and `pt_get_device_details`.
2. Run `make network`. Pass the complete `build/plan.json` string to `pt_validate_plan` and `pt_generate_configs`. Require zero errors or warnings, then pass that same string once to `pt_live_deploy`. Advance simulated time. Confirm 44 visible devices and 52 port pairs with `pt_export_topology`. Ignore only unlinked off-canvas power objects. On **fresh IOS devices only**, decline the initial configuration dialog if shown and verify the named prompt before sending any secrets.
3. Run `python3 lab.py commission` **only for a fresh, isolated deployment**. It creates a private, exclusive `build/commission.json` with a different random key per office. Never log this file or console replies containing keys. Wait for all three ASAs to finish booting (`ciscoasa>`). Send the `asa` string via `pt_send_raw(wait_result=true)`. The script checks all three prompts before issuing commands. Require `ok` and three saves. Pass `switches`, then `isr` entries individually to `pt_cli(device=...,commands=...)`. Apply the `lockdown` batches only after checking the cabled peers against the plan using `pt_inspect_ports`. Require every command accepted and `[OK]` on each save. Remove the one-use file. Never run these steps to open the shipped `.pkt`.
4. Wait for all eight OSPF adjacencies and 13 HSRP groups. The separate switch step matters: the 3560 can omit commands following a range during initial deployment. Verify via `pt_read_ospf`, `pt_read_routes`, `pt_read_nat`, `pt_read_acl`, `pt_read_vlans`, `pt_diff` and `pt_health_check`. Verify switch filters in IOS and ASA bindings in `show running-config`. Unnumbered router trunk parents carry numbered subinterfaces.
5. Pass each [services.json](services.json) entry to `pt_server_http`. Switch off TFTP, FTP and email on all eight servers. With `pt_server_service` enable SYSLOG on **SIEM only**, disabling it elsewhere. Disable NTP with the following `pt_send_raw(wait_result=true)` script. Require eight `false` results. Verify the service panels: HTTPS only, except SIEM also has SYSLOG. Then run [sensors.js](sensors.js) once via `pt_send_raw(wait_result=true)` on a fresh build. Require `ok`, three saves and the readbacks in the SOC drill. Do not run it on a commissioned file.

```js
var off = [];
var names = ["SRV1", "SRV2", "SRV3", "SRV4", "SRV5", "SRV6", "SIEM", "NMS"];
for (var i = 0; i < names.length; i++) {
  var ntp = ipc.network().getDevice(names[i]).getProcess("NtpServer");
  ntp.setEnabled(false);
  off.push(ntp.isEnabled());
}
reportResult(JSON.stringify(off));
```

6. Check all 27 positive legs with `pt_web_browser`: seven HQ/branch users × two edges, two laptops × three publications, one visitor × help, and two edges × three origins. Require each unique marker, not a stale browser page. For the [denied paths](evidence/results.json), compare `show access-list` on the ASA or `show access-lists <number>` on IOS before and after a request. The core uses 100 + source VLAN. The PUBLIC list on FW-HQ rejects remote HTTP and unauthorized HTTPS before R5. PC4 must still ping `10.13.40.1`.
7. Repeat the SOC drill. Match all 27 `SecureSticky` entries to the original endpoint MACs, VLANs and ports before saving. Check all uncabled network ports for administrative shutdown. Restore every failed interface with `no shutdown` after the drills, including on test failure. Run `write memory` on all 21 IOS nodes and three ASAs. Require `[OK]`. For a fresh build, apply the description and 50 ordered, editable HTML notes from [presentation.json](presentation.json) with `pt_project_metadata` and `pt_add_note`. Save to a new `.pkt`, reopen, advance time and repeat the checks **without** recommissioning. Inspect `pt_screenshot` before restoring the original empty session.

### Failure drills

| Simulator-only change | Expected failure and surviving paths | Recovery check |
|---|---|---|
| Shut F0/1–4 on ISP-A | Both site VPNs and remote access use ISP-B. CE-CHI and CE-DAL route toward HQ through `203.0.113.54` and `.58`; CE-HQ uses `.50`, R6 `.62`. | Restore all four ports. Check FULL neighbors, A next hops and fresh HTTPS responses. |
| Shut F0/1–4 on ISP-B | ISP-A remains active. CE-CHI and CE-DAL use `.38` and `.42`; CE-HQ uses `.34`, R6 `.46`. | Restore B. All eight adjacencies must be FULL. |
| Shut only ISP-A F0/2 or F0/3 | Only Chicago or Dallas should move to B in both directions. The other branch and the public route stay on A. | Restore each circuit separately. Compare the selected route and both provider counters, not just the local link LED. |
| Shut F0/1–4 on **both** providers | Both branches and remote publications fail closed. No private fallback. HQ access to the edge and the local edge-to-origin path must remain available. | Restore A and B. Wait for OSPF, verify both VPNs and all three public services. |
| Isolate R1 G0/0, G0/1 **and** G0/2 together | R2 takes all 13 virtual gateways. Check `show ip interface brief`, `show standby brief`, service markers and **R2** deny counters. | Restore all three trunks and verify R1 preempts on every VLAN before saving. |

Compare `central fault visibility` in [the network evidence](evidence/results.json) with the routing and traffic checks. A core isolation should flag exactly three cables. A full carrier cut should flag four cables and incomplete adjacency sets on that ISP and its four neighbors. Recovery requires a clean sweep, not merely a successful ping through the other provider.

**Run the core drill in Realtime.** Save a separate working copy first. Packet Tracer 9.0.1 closed during two attempts that used Fast Forward around core recovery. The real-time run completed with all 27 permitted paths and 14 blocked paths verified on both the standby and the restored primary. Keep the original file intact and reopen it if the simulator exits. These checks verify reachability after convergence, not uninterrupted sessions or a failover time guarantee.

On each provider, examine `show access-lists 150` for HQ-to-branch ESP and 151/152 for the two return directions. On each VPN endpoint compare `show crypto isakmp sa` with `show crypto ipsec sa`. A fresh phase-one negotiation should reach `QM_IDLE`. Packet Tracer can age out that entry while ESP associations still forward traffic. It can also record inbound decryptions against the first selector. Compare the **sum** at the receiving peer with the sender's per-selector increases and the corresponding provider ESP count. A tunnel icon or an IKE status alone proves neither encryption nor delivery.

The network can drop requests during convergence. A powered or administratively isolated router may retain stale status text. Use physical state, actual next hops, service markers and ACL counters together. The exercise does not measure recovery time, guarantee uninterrupted live sessions or simulate a silent upstream black hole.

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
- **Failure drills:** the loopback run disables a device, retries the same token, restores approved posture, damages an encrypted report and restores known-good bytes. The gateway returns an error without releasing the record and then recovers. Inventory quarantine requires operator action; the independent edge IPS only imposes a temporary, certificate-specific hold.
- **Go-live blockers:** redundant carriers and core gateways are not end-to-end HA. The CE, ASA, ISR, access switch, NAT router, individual origins and help server can still be single points of failure. The two simulated providers share one lab OSPF domain; deploy authenticated routing and independent carrier policy in a real network. Replace the training crypto, validate circuit diversity and stateful rules, deploy NAC and a restricted management plane, and test capacity, recovery and alert ownership. No real fleet, human MFA enrollment, production rollout, load qualification or independent security assessment was performed.

Design basis: [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), [NSA data controls](https://media.defense.gov/2024/Apr/09/2003434442/-1/-1/0/CSI-ADVANCING-ZERO-TRUST-MATURITY-THROUGHOUT-THE-DATA-PILLAR.PDF), [NSA automation and orchestration](https://media.defense.gov/2024/Jul/10/2003500250/-1/-1/0/CSI-ZT-AUTOMATION-ORCHESTRATION-PILLAR.PDF).
