# Scenario 01: RDP Brute-Force Detection & Automated Active Response (Wazuh 5.0)

| Field | Details |
| :--- | :--- |
| **Scenario** | RDP Credential Brute-Force Detection & Automated Host-Based IP Containment |
| **SIEM / XDR** | Wazuh `v5.0.0` (ECS-Normalized Findings + Active Response Monitor) |
| **Target Endpoint** | Windows 11 Enterprise Evaluation (`10.0.26300.9457`) — `Win11-Endpoint` (Agent ID `002`) |
| **MITRE ATT&CK** | `T1110` (Brute Force) · `T1078` (Valid Accounts) · Tactics: `TA0006` (Credential Access), `TA0001` (Initial Access) |
| **Containment Action** | Automated Stateful Firewall Block (`block-ip.exe` / `netsh`, 300s TTL) |
| **Status** | Completed & Verified |

---

## 1. Executive Summary

This lab demonstrates end-to-end detection and automated containment of an **RDP Brute-Force** attack against a Windows 11 endpoint using **Wazuh 5.0**. Using **NetExec** from Kali Linux, 12 consecutive invalid authentication attempts were launched against a dedicated RDP-enabled user account (`victimuser`).

Wazuh ingested and normalized the resulting Windows Security **Event ID `4625`** telemetry into the `wazuh-findings-v5-system-activity` index. A custom **Active Response Monitor** matched the authentication failure criteria without hardcoding the attacker's IP and triggered the unified Wazuh 5.0 `block-ip` executable on the target agent. Within one polling cycle, Windows Defender Firewall dynamically inserted `Inbound` and `Outbound` block rules (`WAZUH ACTIVE RESPONSE BLOCKED IP`), transitioning port `3389/tcp` from `open` to `filtered` from the attacker's perspective, and automatically restored access after the 300-second stateful timeout expired.

---

## 2. Lab Environment & Architecture

| Role | Hostname / Agent | Operating System | IP Address | Key Services / Tools |
| :--- | :--- | :--- | :--- | :--- |
| **Attacker** | `kali` | Kali Linux | `192.168.231.128` | `nmap`, `netexec` (`nxc`) |
| **Victim** | `DESKTOP-KIFAO3O` (`Win11-Endpoint`, ID `002`) | Windows 11 Enterprise Eval (`10.0.26300.9457`) | `192.168.231.169` | RDP (`3389/tcp`, NLA enabled), Wazuh Agent `v5.0.0`, Windows Firewall |
| **SIEM / Manager** | `wazuh` (`node01`) | Linux (Wazuh Stack) | `192.168.231.165` | Wazuh Manager, Indexer, Dashboard (`v5.0.0`) |

All virtual machines operated on an isolated **VMware NAT** subnet (`192.168.231.0/24`).

---

## 3. Pre-Flight Verification & Baseline

Before launching the attack simulation, host telemetry, firewall enforcement, and network reachability were validated to establish a reliable baseline.

### Windows 11 Pre-Flight Checks (Elevated PowerShell)

```powershell
# 1. Create test account and grant RDP access
net user victimuser <REDACTED_COMPLEX_PASS> /add
net localgroup "Remote Desktop Users" victimuser /add

# 2. Confirm RDP is listening and Logon Failure auditing is active
netstat -an | findstr ":3389"
auditpol /get /subcategory:"Logon"
# Result: Success and Failure

# 3. Verify Windows Firewall is enabled on the active network profile
Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory
# Result: Ethernet0 -> Public
Get-NetFirewallProfile | Select-Object Name, Enabled
# Result: Domain=True, Private=True, Public=True

# 4. Verify Active Response binary and agent configuration
Get-ChildItem "C:\Program Files (x86)\ossec-agent\active-response\bin"
# Result: block-ip.exe (260,592 bytes)
```

Agent configuration (`C:\Program Files (x86)\ossec-agent\ossec.conf`) confirmed Active Response was enabled:

```xml
<active-response>
  <disabled>no</disabled>
  <ca_store>wpk_root.pem</ca_store>
  <ca_verification>yes</ca_verification>
</active-response>
```

### Network Baseline from Kali Linux

```bash
nmap -Pn -p 3389 192.168.231.169
ping -c 2 192.168.231.169
```

* **`nmap -Pn -p 3389`:** Returned **`3389/tcp open ms-wbt-server`** (MAC: `00:0C:29:88:BD:0E`).
* **`ping`:** Returned **100% packet loss** pre-attack because Windows Firewall drops inbound ICMP Echo Requests by default on the `Public` network profile. Consequently, TCP port state transition (`open` → `filtered`) via `nmap -Pn` was established as the primary network proof of containment rather than ICMP.

---

## 4. Attack Simulation

A 12-entry wordlist containing exclusively invalid passwords was created to ensure the attack would not terminate prematurely on a valid match. **NetExec (`nxc`)** was selected over `crowbar` due to reliable native support for Windows 11 **Network Level Authentication (`nla:True`)**.

```bash
cat > /tmp/pass.txt <<'EOF'
Password1
123456
Welcome1
Admin123
Letmein1
Qwerty123
Passw0rd
Test1234
Abc12345
Summer2025
Winter2026
Company123
EOF

nxc rdp 192.168.231.169 -u victimuser -p /tmp/pass.txt
```

### Observed Behavior
* Attempts 1–10 returned `STATUS_LOGON_FAILURE` (`0xc000006a` — bad password).
* Attempts 11–12 returned `STATUS_ACCOUNT_LOCKED_OUT`, reflecting Windows 11's default account lockout threshold after 10 consecutive failed logons.

![Kali RDP Brute-Force Simulation & Pre-Block Baseline](./screenshots/01-kali-bruteforce-run.png)

---

## 5. Detection & Telemetry Analysis (Wazuh 5.0)

In **Threat Hunting → Findings**, filtering on `wazuh.agent.id: 002` (`Win11-Endpoint`) and `event.action: authentication-failure` surfaced the failed authentication burst under rule **`Logon failed - victimuser`**.

### Key ECS-Normalized Fields Verified

| ECS Field | Observed Value | Significance |
| :--- | :--- | :--- |
| `_index` | `.ds-wazuh-findings-v5-system-activity-000001` | Concrete index required for the Active Response Monitor (`wazuh-findings-v5-system-activity`) |
| `event.code` | `4625` | Windows Security Event ID — *An account failed to log on* |
| `event.action` | `authentication-failure` | Normalized action used for cross-platform filtering |
| `event.outcome` | `failure` | Confirmed failed authentication attempt |
| `error.code` | `0xc000006a` / `0xc0000064` | Sub-status distinguishing bad password vs. nonexistent user |
| `source.ip` | `192.168.231.128` | Attacker IP dynamically extracted by Active Response |
| `user.name` | `victimuser` | Targeted local account |
| `wazuh.agent.id` | `002` (`Win11-Endpoint`) | Target endpoint identifier |
| `LogonType` (Raw XML) | `3` (Network) | Expected behavior under NLA (`CredSSP` / `NTLM` rejection prior to interactive RDP session creation) |

> **Technical Note on `LogonType 3` vs. `10`:** Because Network Level Authentication (`nla:True`) is enforced on Windows 11, invalid credentials are rejected at the `CredSSP`/`NtLmSsp` layer before an interactive Remote Desktop session is established. As a result, Windows logs these failed RDP attempts as **`LogonType 3` (Network)** rather than `LogonType 10` (RemoteInteractive).

![Wazuh 5.0 Findings and Normalized 4625 Event Details](./screenshots/02-wazuh-4625-alerts.png)(./screenshots/02-wazuh-4625-alerts_2.png)
![Wazuh 5.0 Findings and Normalized 4625 Event Details](./screenshots/02-wazuh-4625-alerts_2.png)
---

## 6. Automated Active Response Configuration

In Wazuh 5.0, Active Response requires defining both a **Channel** (what executes and where) and an **Active Response Monitor** (when it triggers).

### A. Active Response Channel (`Explore → Active Responses`)

| Parameter | Configuration |
| :--- | :--- |
| **Name** | `Block-IP-RDP-BruteForce` |
| **Executable** | `block-ip` (unified Wazuh 5.0 binary invoking `netsh` on Windows) |
| **Type** | `stateful` |
| **Stateful Timeout** | `300` seconds (5 minutes) |
| **Location** | `defined-agent` (`agent_id: 002`) |

### B. Alerting Monitor (`Explore → Alerting → Monitors`)

| Parameter | Configuration |
| :--- | :--- |
| **Monitor Name** | `RDP-BruteForce-Block-IP` |
| **Monitor Type** | `Active Response monitor` |
| **Schedule** | `By interval` — **Every 1 minute** |
| **Index** | `wazuh-findings-v5-system-activity` *(concrete index name required; wildcards are unsupported)* |
| **Queries** | `event_4625`: `event.code is 4625`<br>`auth_failure`: `event.action is authentication-failure` |
| **Trigger (`auth_and_event`)** | `event_4625 AND auth_failure` (Severity: `1 - Highest`) |
| **Action** | Active Response → Channel: `Block-IP-RDP-BruteForce` |

*(No attacker IP was hardcoded in the monitor query; `source.ip` is passed dynamically from the matched finding payload to `block-ip.exe`.)*

---

## 7. Containment Verification & Evidence

Following a fresh simulation run and one 60-second monitor cycle, containment was verified across the agent log, Windows Firewall, and attacker network probe.

### 1. Wazuh Active Response Log (`active-responses.log`)

```text
2026/12/29 11:19:15 active-response/bin/block-ip.exe: Starting
2026/12/29 11:19:15 active-response/bin/block-ip.exe: {"version":1,"origin":{"name":"block-ip.exe","module":"active-response"},"command":"check_keys","parameters":{"keys":["192.168.231.128"]}}
2026/12/29 11:19:15 active-response/bin/block-ip.exe: [INFO] Method=netsh Action=start Details=Attempting method: netsh (lock=no)
2026/12/29 11:19:15 active-response/bin/block-ip.exe: [INFO] Method=netsh Action=success Details=IP 192.168.231.128 successfully blocked
2026/12/29 11:19:15 active-response/bin/block-ip.exe: Ended
2026/12/29 11:19:16 active-response/bin/block-ip.exe: Starting
2026/12/29 11:19:16 active-response/bin/block-ip.exe: {"version":1,"origin":{"name":"block-ip.exe","module":"active-response"},"command":"check_keys","parameters":{"keys":["192.168.231.128"]}}
2026/12/29 11:19:16 active-response/bin/block-ip.exe: Aborted
```

* **Deduplication Verified:** Subsequent triggers in the same burst (`11:19:16`–`11:19:20`) were cleanly halted with `Aborted` via Wazuh's `check_keys` mechanism, preventing duplicate firewall rule sprawl.
* **Stateful Auto-Unblock Verified:** Exactly 300 seconds after initial containment (`11:01:18` → `11:06:18`), Wazuh issued `"command":"disable"` and automatically removed the block:
  ```text
  2026/12/29 11:06:18 active-response/bin/block-ip.exe: [INFO] Method=block-ip Action=unblock Details=IP 192.168.231.128 successfully unblocked
  ```

### 2. Windows Defender Firewall Enforcement

```powershell
Get-NetFirewallAddressFilter |
  Where-Object { $_.RemoteAddress -contains "192.168.231.128" } |
  ForEach-Object { Get-NetFirewallRule -AssociatedNetFirewallAddressFilter $_ } |
  Select-Object DisplayName, Direction, Action, Enabled
```

```text
DisplayName                     Direction Action Enabled
-----------                     --------- ------ -------
WAZUH ACTIVE RESPONSE BLOCKED IP Inbound   Block     True
WAZUH ACTIVE RESPONSE BLOCKED IP Outbound  Block     True
```

Running `route print | findstr "192.168.231.128"` returned empty, confirming that `block-ip.exe` enforced containment directly via **`netsh`** rather than falling back to host routing rules.

### 3. Before vs. After Containment Summary

| Verification Check | Pre-Attack Baseline | Post-Active Response |
| :--- | :--- | :--- |
| **`nmap -Pn -p 3389 192.168.231.169`** | `3389/tcp open` | **`3389/tcp filtered`** |
| **Windows Firewall Rules** | No block rule for `.128` | `WAZUH ACTIVE RESPONSE BLOCKED IP` (`Inbound` & `Outbound`, `Block`, `Enabled: True`) |
| **`active-responses.log`** | No entries | `Method=netsh Action=success` → `Action=unblock` after 300s |

![Active Response Firewall Rules and Blocked Port Verification](./screenshots/03-active-response-block.png)

---

## 8. Engineering Notes & Production Recommendations

* **Threshold-Based Triggering in Production:** Wazuh 5.0's `Active Response monitor` evaluates individual documents (`Per document` semantics), meaning a single `4625` event triggers the response in this lab configuration. In production environments, containment should be coupled to a **correlated brute-force rule** (e.g., ≥ 5 failed logons from the same `source.ip` within 60–120 seconds) with **Action Throttling** and an internal admin IP allowlist to prevent locking out legitimate users who mistype passwords.
* **Dynamic Endpoint Targeting:** While `defined-agent` (`002`) is appropriate for a single-victim lab, production deployments should use **`local`** targeting so the block executes dynamically on whichever endpoint generated the alert.
* **Firewall Dependency on Same-Subnet Traffic:** If Windows Firewall is disabled on the active network profile, `block-ip.exe` falls back to adding a loopback `route` entry. On a directly connected LAN subnet, routing table overrides fail to drop peer traffic delivered via Layer-2 **ARP**. Ensuring Windows Firewall remains enforced across all profiles is mandatory for reliable local containment.
* **Telemetry Noise Reduction:** During investigation, baseline Sysmon registry auditing generated over 2,500 `Low`-severity registry modification events (`Windows registry key or value modified`) on the endpoint. Tuning Sysmon exclusion rules for noisy `\Services\` paths significantly improves SOC triage efficiency.

---

## 9. Post-Scenario Cleanup

```powershell
# Remove firewall rule manually if still within the 300s stateful window
netsh advfirewall firewall delete rule name="WAZUH ACTIVE RESPONSE BLOCKED IP"

# Delete temporary test account
net user victimuser /delete
```
