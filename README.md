# SentinelLog Mini

**SentinelLog Mini** is a lightweight, zero-dependency defensive cybersecurity command-line tool for analyzing authentication logs, auditing access patterns, and detecting credential-based attacks in real time.

Built exclusively with Python 3 and the Python standard library, SentinelLog Mini runs anywhere—including constrained environments like **Android Termux**, embedded servers, bastion hosts, and enterprise CI/CD pipelines.

---

## Table of Contents

- [Core Capabilities](#core-capabilities)
- [Requirements & Installation](#requirements--installation)
- [Supported Log Formats](#supported-log-formats)
- [Usage & Command Reference](#usage--command-reference)
- [Detection Engines & Thresholds](#detection-engines--thresholds)
- [Sample Log Files](#sample-log-files)
- [Running Unit Tests](#running-unit-tests)
- [Detection Limitations](#detection-limitations)
- [Defensive & Ethical Use Statement](#defensive--ethical-use-statement)

---

## Core Capabilities

- **Zero External Dependencies**: Operates entirely using the Python standard library (`argparse`, `dataclasses`, `ipaddress`, `datetime`, `json`, `re`, `collections`).
- **Defensive Anomaly Detection**:
  - **Account Brute-Force & Credential Stuffing**: Detects repeated authentication failures targeting individual accounts, distinguishing between single-origin brute force and distributed multi-IP attacks.
  - **Source IP Brute-Force**: Identifies malicious source IPs generating excessive authentication failures.
  - **Compromise Risk Escalation**: Flags critical threats when an IP with multiple consecutive failed attempts subsequently logs in successfully.
  - **Password Spraying**: Detects horizontal probing where an attacker attempts credentials across multiple distinct usernames from a single source IP to evade per-account lockouts.
  - **Authentication Bursts**: Detects rapid surges of authentication attempts within configurable sliding time windows (e.g. automated bot sweeps).
- **Dual Reporting Modes**:
  - **Terminal Summary**: High-visibility summary with risk severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), metrics breakdown, and actionable defensive mitigations.
  - **Structured JSON**: Machine-readable output for SIEM pipelines, log forwarders, or automated alert triage.
- **Robust Parsing & Diagnostics**: Tolerates malformed, corrupted, or mixed-format lines and provides line-by-line syntax error diagnostics without crashing.

---

## Requirements & Installation

### Requirements
- Python 3.8+ (tested on Python 3.14 on Linux / Android Termux)
- No third-party packages or `pip install` required.

### Setup on Android (Termux)

```bash
# Ensure Python is installed
pkg install -y python

# Verify installation
python3 --version

# Run directly
python3 sentinellog_mini.py --help
# Or use the executable launcher
./sentinellog_mini.py --help
```

### Setup on Linux / macOS / Windows

```bash
# Clone or navigate into the repository
cd sentinel-test

# Run via Python module or script
python3 sentinellog_mini.py --help
python3 -m sentinellog --help
```

---

## Supported Log Formats

SentinelLog Mini automatically recognizes three primary log formats:

### 1. Standard Key-Value Format (`CEF-lite` / Standard Auth)
```text
2026-10-11T08:00:10Z [SUCCESS] user=alice ip=192.0.2.15 service=sshd method=publickey
2026-10-11T08:00:15Z [FAILURE] user=root ip=192.0.2.100 service=sshd reason="incorrect password"
```

### 2. Linux Syslog (`auth.log` / `secure`)
```text
Oct 11 08:01:05 bastion sshd[1041]: Accepted publickey for alice from 192.0.2.15 port 49152 ssh2
Oct 11 08:03:00 bastion sshd[1043]: Failed password for root from 198.51.100.99 port 51100 ssh2
Oct 11 08:04:00 bastion sshd[1049]: Failed password for invalid user admin from 203.0.113.88 port 52001 ssh2
```

### 3. JSON Lines Format (`.jsonl`)
```json
{"timestamp": "2026-10-11T12:00:01Z", "status": "SUCCESS", "user": "alice", "ip": "192.0.2.10", "service": "web-portal"}
{"timestamp": "2026-10-11T12:00:05Z", "status": "FAILURE", "user": "admin", "ip": "198.51.100.50", "service": "web-portal"}
```

---

## Usage & Command Reference

### Basic Usage

```bash
# Analyze a sample log file
python3 sentinellog_mini.py samples/auth_sample_combined.log

# Pipe logs via stdin
cat /var/log/auth.log | python3 sentinellog_mini.py -
```

### Command-Line Arguments

| Flag | Type | Default | Description |
|---|---|---|---|
| `LOGFILE` | Positional | *(required)* | Path to log file to analyze, or `-` for stdin. |
| `--fail-user-threshold` | Integer | `5` | Failed attempts targeting a user to trigger alert. |
| `--fail-ip-threshold` | Integer | `5` | Failed attempts from a single IP to trigger alert. |
| `--burst-threshold` | Integer | `10` | Total attempts in sliding window to trigger burst alert. |
| `--burst-window` | Seconds | `60` | Duration of the sliding burst window in seconds. |
| `--spray-threshold` | Integer | `3` | Distinct accounts targeted by an IP to flag password spray. |
| `--json` | Flag | `False` | Output full analysis report in JSON to stdout. |
| `--json-out FILE` | Path | `None` | Save analysis report in JSON format to specified path. |
| `--no-color` | Flag | `False` | Disable ANSI color codes in terminal report. |
| `--default-year` | Year | Current | Default year to assign to syslog dates lacking years. |
| `--exit-zero` | Flag | `False` | Always exit with code 0 (even if threats detected). |
| `--version`, `-v` | Flag | - | Show tool version and exit. |

### Exit Codes
- `0`: Execution completed successfully; clean log (no alerts) or `--exit-zero` specified.
- `1`: Security alerts / anomalies detected, or file read error.
- `2`: Command-line syntax or invalid threshold arguments.

### Example Commands

#### 1. Analyze with Custom Thresholds
```bash
python3 sentinellog_mini.py samples/auth_burst.log \
  --fail-ip-threshold 3 \
  --burst-threshold 5 \
  --burst-window 30
```

#### 2. Generate JSON Report for Automation
```bash
python3 sentinellog_mini.py samples/auth_sample_combined.log \
  --json-out report.json \
  --exit-zero
```

#### 3. Parse and Stream via Unix Pipelines
```bash
grep "sshd" /var/log/auth.log | python3 sentinellog_mini.py - --json
```

---

## Detection Engines & Thresholds

SentinelLog Mini processes events chronologically and correlates indicators across four defensive engines:

```
                  ┌──────────────────────────────┐
                  │    Raw Authentication Log    │
                  └──────────────┬───────────────┘
                                 │
                   [ Multi-Format LogParser ]
                                 │
                                 ▼
                     Chronological Event Stream
                                 │
     ┌───────────────────────────┼───────────────────────────┐
     ▼                           ▼                           ▼
[ User Brute Force ]     [ IP Brute Force ]         [ Burst & Spray ]
 - Target Account         - Single IP Failures       - Sliding Windows
 - Distributed Attacks    - Post-Failure Success     - Multi-Account
     │                           │                           │
     └───────────────────────────┼───────────────────────────┘
                                 │
                                 ▼
                    [ Correlated Security Alerts ]
                                 │
                 ┌───────────────┴───────────────┐
                 ▼                               ▼
       ANSI Terminal Report                 JSON Export
```

1. **User Brute-Force Detector**:
   - Groups failures by username.
   - Flags accounts exceeding `--fail-user-threshold`.
   - Distinguishes between localized attacks and distributed attacks (attempts spanning multiple IP addresses).
   - Escalates privileged account targets (`root`, `admin`, `sysadmin`, etc.) to higher severity.

2. **IP Brute-Force Detector**:
   - Groups failures by source IP.
   - Flags IPs exceeding `--fail-ip-threshold`.
   - **Post-Failure Compromise Escalation**: If an IP incurs repeated failures and subsequently scores a successful login, the incident is flagged as `CRITICAL` with urgent incident response recommendations.

3. **Password Spray Detector**:
   - Analyzes distinct user targets probed by each IP.
   - Flags source IPs attempting credentials against `>= --spray-threshold` unique accounts.

4. **Authentication Burst Detector**:
   - Employs a sliding two-pointer window over sorted event timestamps.
   - Identifies intervals where `>= --burst-threshold` attempts occur within `--burst-window` seconds.
   - Merges contiguous burst windows to prevent alert duplication.
   - Calculates real-time attempt rates (req/sec) and failure ratios.

---

## Sample Log Files

The `samples/` directory provides realistic, entirely fictional log scenarios using RFC 5737 reserved documentation IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`):

- **`samples/auth_normal.log`**: Normal baseline traffic with authorized public key logins and isolated benign typos.
- **`samples/auth_bruteforce_ip.log`**: Focused brute-force dictionary attack originating from a single IP.
- **`samples/auth_user_targeted.log`**: Distributed credential stuffing attack targeting `deployer` across 5 distinct IP addresses.
- **`samples/auth_burst.log`**: Rapid automated attack delivering 13 login attempts in 5 seconds.
- **`samples/auth_malformed.log`**: Corrupted lines, invalid IP addresses, and syntax errors to verify parser error handling.
- **`samples/auth_events.jsonl`**: Structured JSON Lines log stream demonstrating JSON ingestion.
- **`samples/auth_sample_combined.log`**: Multi-threat enterprise scenario in standard Linux Syslog (`auth.log`) format.

---

## Running Unit Tests

SentinelLog Mini features a comprehensive unit test suite with 100% standard library `unittest` coverage testing:
- Normal logins
- Repeated failure boundaries (e.g. 4 attempts vs 5 attempts)
- Compromise escalation logic
- Malformed and corrupted lines
- Empty files and whitespace-only inputs
- CLI options, exit codes, stdin streaming, and JSON serialization

Run the tests with:

```bash
python3 -m unittest discover -v tests
```

---

## Detection Limitations

As a defensive tool, users should be aware of the following detection boundaries:

1. **NAT and Proxy Aggregation**:
   - Multiple legitimate users behind a corporate NAT or carrier-grade NAT will share an external IPv4 address. Legitimate password mistakes by multiple users behind a shared NAT may aggregate into an apparent IP brute-force anomaly.
2. **Low-and-Slow Attacks ("Drip" Spraying)**:
   - Sophisticated attackers distributing attempts across days or weeks may fall below short sliding windows. For long-term drip detection, run SentinelLog Mini over aggregated monthly logs with extended thresholds.
3. **Log Clock Skew & Ingestion Delay**:
   - In distributed server fleets lacking NTP synchronization, timestamps from different hosts may arrive out of chronological order. SentinelLog Mini automatically sorts parsed events by timestamp to mitigate this.
4. **Log Tampering & Incomplete Data**:
   - If an adversary acquires root access and deletes or alters log files prior to analysis, log-based tools cannot reconstruct missing data. Centralized log shipping (e.g., remote syslog) is strongly advised.

---

## Defensive & Ethical Use Statement

**SentinelLog Mini is developed strictly for defensive cybersecurity, authorized system administration, security auditing, and educational research.**

- **Defensive Design Guarantee**:
  - SentinelLog Mini performs only local analysis of user-provided log files.
  - It **never** connects to external networks or servers.
  - It **never** scans or probes IP addresses.
  - It **never** extracts or stores user passwords or credentials.
  - It **never** executes commands or scripts contained in log text.
- **Authorized Use Only**:
  - Users are strictly prohibited from analyzing log data belonging to third parties without explicit, written authorization.
  - Ensure all log analysis complies with applicable privacy laws and organizational data governance policies.
