# portscan-ids

[![CI](https://github.com/shmerwin/portscan-ids-python/actions/workflows/ci.yml/badge.svg)](https://github.com/shmerwin/portscan-ids-python/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A small network security learning project in Python with two tools:

- **`portscan-ids scan`**: an asynchronous **TCP connect port scanner** with banner-based service detection and table/JSON output
- **`portscan-ids monitor`**: a lightweight **intrusion detection system (IDS)** that detects SYN port scans per source IP and sends alerts by e-mail and/or webhook

The scanner and the IDS are built to be used together: scan your own machine in one terminal and watch the IDS raise an alert in another.

> [!WARNING]
> **Only scan systems you own or are explicitly authorized to test.** Depending on the jurisdiction, unauthorized port scanning can be illegal, and it violates the terms of most networks and providers. The scanner deliberately does a plain, easily logged TCP connect scan. It has no stealth or evasion features.

## Features

**Scanner**
- Concurrent TCP connect scan with `asyncio` and a configurable connection limit
- Port specs such as `22,80,443,8000-8100`, per-port timeout
- Port states `open` / `closed` / `filtered`
- Passive banner grabbing (SSH, FTP, SMTP, POP3, IMAP, VNC, ...) plus one `HEAD` request on common HTTP ports; service name from banner or well-known port
- Banners are sanitized before printing (no terminal escape sequences from remote hosts)
- Output as a table or JSON, optionally written to a file

**IDS**
- Sliding-window detection: alert when one source sends SYNs to ≥ *N* distinct ports within *T* seconds
- Counts only connection attempts (SYN without ACK), IPv4 and IPv6
- Per-source alert cooldown, bounded memory (idle sources are evicted)
- Alert channels: log, e-mail (STARTTLS / TLS) and JSON webhook (Slack/Mattermost compatible `text` field)
- Alerts are delivered on a background thread, so a slow mail server never blocks packet capture
- Configured via environment variables or a `.env` file. Credentials never live in the code
- `--test-alert` to verify the alert channels without scanning anything

**Engineering**
- `src/` package layout with `pyproject.toml`, console script `portscan-ids`
- Type hints throughout (`mypy --strict`), Ruff lint and format
- About 80 pytest tests; sockets, SMTP, HTTP and packets are mocked
- GitHub Actions CI on Python 3.11 to 3.13, plus a Docker job with an end-to-end IDS test
- Docker image that runs unprivileged by default. The IDS gets exactly one extra capability (`NET_RAW`)

## Quick start

```bash
git clone https://github.com/shmerwin/portscan-ids-python.git
cd portscan-ids-python
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
portscan-ids --help
```

Try both tools against your own machine (Linux/macOS):

```bash
# terminal 1: watch loopback, alert after 10 distinct ports in 10 s
sudo .venv/bin/portscan-ids monitor --iface lo

# terminal 2: scan yourself
portscan-ids scan 127.0.0.1 --ports 1-1024
```

## Usage

### Scanner

```text
portscan-ids scan TARGET [-p SPEC] [-t TIMEOUT] [-c CONCURRENCY] [--no-banner]
                         [-f {table,json}] [-a] [-o FILE]
```

| Option | Default | Meaning |
|---|---|---|
| `-p, --ports` | `1-1024` | ports, e.g. `22,80,8000-8100` |
| `-t, --timeout` | `1.0` | connect timeout per port (seconds) |
| `-c, --concurrency` | `200` | parallel connections (1 to 1000) |
| `--no-banner` | off | don't read banners from open ports |
| `-f, --format` | `table` | `table` or `json` |
| `-a, --all` | off | also list closed and filtered ports |
| `-o, --output` | stdout | write the report to a file |

Results go to **stdout** and log messages to **stderr**, so the output can be piped (`-q` hides info logs):

```text
$ portscan-ids scan 127.0.0.1 -p 2222,8080
Scan report for 127.0.0.1 (127.0.0.1)

PORT      STATE     SERVICE       BANNER
2222/tcp  open      ssh           SSH-2.0-OpenSSH_9.6
8080/tcp  open      http          HTTP/1.0 200 OK

2 ports scanned in 2.53s: 2 open, 0 closed, 0 filtered
```

```console
$ portscan-ids -q scan localhost -p 2222,8080 -f json
{
  "target": "localhost",
  "address": "127.0.0.1",
  "started_at": "2026-11-30T22:13:31.550323+00:00",
  "duration_seconds": 2.35,
  "summary": { "scanned": 2, "open": 2, "closed": 0, "filtered": 0 },
  "results": [
    { "port": 2222, "protocol": "tcp", "state": "open", "service": "ssh", "banner": "SSH-2.0-OpenSSH_9.6" },
    { "port": 8080, "protocol": "tcp", "state": "open", "service": "http", "banner": "HTTP/1.0 200 OK" }
  ]
}
```

(JSON shortened for readability. The real output is indented.)

### IDS

```text
portscan-ids monitor [--env-file FILE] [-i IFACE] [-w WINDOW] [-n THRESHOLD]
                     [--cooldown SECONDS] [--test-alert]
```

Packet capture needs **root** or, on Linux, the capability **`CAP_NET_RAW`**:

```bash
cp .env.example .env          # configure thresholds and alert channels
sudo .venv/bin/portscan-ids monitor --iface eth0
sudo .venv/bin/portscan-ids monitor --test-alert   # check e-mail / webhook settings
```

Example alert (from the CI end-to-end test):

```text
WARNING  portscan_ids.alerts: ALERT Possible port scan from 127.0.0.1: SYN packets to 10 distinct ports within 10s
```

Webhook payload:

```json
{
  "event": "portscan_detected",
  "source_ip": "192.0.2.1",
  "port_count": 3,
  "ports": [22, 80, 443],
  "targets": ["192.0.2.10"],
  "window_seconds": 10.0,
  "first_seen": "2026-11-30T22:04:20.073348+00:00",
  "last_seen": "2026-11-30T22:04:21.073348+00:00",
  "text": "Possible port scan from 192.0.2.1: SYN packets to 3 distinct ports within 10s"
}
```

### Configuration

Settings are read from environment variables, optionally loaded from `.env` in the working directory or `--env-file`. Precedence: **command line option > environment variable > `.env` file > default**. [`.env.example`](.env.example) documents every variable.

| Variable | Default | Meaning |
|---|---|---|
| `PSIDS_WINDOW_SECONDS` | `10` | sliding time window |
| `PSIDS_PORT_THRESHOLD` | `10` | distinct ports per source that trigger an alert |
| `PSIDS_COOLDOWN_SECONDS` | `300` | minimum time between alerts for the same source |
| `PSIDS_INTERFACE` | system default | interface to capture on |
| `PSIDS_BPF_FILTER` | `tcp` | kernel-level capture filter |
| `PSIDS_PROMISCUOUS` | `false` | also capture traffic not addressed to this host |
| `PSIDS_SMTP_HOST` | – | enables e-mail alerts |
| `PSIDS_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` or `none` |
| `PSIDS_SMTP_PORT` | `587` / `465` | depends on security mode |
| `PSIDS_SMTP_USERNAME`, `PSIDS_SMTP_PASSWORD` | – | use an app password |
| `PSIDS_SMTP_SENDER`, `PSIDS_SMTP_RECIPIENTS` | – | recipients comma-separated |
| `PSIDS_WEBHOOK_URL` | – | enables webhook alerts (http/https only) |

`.env` is listed in `.gitignore`. Never commit real credentials.

### Docker

```bash
docker build -t portscan-ids .

# scanner: no privileges needed, runs as the unprivileged "app" user
docker run --rm portscan-ids scan 192.0.2.10 --ports 1-1024   # a host you are authorized to scan

# IDS on the host network (Linux hosts)
docker run --rm --network host \
  --user 0 --cap-drop ALL --cap-add NET_RAW \
  --env-file .env \
  portscan-ids monitor --iface eth0

# or
docker compose up --build
```

Why these flags:

| Flag | Reason |
|---|---|
| `--network host` | the IDS has to see the host's interfaces, not the container's own bridge network. On Docker Desktop (Windows/macOS) "host" is the internal VM, so use a Linux host |
| `--user 0` | raw sockets need a capability, and Linux clears capabilities for non-root processes |
| `--cap-drop ALL --cap-add NET_RAW` | root inside the container, but with exactly one capability: opening raw sockets |
| `--cap-add NET_ADMIN` | only needed with `PSIDS_PROMISCUOUS=true` |

[`scripts/docker-smoke-test.sh`](scripts/docker-smoke-test.sh) runs the IDS in a container that only has a loopback interface (`--network none`), scans that loopback from inside the container and checks that an alert is logged. CI runs this on every pull request.

## Architecture

```mermaid
flowchart LR
    subgraph scan["portscan-ids scan"]
        CLI1[cli.py] --> S[scanner.py<br/>asyncio connect scan<br/>banner + service guess]
        S --> O[output.py<br/>table / JSON]
    end
    subgraph monitor["portscan-ids monitor"]
        CFG[config.py<br/>env / .env] --> M
        NIC((network<br/>interface)) -->|scapy sniff| M[monitor.py<br/>packet → SynEvent]
        M --> D[detector.py<br/>sliding window<br/>per source IP]
        D -->|Alert| A[alerts.py<br/>dispatcher thread]
        A --> L[log]
        A --> E[e-mail / SMTP]
        A --> W[webhook / HTTP POST]
    end
```

| Module | Responsibility |
|---|---|
| `cli.py` | argparse subcommands, option validation, exit codes |
| `scanner.py` | port spec parsing, `probe_port` (connect → classify → banner), `scan_host` with a semaphore |
| `output.py` | table and JSON rendering |
| `config.py` | typed, validated settings from `PSIDS_*` variables |
| `detector.py` | detection logic with no scapy dependency, so it is easy to unit-test |
| `monitor.py` | scapy glue: packet → `SynEvent` → detector → dispatcher |
| `alerts.py` | log / e-mail / webhook sinks and a background dispatcher |

### How the detection works

1. scapy captures TCP packets (kernel BPF filter `tcp`)
2. `packet_to_event` keeps only packets with **SYN set and ACK cleared**. These are new connection attempts. A server's SYN-ACK replies and normal traffic are ignored
3. For each source IP the detector stores `{(dst_ip, dst_port): last_seen}` and drops entries older than the window
4. If the number of **distinct destination ports** reaches the threshold, an alert is created, unless that source already alerted within the cooldown
5. The alert is handed to a single worker thread that sends it to every configured channel. A failing channel is logged and doesn't affect the others

A normal client hits a handful of ports, while a scanner hits many different ports in a short time. This catches SYN ("half-open") scans and connect scans like the one from `portscan-ids scan`.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
mypy
pytest
```

Tests don't need root or network access: sockets, `asyncio.open_connection`, SMTP and HTTP are replaced by fakes, and packets are built in memory with scapy. One scanner test talks to a throwaway server on `127.0.0.1`.

## Limitations and ideas

This is a learning project, not a production IDS. Known limitations:

- Slow scans (fewer ports than the threshold per window) and scans spread across many source IPs are not detected
- Every SYN is counted, so a busy server with many clients on many ports may need a higher threshold
- Spoofed source addresses can make the IDS alert on innocent IPs. It reports, it does not block
- On Windows, connections to closed ports on localhost are retried by the OS before failing, so they can show up as `filtered`
- Possible next steps: allow-list for trusted sources, horizontal-scan detection (one port, many hosts), Prometheus metrics, rate limiting for webhooks

## Disclaimer

This software is provided for educational purposes and for testing systems you own or are authorized to test. You are responsible for complying with applicable laws and policies. See the license for the warranty disclaimer.

## License

[MIT](LICENSE)
