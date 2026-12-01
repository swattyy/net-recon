# net-recon

[![CI](https://github.com/swattyy/net-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/swattyy/net-recon/actions/workflows/ci.yml)

**Network Reconnaissance Scanner** -- a Python CLI tool for host discovery and port scanning on local networks.

Built for lab environments and educational use.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey?style=flat)

---

## Features

- ICMP-based host discovery across subnets or single IPs
- Port scanning against 21 common services (FTP, SSH, HTTP, SMB, RDP, etc.)
- Threaded scanning with `concurrent.futures` for speed
- Clean terminal output with `rich` tables
- JSON export for integration with other tools
- Configurable timeout
- Cross-platform (Linux/Windows)

## Installation

```bash
git clone https://github.com/swattyy/net-recon.git
cd net-recon
pip install -r requirements.txt
```

## Usage

```bash
# Scan a single host
python main.py 192.168.1.1

# Scan a /24 subnet
python main.py 192.168.1.0/24

# Custom timeout and JSON export
python main.py 10.0.0.0/24 --timeout 2 --output results.json

# Scan with short flags
python main.py 192.168.1.0/24 -t 0.5 -o scan.json
```

## Sample Output

Illustrative scan of a lab /24 in which two hosts respond (`python main.py 192.168.1.0/24 -o results.json`):

```
                 __
   ____   ___  / /_      ________  _________  ____
  / __ \ / _ \/ __/_____/ ___/ _ \/ ___/ __ \/ __ \
 / / / //  __/ /_/_____/ /  /  __/ /__/ /_/ / / / /
/_/ /_/ \___/\__/     /_/   \___/\___/\____/_/ /_/
                                        v1.0.0

Target:   192.168.1.0/24
Timeout:  1.0s
Started:  2026-12-01 14:18:59

Scanning 254 address(es)...

  Discovering hosts (254/254)...

Found 2 live host(s). Scanning ports...

  Scanning 192.168.1.105...

         192.168.1.1 - Host is UP
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓
┃ Port     ┃ State      ┃ Service         ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━┩
│ 22       │ open       │ SSH             │
│ 53       │ open       │ DNS             │
│ 80       │ open       │ HTTP            │
│ 443      │ open       │ HTTPS           │
└──────────┴────────────┴─────────────────┘

        192.168.1.105 - Host is UP
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓
┃ Port     ┃ State      ┃ Service         ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━┩
│ 22       │ open       │ SSH             │
│ 139      │ open       │ NetBIOS         │
│ 445      │ open       │ SMB             │
│ 3389     │ open       │ RDP             │
└──────────┴────────────┴─────────────────┘

Scan complete: 2 host(s), 8 open port(s)

Results exported to results.json
```

## Running tests

The tests mock all sockets and `ping` calls, so they never touch the network.

```bash
pip install -r requirements.txt pytest ruff
ruff check .   # lint
pytest         # unit tests
```

## Disclaimer

**For authorized testing and educational use only.** Only scan networks you own or have explicit written permission to test. Unauthorized scanning may violate laws and regulations.

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.11+ |
| CLI | argparse |
| Concurrency | concurrent.futures |
| Output | rich |
| Discovery | ICMP ping |
| Scanning | TCP socket connect |

## License

MIT
