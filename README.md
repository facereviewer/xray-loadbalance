# xray-loadbalance

A small Python script that combines multiple Xray-core nodes (share-links and/or raw
outbound JSON) into a single, ready-to-import Xray config that load-balances traffic
across all of them. Works with any Xray desktop client that supports importing a full
JSON config (v2rayN, NekoBox/NekoRay, etc.).

## Features

- Accepts `vmess://`, `vless://`, `trojan://`, and `ss://` share-links
- Also accepts raw Xray outbound JSON objects — mix and match freely
- Combines everything into one load-balanced group (`balancers` + routing rule)
- Choice of balancing strategy: `random`, `roundRobin`, `leastPing`, `leastLoad`
- Custom health-check probe URL for `leastPing` / `leastLoad`
- Configurable local SOCKS/HTTP inbound ports
- Zero dependencies — pure Python 3 standard library

## Requirements

- Python 3.7+
- No external packages required

## Installation

```bash
git clone https://github.com/<your-username>/xray-loadbalance.git
cd xray-loadbalance
```

No `pip install` needed — just run it with `python3`.

## Usage

```bash
python3 xray_loadbalance.py --input nodes.txt --output loadbalance.json --strategy leastPing --probe-url https://cp.cloudflare.com/generate_204
```

### CLI options

| Flag | Default | Description |
|---|---|---|
| `--input`, `-i` | *(required)* | Path to a `.txt` or `.json` input file (see below) |
| `--output`, `-o` | `loadbalance.json` | Path to write the generated config |
| `--strategy` | `random` | `random`, `roundRobin`, `leastPing`, or `leastLoad` |
| `--probe-url` | `https://www.gstatic.com/generate_204` | Health-check URL used by `leastPing` / `leastLoad` |
| `--socks-port` | `10808` | Local SOCKS inbound port |
| `--http-port` | `10809` | Local HTTP inbound port |

## Input formats

**`.txt`** — one share-link per line. Blank lines and lines starting with `#` are ignored:

```
# my nodes
vmess://eyJ2IjoiMiIsInBzIjoiVGVzdCIsImFkZCI6ImV4YW1wbGUuY29tIiwuLi59
vless://uuid@example.com:443?type=ws&security=tls&sni=example.com#My-VLESS
trojan://password@example.com:443?sni=example.com#My-Trojan
ss://YWVzLTI1Ni1nY206bXlwYXNzd29yZA==@example.com:8388#My-SS
```

**`.json`** — an array whose entries are either share-link strings, raw outbound
objects, or a mix of both:

```json
[
  "vless://uuid@example.com:443?type=ws&security=tls&sni=example.com#My-VLESS",
  {
    "protocol": "vless",
    "settings": {
      "vnext": [{ "address": "raw.example.com", "port": 443, "users": [{ "id": "uuid", "encryption": "none" }] }]
    },
    "streamSettings": { "network": "tcp", "security": "none" }
  }
]
```

## Output

The generated JSON is a complete Xray client config:

- `inbounds`: local SOCKS (`10808`) and HTTP (`10809`) proxies
- `outbounds`: every parsed node, plus `direct` and `block`
- `routing.balancers`: one balancer covering all nodes, using the chosen strategy
- `routing.rules`: sends all inbound traffic through that balancer
- `observatory` / `burstObservatory`: added automatically for `leastPing` / `leastLoad`,
  using `--probe-url` for health checks

Import the resulting file directly into your Xray desktop client as a custom/full config.

## License

MIT — feel free to use, modify, and share.
