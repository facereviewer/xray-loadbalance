#!/usr/bin/env python3
"""
xray_loadbalance.py

Combine multiple Xray-core nodes (share-links and/or raw outbound JSON objects)
into a single ready-to-import Xray client config that load-balances traffic
across every node.

Usage:
    python xray_loadbalance.py --input nodes.txt --output loadbalance.json \
        --strategy leastPing --probe-url https://www.gstatic.com/generate_204

Input file formats (auto-detected by extension):
    - .txt   one share-link per line (vmess://, vless://, trojan://, ss://)
             blank lines and lines starting with # are ignored
    - .json  a JSON array whose entries are EITHER
                 * a share-link string, OR
                 * a raw Xray outbound object (already fully formed)
             Both kinds can be mixed in the same array.
"""

import argparse
import base64
import json
import sys
import uuid
from urllib.parse import urlparse, parse_qs, unquote


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def b64_decode(s: str) -> bytes:
    """Base64-decode, tolerating missing padding and url-safe variants."""
    s = s.strip()
    s = s.replace('-', '+').replace('_', '/')
    padding = len(s) % 4
    if padding:
        s += '=' * (4 - padding)
    return base64.b64decode(s)


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def sanitize_tag(text: str) -> str:
    text = (text or '').strip() or 'node'
    cleaned = ''.join(c if c.isalnum() or c in ('-', '_') else '-' for c in text)
    return cleaned[:40]


def build_stream_settings(params: dict, default_network: str = 'tcp') -> dict:
    """Build an Xray streamSettings object from parsed query params (vless/trojan style)."""
    network = params.get('type', [default_network])[0]
    security = params.get('security', ['none'])[0]

    stream = {'network': network, 'security': security}

    sni = params.get('sni', [None])[0]
    fp = params.get('fp', [None])[0]
    alpn = params.get('alpn', [None])[0]

    if security == 'tls':
        tls_settings = {}
        if sni:
            tls_settings['serverName'] = sni
        if fp:
            tls_settings['fingerprint'] = fp
        if alpn:
            tls_settings['alpn'] = alpn.split(',')
        stream['tlsSettings'] = tls_settings

    elif security == 'reality':
        reality_settings = {}
        if sni:
            reality_settings['serverName'] = sni
        if fp:
            reality_settings['fingerprint'] = fp
        pbk = params.get('pbk', [None])[0]
        sid = params.get('sid', [None])[0]
        spx = params.get('spx', [None])[0]
        if pbk:
            reality_settings['publicKey'] = pbk
        if sid is not None:
            reality_settings['shortId'] = sid
        if spx:
            reality_settings['spiderX'] = spx
        stream['realitySettings'] = reality_settings

    if network == 'ws':
        ws = {}
        path = params.get('path', [None])[0]
        host = params.get('host', [None])[0]
        if path:
            ws['path'] = unquote(path)
        if host:
            ws['headers'] = {'Host': host}
        stream['wsSettings'] = ws

    elif network == 'grpc':
        grpc = {}
        service_name = params.get('serviceName', [None])[0]
        if service_name:
            grpc['serviceName'] = unquote(service_name)
        mode = params.get('mode', [None])[0]
        if mode:
            grpc['multiMode'] = (mode == 'multi')
        stream['grpcSettings'] = grpc

    elif network in ('h2', 'http'):
        h2 = {}
        path = params.get('path', [None])[0]
        host = params.get('host', [None])[0]
        if path:
            h2['path'] = unquote(path)
        if host:
            h2['host'] = [host]
        stream['httpSettings'] = h2

    elif network == 'tcp':
        header_type = params.get('headerType', [None])[0]
        if header_type == 'http':
            stream['tcpSettings'] = {'header': {'type': 'http'}}

    return stream


# --------------------------------------------------------------------------
# Per-protocol parsers -> return a full outbound dict
# --------------------------------------------------------------------------

def parse_vmess(link: str, index: int) -> dict:
    payload = link[len('vmess://'):]
    data = json.loads(b64_decode(payload).decode('utf-8', errors='replace'))

    remark = data.get('ps') or f'vmess-{index}'
    network = data.get('net', 'tcp')
    tls = data.get('tls', '')

    stream = {'network': network, 'security': tls if tls else 'none'}

    if tls == 'tls':
        tls_settings = {}
        sni = data.get('sni') or data.get('host')
        if sni:
            tls_settings['serverName'] = sni
        fp = data.get('fp')
        if fp:
            tls_settings['fingerprint'] = fp
        alpn = data.get('alpn')
        if alpn:
            tls_settings['alpn'] = alpn.split(',') if isinstance(alpn, str) else alpn
        stream['tlsSettings'] = tls_settings

    host = data.get('host', '')
    path = data.get('path', '')

    if network == 'ws':
        ws = {}
        if path:
            ws['path'] = path
        if host:
            ws['headers'] = {'Host': host}
        stream['wsSettings'] = ws
    elif network == 'grpc':
        stream['grpcSettings'] = {'serviceName': path}
    elif network in ('h2', 'http'):
        h2 = {}
        if path:
            h2['path'] = path
        if host:
            h2['host'] = [host]
        stream['httpSettings'] = h2
    elif network == 'tcp' and data.get('type') == 'http':
        stream['tcpSettings'] = {'header': {'type': 'http'}}

    return {
        'tag': f'node-{index}-{sanitize_tag(remark)}',
        'protocol': 'vmess',
        'settings': {
            'vnext': [{
                'address': data.get('add', ''),
                'port': safe_int(data.get('port')),
                'users': [{
                    'id': data.get('id', str(uuid.uuid4())),
                    'alterId': safe_int(data.get('aid', 0)),
                    'security': data.get('scy', 'auto'),
                }],
            }]
        },
        'streamSettings': stream,
    }


def parse_vless(link: str, index: int) -> dict:
    parsed = urlparse(link)
    params = parse_qs(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f'vless-{index}'

    stream = build_stream_settings(params)

    flow = params.get('flow', [None])[0]
    user = {'id': parsed.username, 'encryption': params.get('encryption', ['none'])[0]}
    if flow:
        user['flow'] = flow

    return {
        'tag': f'node-{index}-{sanitize_tag(remark)}',
        'protocol': 'vless',
        'settings': {
            'vnext': [{'address': parsed.hostname, 'port': parsed.port, 'users': [user]}]
        },
        'streamSettings': stream,
    }


def parse_trojan(link: str, index: int) -> dict:
    parsed = urlparse(link)
    params = parse_qs(parsed.query)
    remark = unquote(parsed.fragment) if parsed.fragment else f'trojan-{index}'

    if 'security' not in params:
        params['security'] = ['tls']  # trojan defaults to TLS
    stream = build_stream_settings(params)

    return {
        'tag': f'node-{index}-{sanitize_tag(remark)}',
        'protocol': 'trojan',
        'settings': {
            'servers': [{'address': parsed.hostname, 'port': parsed.port, 'password': parsed.username}]
        },
        'streamSettings': stream,
    }


def parse_ss(link: str, index: int) -> dict:
    body = link[len('ss://'):]
    remark = f'ss-{index}'

    if '#' in body:
        body, frag = body.split('#', 1)
        remark = unquote(frag)

    if '@' in body:
        # modern form: ss://base64(method:password)@host:port
        userinfo, hostport = body.split('@', 1)
        try:
            userinfo = b64_decode(userinfo).decode('utf-8', errors='replace')
        except Exception:
            pass  # some generators leave userinfo unencoded
        method, password = userinfo.split(':', 1)
        host, port = (hostport.rsplit(':', 1) if ':' in hostport else (hostport, '8388'))
    else:
        # legacy form: ss://base64(method:password@host:port)
        decoded = b64_decode(body).decode('utf-8', errors='replace')
        userinfo, hostport = decoded.split('@', 1)
        method, password = userinfo.split(':', 1)
        host, port = hostport.rsplit(':', 1)

    return {
        'tag': f'node-{index}-{sanitize_tag(remark)}',
        'protocol': 'shadowsocks',
        'settings': {
            'servers': [{'address': host, 'port': safe_int(port, 8388), 'method': method, 'password': password}]
        },
        'streamSettings': {'network': 'tcp'},
    }


PARSERS = {
    'vmess://': parse_vmess,
    'vless://': parse_vless,
    'trojan://': parse_trojan,
    'ss://': parse_ss,
}


def parse_link(link: str, index: int) -> dict:
    for prefix, fn in PARSERS.items():
        if link.startswith(prefix):
            return fn(link, index)
    raise ValueError(f'Unrecognized share-link scheme: {link[:20]}...')


# --------------------------------------------------------------------------
# Input loading
# --------------------------------------------------------------------------

def load_nodes(path: str) -> list:
    """Return a list of raw Xray outbound dicts, tagged and ready to use."""
    with open(path, 'r', encoding='utf-8') as f:
        raw = f.read()

    if path.lower().endswith('.json'):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError('JSON input must be an array of links and/or outbound objects.')
        entries = data
    else:
        entries = [
            line.strip() for line in raw.splitlines()
            if line.strip() and not line.strip().startswith('#')
        ]

    outbounds = []
    for i, entry in enumerate(entries):
        if isinstance(entry, str):
            outbounds.append(parse_link(entry, i))
        elif isinstance(entry, dict):
            entry = dict(entry)  # don't mutate caller's data
            existing_tag = entry.get('tag') or f'raw-{i}'
            entry['tag'] = f'node-{i}-{sanitize_tag(existing_tag)}'
            outbounds.append(entry)
        else:
            raise ValueError(f'Unsupported entry type at index {i}: {type(entry)}')

    if not outbounds:
        raise ValueError('No nodes found in input file.')

    return outbounds


# --------------------------------------------------------------------------
# Config assembly
# --------------------------------------------------------------------------

def build_config(outbounds: list, strategy: str, probe_url: str,
                  socks_port: int, http_port: int) -> dict:
    balancer = {
        'tag': 'lb-all-nodes',
        'selector': ['node-'],  # prefix-matches every generated node tag
        'strategy': {'type': strategy},
    }

    config = {
        'log': {'loglevel': 'warning'},
        'inbounds': [
            {
                'tag': 'socks-in',
                'port': socks_port,
                'listen': '127.0.0.1',
                'protocol': 'socks',
                'settings': {'udp': True},
                'sniffing': {'enabled': True, 'destOverride': ['http', 'tls']},
            },
            {
                'tag': 'http-in',
                'port': http_port,
                'listen': '127.0.0.1',
                'protocol': 'http',
                'sniffing': {'enabled': True, 'destOverride': ['http', 'tls']},
            },
        ],
        'outbounds': outbounds + [
            {'tag': 'direct', 'protocol': 'freedom'},
            {'tag': 'block', 'protocol': 'blackhole'},
        ],
        'routing': {
            'domainStrategy': 'AsIs',
            'balancers': [balancer],
            'rules': [
                {
                    'type': 'field',
                    'inboundTag': ['socks-in', 'http-in'],
                    'balancerTag': 'lb-all-nodes',
                },
            ],
        },
    }

    if strategy == 'leastPing':
        config['observatory'] = {
            'subjectSelector': ['node-'],
            'probeURL': probe_url,
            'probeInterval': '30s',
        }
    elif strategy == 'leastLoad':
        config['burstObservatory'] = {
            'subjectSelector': ['node-'],
            'pingConfig': {
                'destination': probe_url,
                'interval': '30s',
                'sampling': 3,
                'timeout': '5s',
            },
        }

    return config


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description='Combine Xray nodes (share-links and/or raw outbound JSON) into a '
                    'single load-balanced config importable into Xray desktop clients.'
    )
    parser.add_argument('--input', '-i', required=True,
                        help='Path to a .txt (one share-link per line) or .json '
                             '(array of links and/or raw outbound objects) file.')
    parser.add_argument('--output', '-o', default='loadbalance.json',
                        help='Output config path (default: loadbalance.json)')
    parser.add_argument('--strategy', choices=['random', 'roundRobin', 'leastPing', 'leastLoad'],
                        default='random', help='Load-balancing strategy (default: random)')
    parser.add_argument('--probe-url', default='https://www.gstatic.com/generate_204',
                        help='URL used for health-check probing when strategy is '
                             'leastPing or leastLoad (default: https://www.gstatic.com/generate_204)')
    parser.add_argument('--socks-port', type=int, default=10808,
                        help='Local SOCKS inbound port (default: 10808)')
    parser.add_argument('--http-port', type=int, default=10809,
                        help='Local HTTP inbound port (default: 10809)')

    args = parser.parse_args()

    try:
        outbounds = load_nodes(args.input)
    except Exception as e:
        print(f'Error loading input: {e}', file=sys.stderr)
        sys.exit(1)

    config = build_config(
        outbounds=outbounds,
        strategy=args.strategy,
        probe_url=args.probe_url,
        socks_port=args.socks_port,
        http_port=args.http_port,
    )

    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(config, f, indent=2, ensure_ascii=False)

    print(f'Combined {len(outbounds)} node(s) into "{args.output}" using "{args.strategy}" strategy.')
    for ob in outbounds:
        print(f'   - {ob["tag"]}  ({ob.get("protocol", "?")})')


if __name__ == '__main__':
    main()
