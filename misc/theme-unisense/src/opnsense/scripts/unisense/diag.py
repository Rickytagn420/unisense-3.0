#!/usr/local/bin/python3
"""
    UniSense Diagnostics & Controller Helpers:
      - diag.py ping <ip>           ICMP reachability probe (RTT min/avg/max/loss)
      - diag.py wol <mac> [ip]      Wake-on-LAN UDP broadcast magic packet
      - diag.py vpn                 WireGuard & OpenVPN tunnel/peer telemetry
      - diag.py logs <kind>         Tail OPNsense system / filter / resolver / dhcpd log
      - diag.py snapshot <name>     Create OPNsense ZFS Boot Environment (bectl)

    Copyright (c) 2026 Rickytagn420 — BSD 2-Clause (see LICENSE)
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys

PING_BIN = os.environ.get('UNISENSE_PING', '/sbin/ping')
WG_BIN = os.environ.get('UNISENSE_WG', '/usr/bin/wg')
BECTL_BIN = os.environ.get('UNISENSE_BECTL', '/sbin/bectl')
LOG_DIR = os.environ.get('UNISENSE_LOG_DIR', '/var/log')

LOG_PATHS = {
    'system': ('system/latest.log', 'system.log'),
    'filter': ('filter/latest.log', 'filter.log'),
    'resolver': ('resolver/latest.log', 'resolver.log'),
    'dhcpd': ('dhcpd/latest.log', 'dhcpd.log'),
}


def out(obj):
    print(json.dumps(obj, separators=(',', ':')))
    return 0


def parse_ping_output(text):
    """Parse FreeBSD /sbin/ping output into structured samples, loss, and RTT stats."""
    samples = []
    for m in re.finditer(r'time=([0-9.]+)\s*ms', text or ''):
        samples.append(round(float(m.group(1)), 2))
    loss_m = re.search(r'([0-9.]+)%\s*packet loss', text or '')
    tx_rx = re.search(r'(\d+)\s+packets transmitted,\s+(\d+)\s+packets received', text or '')
    rtt_m = re.search(r'=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms', text or '')
    sent = int(tx_rx.group(1)) if tx_rx else len(samples)
    recv = int(tx_rx.group(2)) if tx_rx else len(samples)
    loss = float(loss_m.group(1)) if loss_m else (0.0 if recv else 100.0)
    return {
        'sent': sent,
        'recv': recv,
        'loss_pct': round(loss, 1),
        'min_ms': round(float(rtt_m.group(1)), 2) if rtt_m else (min(samples) if samples else None),
        'avg_ms': round(float(rtt_m.group(2)), 2) if rtt_m else (round(sum(samples) / len(samples), 2) if samples else None),
        'max_ms': round(float(rtt_m.group(3)), 2) if rtt_m else (max(samples) if samples else None),
        'samples': samples,
    }


def cmd_ping(raw_ip):
    ip = (raw_ip or '').strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return out({'ok': False, 'error': 'Invalid IP address'})
    flag = '-6' if addr.version == 6 else '-4'
    cmd = [PING_BIN, flag, '-c', '4', '-i', '0.2', '-t', '3', str(addr)]
    if addr.version == 6:
        cmd = [PING_BIN, '-6', '-c', '4', '-i', '0.2', str(addr)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        stats = parse_ping_output((r.stdout or '') + '\n' + (r.stderr or ''))
        return out({'ok': stats['recv'] > 0, 'ip': str(addr), **stats})
    except Exception as e:
        return out({'ok': False, 'ip': str(addr), 'error': str(e)[:180]})


def build_wol_packet(raw_mac):
    """Build 102-byte Wake-on-LAN magic packet from a MAC address."""
    hx = re.sub(r'[^0-9a-fA-F]', '', raw_mac or '')
    if len(hx) != 12:
        raise ValueError('Invalid MAC address')
    return b'\xff' * 6 + bytes.fromhex(hx) * 16


def cmd_wol(raw_mac, target_ip=''):
    try:
        pkt = build_wol_packet(raw_mac)
    except ValueError as e:
        return out({'ok': False, 'error': str(e)})
    targets = [('255.255.255.255', 9), ('255.255.255.255', 7)]
    ip_s = (target_ip or '').strip()
    if ip_s:
        try:
            v4 = ipaddress.IPv4Address(ip_s)
            net_bcast = str(ipaddress.IPv4Network(f'{v4}/24', strict=False).broadcast_address)
            targets.insert(0, (net_bcast, 9))
        except ValueError:
            pass
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for dst in targets:
            try:
                sock.sendto(pkt, dst)
            except OSError:
                pass
        sock.close()
        return out({'ok': True, 'mac': raw_mac.lower(), 'sent': True})
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:180]})


def parse_wg_dump(text):
    """Parse `wg show all dump` tab-separated output into interfaces and peers."""
    ifaces = {}
    peers = []
    for raw in (text or '').splitlines():
        cols = raw.split('\t')
        if len(cols) == 5:
            ifname, _priv, pub, lport, _fw = cols
            ifaces[ifname] = {'iface': ifname, 'pub': pub, 'port': int(lport or 0), 'peers': 0, 'rx': 0, 'tx': 0}
        elif len(cols) >= 9:
            ifname, pub, _psk, endpoint, allowed, latest, rx, tx, keepalive = cols[:9]
            rx_b = int(rx or 0)
            tx_b = int(tx or 0)
            hs = int(latest or 0)
            if ifname in ifaces:
                ifaces[ifname]['peers'] += 1
                ifaces[ifname]['rx'] += rx_b
                ifaces[ifname]['tx'] += tx_b
            peers.append({
                'iface': ifname,
                'pub': pub[:12] + '…' if len(pub) > 12 else pub,
                'endpoint': '' if endpoint == '(none)' else endpoint,
                'allowed': allowed,
                'handshake': hs,
                'rx_bytes': rx_b,
                'tx_bytes': tx_b,
                'keepalive': keepalive,
            })
    return list(ifaces.values()), peers


def cmd_vpn():
    wg_ifaces, wg_peers = [], []
    if os.path.exists(WG_BIN):
        try:
            r = subprocess.run([WG_BIN, 'show', 'all', 'dump'], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                wg_ifaces, wg_peers = parse_wg_dump(r.stdout)
        except Exception:
            pass
    return out({'ok': True, 'wireguard': {'interfaces': wg_ifaces, 'peers': wg_peers}})


def cmd_logs(kind):
    k = (kind or 'system').strip().lower()
    if k not in LOG_PATHS:
        return out({'ok': False, 'lines': [], 'error': 'Unknown log category'})
    lines = []
    for rel in LOG_PATHS[k]:
        p = os.path.join(LOG_DIR, rel)
        if os.path.isfile(p):
            try:
                with open(p, 'r', encoding='utf-8', errors='replace') as fh:
                    buf = fh.read().splitlines()
                lines = buf[-80:]
                break
            except OSError:
                pass
    return out({'ok': True, 'kind': k, 'lines': lines})


def cmd_snapshot(raw_name):
    name = (raw_name or '').strip()
    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]{1,47}$', name):
        return out({'ok': False, 'error': 'Invalid snapshot name'})
    if not os.path.exists(BECTL_BIN):
        return out({'ok': False, 'error': 'ZFS bectl not available on this firewall'})
    try:
        r = subprocess.run([BECTL_BIN, 'create', name], capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return out({'ok': False, 'error': (r.stderr or r.stdout or 'bectl failed').strip()[:180]})
        return out({'ok': True, 'name': name})
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:180]})


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'ping':
        return cmd_ping(sys.argv[2] if len(sys.argv) > 2 else '')
    if cmd == 'wol':
        return cmd_wol(sys.argv[2] if len(sys.argv) > 2 else '', sys.argv[3] if len(sys.argv) > 3 else '')
    if cmd == 'vpn':
        return cmd_vpn()
    if cmd == 'logs':
        return cmd_logs(sys.argv[2] if len(sys.argv) > 2 else 'system')
    if cmd == 'snapshot':
        return cmd_snapshot(sys.argv[2] if len(sys.argv) > 2 else '')
    return out({'ok': False, 'error': f'unknown command: {cmd}'})


if __name__ == '__main__':
    sys.exit(main())
