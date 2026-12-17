#!/usr/local/bin/python3
"""
    UniSense UI Toolkit (inspired by Crosstalk Solutions UI Toolkit)
    Integrates OPNsense system/IDS/VLAN telemetry with UniFi OS & APs:
      - Network Pulse: Controller, Gateway, WAN/LAN/WLAN/VPN health, CPU/RAM/Uptime, Debug snapshot
      - Wi-Fi Stalker: Client MAC tracking, roam/connect/disconnect history, AP dwell time, 24h presence, webhooks
      - Threat Watch: Unified OPNsense Suricata IDS/IPS + UniFi IPS alerts, top attackers/targets, ignore rules
      - House Arrest: Networks/VLAN & SSID audit matrix, DNS Lockdown rules, per-device quarantine presets & dry-run

    (configd: "unisense networkmap toolkit|toolkitcmd")
    Copyright (c) 2026 Rickytagn420 & Ox1d3x3 — BSD 2-Clause
"""
from collections import Counter
import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import unifi  # noqa: E402

CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', unifi.CONFIG_XML)
DB_DIR = os.environ.get('UNISENSE_DB') or os.environ.get('UNISENSE_DB_DIR') or unifi.DB_DIR
TOOLKIT_STATE = os.path.join(DB_DIR, 'toolkit.json')
TOOLKIT_CMD_STAGE = os.path.join(DB_DIR, 'toolkit_cmd.json')
SURICATA_EVE = os.environ.get('UNISENSE_SURICATA_EVE', '/var/log/suricata/eve.json')

MAX_HISTORY = 500
MAX_ALERTS = 150
ARREST_MODES = ('quarantine', 'internet_only', 'lan_only', 'release')
WEBHOOK_FORMATS = ('generic', 'discord', 'slack')
WEBHOOK_EVENTS = ('connect', 'disconnect', 'roam', 'block', 'threat')


def _default_state():
    return {
        'tracked_macs': [],
        'history': [],
        'dwell': {},
        'presence': {},
        'last_seen': {},
        'ignore_ips': [],
        'min_severity': 1,
        'webhooks': {
            'url': '',
            'format': 'generic',
            'events': ['connect', 'disconnect', 'roam', 'block'],
        },
        'arrested_macs': {},
        'dns_lockdowns': {},
        'last_alert_ts': 0,
    }


def load_state():
    raw = unifi.read_json(TOOLKIT_STATE)
    st = _default_state()
    if isinstance(raw, dict):
        for k in st:
            if k in raw and type(raw[k]) is type(st[k]):
                st[k] = raw[k]
    st['tracked_macs'] = [m for m in (unifi.norm_mac(x) for x in st['tracked_macs']) if m]
    return st


def save_state(st):
    unifi.write_json(TOOLKIT_STATE, st)


def _sysctl(key, default=''):
    try:
        res = subprocess.run(
            ['/sbin/sysctl', '-n', key],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return default


def _opnsense_version():
    for path in ('/usr/local/opnsense/version/core', '/usr/local/etc/version'):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                val = f.read().strip()
            if val:
                return val
        except OSError:
            pass
    return ''


def _system_metrics():
    """Return OPNsense gateway host metrics safely even outside FreeBSD."""
    load_raw = _sysctl('vm.loadavg', '')
    load_1m = None
    m = re.search(r'([0-9]+\.[0-9]+)', load_raw)
    if m:
        try:
            load_1m = float(m.group(1))
        except ValueError:
            pass
    ncpu = 1
    ncpu_s = _sysctl('hw.ncpu', '1')
    try:
        ncpu = max(1, int(ncpu_s))
    except ValueError:
        pass
    cpu_pct = round(min(100.0, (load_1m / ncpu) * 100.0), 1) if load_1m is not None else None

    phys = _sysctl('hw.physmem', '')
    pagesz = _sysctl('hw.pagesize', '4096')
    free_pg = _sysctl('vm.stats.vm.v_free_count', '')
    inact_pg = _sysctl('vm.stats.vm.v_inactive_count', '')
    ram_pct = None
    ram_total_mb = None
    try:
        if phys and free_pg:
            total_b = int(phys)
            avail_b = (int(free_pg) + int(inact_pg or 0)) * int(pagesz or 4096)
            ram_total_mb = round(total_b / (1024 * 1024))
            ram_pct = round(max(0.0, min(100.0, ((total_b - avail_b) / total_b) * 100.0)), 1)
    except (ValueError, ZeroDivisionError):
        pass

    uptime_sec = None
    boottime = _sysctl('kern.boottime', '')
    bm = re.search(r'sec\s*=\s*(\d+)', boottime)
    if bm:
        uptime_sec = max(0, int(time.time()) - int(bm.group(1)))

    return {
        'hostname': socket.gethostname(),
        'opnsense_version': _opnsense_version(),
        'cpu_pct': cpu_pct,
        'ram_pct': ram_pct,
        'ram_total_mb': ram_total_mb,
        'uptime_sec': uptime_sec,
    }


def _parse_config_networks():
    """Extract OPNsense interfaces & VLANs from config.xml."""
    nets = []
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return nets

    vlans_by_if = {}
    for v in root.findall('vlans/vlan'):
        gif = (v.findtext('vlanif') or '').strip()
        tag = (v.findtext('tag') or '').strip()
        if gif:
            vlans_by_if[gif] = int(tag) if tag.isdigit() else None

    ifcs = root.find('interfaces')
    if ifcs is None:
        return nets
    for child in list(ifcs):
        if child.find('enable') is None:
            continue
        ifname = (child.findtext('if') or '').strip()
        ipaddr = (child.findtext('ipaddr') or '').strip()
        subnet = (child.findtext('subnet') or '').strip()
        cidr = f'{ipaddr}/{subnet}' if (ipaddr and subnet and ipaddr not in ('dhcp', 'dhcp6', 'pppoe')) else ipaddr
        nets.append({
            'id': child.tag,
            'name': (child.findtext('descr') or child.tag.upper()).strip(),
            'ifname': ifname,
            'cidr': cidr,
            'vlan': vlans_by_if.get(ifname),
            'is_wan': child.tag == 'wan' or child.find('gateway') is not None,
            'blockpriv': child.find('blockpriv') is not None,
        })
    return nets


def _read_suricata_alerts(limit=250):
    """Read recent alerts from Suricata eve.json if present."""
    events = []
    if not os.path.isfile(SURICATA_EVE):
        return {'enabled': False, 'events': []}
    try:
        with open(SURICATA_EVE, 'r', encoding='utf-8', errors='replace') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 524288))
            lines = f.read().splitlines()[-1500:]
    except OSError:
        return {'enabled': True, 'events': []}

    for line in lines:
        line = line.strip()
        if not line or '"alert"' not in line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get('event_type') != 'alert':
            continue
        al = obj.get('alert') or {}
        ts_val = _parse_ts(obj.get('timestamp'))
        events.append({
            'ts': ts_val,
            'source': 'OPNsense IDS',
            'severity': int(al.get('severity') or 2),
            'category': str(al.get('category') or 'Network Alert'),
            'signature': str(al.get('signature') or 'Suricata Alert'),
            'action': str(al.get('action') or 'allowed'),
            'src_ip': str(obj.get('src_ip') or ''),
            'src_port': obj.get('src_port'),
            'dst_ip': str(obj.get('dst_ip') or ''),
            'dst_port': obj.get('dst_port'),
            'proto': str(obj.get('proto') or ''),
        })
    events.sort(key=lambda e: e['ts'], reverse=True)
    return {'enabled': True, 'events': events[:limit]}


def _parse_ts(val):
    if isinstance(val, (int, float)):
        v = float(val)
        return int(v / 1000) if v > 1e12 else int(v)
    if isinstance(val, str) and val:
        s = val.strip()
        try:
            if s.endswith('Z'):
                s = s[:-1] + '+00:00'
            return int(datetime.datetime.fromisoformat(s).timestamp())
        except ValueError:
            pass
    return int(time.time())


def _safe_ip_match(ip_str, rules):
    if not ip_str or not rules:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ip_str in rules
    for r in rules:
        try:
            net = ipaddress.ip_network(r, strict=False)
            if addr in net:
                return True
        except ValueError:
            if ip_str == r:
                return True
    return False


def _send_webhook(webhooks, event_type, title, detail_obj):
    url = str((webhooks or {}).get('url') or '').strip()
    if not url:
        return {'sent': False, 'reason': 'not configured'}
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return {'sent': False, 'reason': 'invalid URL'}
    allowed_events = webhooks.get('events') or []
    if event_type != 'test' and allowed_events and event_type not in allowed_events:
        return {'sent': False, 'reason': 'event disabled'}

    fmt = webhooks.get('format') or 'generic'
    ts_iso = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    summary_parts = [f'{k}: {v}' for k, v in detail_obj.items() if v not in ('', None)]
    summary_line = ' | '.join(summary_parts)
    if fmt == 'discord':
        payload = {'content': f'**UniSense UI Toolkit — {title}**\n{summary_line}'}
    elif fmt == 'slack':
        payload = {'text': f'*UniSense UI Toolkit — {title}*\n{summary_line}'}
    else:
        payload = {'source': 'unisense-toolkit', 'event': event_type, 'title': title, 'ts': ts_iso, 'data': detail_obj}

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'User-Agent': 'UniSense-Toolkit/1.0'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            return {'sent': True, 'status': resp.status}
    except (urllib.error.URLError, OSError) as exc:
        return {'sent': False, 'error': str(exc)}


def _fetch_unifi_pulse(cfg):
    """Fetch subsystem health, devices, clients, WLANs, and IPS alerts from UniFi."""
    out = {
        'connected': False,
        'controller': {},
        'health': [],
        'devices': [],
        'clients': {},
        'wlans': [],
        'ips_events': [],
        'error': '',
    }
    if not cfg.get('enabled'):
        return out
    try:
        resolved = unifi.discover_or_resolve(cfg)
        if not resolved.get('url'):
            out['error'] = 'No UniFi controller configured or discovered'
            return out
        client = unifi.UniFiClient(resolved)
        cached_sess = unifi.read_json(unifi.SESSION_CACHE)
        if cached_sess.get('url') == resolved['url']:
            client.prefix = cached_sess.get('prefix', client.prefix)
            if cached_sess.get('csrf'):
                client.csrf = cached_sess['csrf']
        client.authenticate(cfg)
        out['controller'] = {
            'url': resolved['url'],
            'flavor': client.flavor,
            'site': client.site,
            'name': client.controller_name,
        }
        out['connected'] = True

        # Subsystem health (WAN, LAN, WLAN, VPN)
        try:
            health_raw = client._api_call(cfg, 'GET', f'{client.prefix}/api/s/{client.site}/stat/health').get('data') or []
            for h in health_raw:
                if not isinstance(h, dict) or not h.get('subsystem'):
                    continue
                out['health'].append({
                    'subsystem': str(h.get('subsystem') or '').upper(),
                    'status': str(h.get('status') or 'unknown'),
                    'num_user': int(h.get('num_user') or 0),
                    'num_guest': int(h.get('num_guest') or 0),
                    'num_ap': int(h.get('num_ap') or 0),
                    'wan_ip': str(h.get('wan_ip') or ''),
                    'isp_name': str(h.get('isp_name') or h.get('isp_organization') or ''),
                    'latency': h.get('latency'),
                    'drops': h.get('drops'),
                    'gw_system_stats': h.get('gw_system-stats') or {},
                    'remote_user_num_active': int(h.get('remote_user_num_active') or 0),
                    'reasons': h.get('reasons') or [],
                })
        except Exception:
            pass

        # Devices & clients via normalized fetch
        try:
            norm = client.fetch_all(cfg)
            all_devs = norm.get('devices') or {}
            out['devices'] = [d for d in all_devs.values() if d.get('kind') in ('ap', 'switch', 'gateway')]
            out['clients'] = {m: d for m, d in all_devs.items() if d.get('kind') == 'client'}
        except Exception:
            pass

        # WLANs for House Arrest matrix
        try:
            wl_raw = client._api_call(cfg, 'GET', f'{client.prefix}/api/s/{client.site}/rest/wlanconf').get('data') or []
            for w in wl_raw:
                if isinstance(w, dict) and w.get('name'):
                    out['wlans'].append({
                        'id': str(w.get('_id') or ''),
                        'name': str(w.get('name') or ''),
                        'enabled': bool(w.get('enabled', True)),
                        'vlan': int(w.get('vlan') or 0) if w.get('vlan_enabled') and w.get('vlan') else None,
                        'is_guest': bool(w.get('is_guest')),
                        'hide_ssid': bool(w.get('hide_ssid')),
                        'mac_filter_enabled': bool(w.get('mac_filter_enabled')),
                        'l2_isolation': bool(w.get('l2_isolation')),
                    })
        except Exception:
            pass

        # UniFi IPS events & alarms
        for path in (f'{client.prefix}/api/s/{client.site}/stat/ips/event', f'{client.prefix}/api/s/{client.site}/rest/alarm'):
            try:
                rows = client._api_call(cfg, 'GET', path).get('data') or []
                for ev in rows[:80]:
                    if not isinstance(ev, dict):
                        continue
                    is_ips = 'inner_alert_signature' in ev or 'src_ip' in ev or 'IPS' in str(ev.get('key') or '')
                    if 'alarm' in path and not is_ips:
                        continue
                    out['ips_events'].append({
                        'ts': _parse_ts(ev.get('timestamp') or ev.get('time') or ev.get('datetime')),
                        'source': 'UniFi IPS',
                        'severity': int(ev.get('inner_alert_severity') or ev.get('severity') or 2),
                        'category': str(ev.get('catname') or ev.get('inner_alert_category') or ev.get('key') or 'IPS Event'),
                        'signature': str(ev.get('inner_alert_signature') or ev.get('msg') or ev.get('key') or 'UniFi Alert'),
                        'action': str(ev.get('inner_alert_action') or ev.get('action') or 'alert'),
                        'src_ip': str(ev.get('src_ip') or ''),
                        'src_port': ev.get('src_port'),
                        'dst_ip': str(ev.get('dst_ip') or ''),
                        'dst_port': ev.get('dst_port'),
                        'proto': str(ev.get('proto') or ''),
                    })
            except Exception:
                pass
    except Exception as exc:
        out['error'] = str(exc)
    return out


def update_stalker(st, clients_by_mac, ap_names_by_mac, now_ts=None):
    """Update tracked Wi-Fi Stalker state, dwell seconds, 24h presence, and emit transitions."""
    now = int(now_ts or time.time())
    hour_idx = datetime.datetime.fromtimestamp(now).hour
    webhooks = st.get('webhooks') or {}
    new_events = []

    for mac in st.get('tracked_macs') or []:
        cur = clients_by_mac.get(mac)
        is_online = bool(cur and cur.get('online'))
        is_blocked = bool(cur and cur.get('blocked'))
        ap_mac = unifi.norm_mac((cur or {}).get('parent'))
        ap_name = ap_names_by_mac.get(ap_mac, ap_mac) if ap_mac else ''
        dev_name = (cur or {}).get('name') or mac
        prev = st['last_seen'].get(mac)

        if prev:
            dt = max(0, min(600, now - int(prev.get('ts') or now)))
            if prev.get('online') and prev.get('ap_name') and dt > 0:
                dwell_map = st['dwell'].setdefault(mac, {})
                dwell_map[prev['ap_name']] = int(dwell_map.get(prev['ap_name'], 0)) + dt

            ev_type = None
            if is_blocked and not prev.get('blocked'):
                ev_type = 'block'
            elif not is_blocked and prev.get('blocked'):
                ev_type = 'unblock'
            elif is_online and not prev.get('online'):
                ev_type = 'connect'
            elif not is_online and prev.get('online'):
                ev_type = 'disconnect'
            elif is_online and prev.get('online') and ap_mac and prev.get('ap_mac') and ap_mac != prev.get('ap_mac'):
                ev_type = 'roam'

            if ev_type:
                entry = {
                    'ts': now,
                    'mac': mac,
                    'name': dev_name,
                    'type': ev_type,
                    'ap_mac': ap_mac,
                    'ap_name': ap_name or prev.get('ap_name') or '',
                    'prev_ap': prev.get('ap_name') or '',
                    'signal': (cur or {}).get('signal'),
                    'band': (cur or {}).get('band') or '',
                    'essid': (cur or {}).get('essid') or '',
                }
                new_events.append(entry)
                _send_webhook(webhooks, ev_type, f'Wi-Fi Stalker: {dev_name} ({ev_type})', entry)
        elif is_online:
            entry = {
                'ts': now,
                'mac': mac,
                'name': dev_name,
                'type': 'connect',
                'ap_mac': ap_mac,
                'ap_name': ap_name,
                'prev_ap': '',
                'signal': (cur or {}).get('signal'),
                'band': (cur or {}).get('band') or '',
                'essid': (cur or {}).get('essid') or '',
            }
            new_events.append(entry)

        if is_online:
            bins = st['presence'].get(mac)
            if not isinstance(bins, list) or len(bins) != 24:
                bins = [0] * 24
            bins[hour_idx] = min(9999, int(bins[hour_idx]) + 1)
            st['presence'][mac] = bins

        st['last_seen'][mac] = {
            'ts': now,
            'online': is_online,
            'blocked': is_blocked,
            'ap_mac': ap_mac,
            'ap_name': ap_name,
            'signal': (cur or {}).get('signal'),
            'name': dev_name,
        }

    if new_events:
        st['history'] = (list(reversed(new_events)) + st['history'])[:MAX_HISTORY]
    return st


def build_threat_watch(st, suricata_res, unifi_ips_events):
    """Merge OPNsense Suricata + UniFi IPS events, apply ignore filters, and summarize attackers."""
    raw = sorted((suricata_res.get('events') or []) + (unifi_ips_events or []), key=lambda e: e['ts'], reverse=True)
    ignore_ips = st.get('ignore_ips') or []
    min_sev = int(st.get('min_severity') or 1)

    filtered = []
    ignored_count = 0
    for ev in raw:
        sev = int(ev.get('severity') or 2)
        if sev < min_sev or _safe_ip_match(ev.get('src_ip'), ignore_ips) or _safe_ip_match(ev.get('dst_ip'), ignore_ips):
            ignored_count += 1
            continue
        filtered.append(ev)

    atk_counter = Counter(e['src_ip'] for e in filtered if e.get('src_ip'))
    tgt_counter = Counter(e['dst_ip'] for e in filtered if e.get('dst_ip'))
    cat_counter = Counter(e['category'] for e in filtered if e.get('category'))

    # Trigger webhook on brand-new high-severity threat if unseen
    last_ts = int(st.get('last_alert_ts') or 0)
    newest_ts = max([e['ts'] for e in filtered], default=0)
    if newest_ts > last_ts:
        if last_ts > 0:
            for ev in filtered[:3]:
                if ev['ts'] > last_ts and int(ev.get('severity') or 2) <= 2:
                    _send_webhook(st.get('webhooks'), 'threat', f'Threat Watch: {ev["signature"]}', ev)
        st['last_alert_ts'] = newest_ts

    return {
        'ids_enabled': bool(suricata_res.get('enabled')),
        'raw_count': len(raw),
        'ignored_count': ignored_count,
        'min_severity': min_sev,
        'ignore_ips': ignore_ips,
        'events': filtered[:MAX_ALERTS],
        'top_attackers': [{'ip': ip, 'count': cnt} for ip, cnt in atk_counter.most_common(6)],
        'top_targets': [{'ip': ip, 'count': cnt} for ip, cnt in tgt_counter.most_common(6)],
        'categories': [{'name': cat, 'count': cnt} for cat, cnt in cat_counter.most_common(6)],
    }


def _house_arrest_plan(mode, mac, ip='', dns_ip='', net_cidr='', block_dot=True):
    """Build deterministic [HouseArrest] firewall & controller rule preview."""
    steps = []
    pf_rules = []
    tag = f'[HouseArrest] {mac}'
    if mode == 'quarantine':
        steps.append(f'UniFi Controller: block_sta {mac} (disconnect & deny Wi-Fi re-association)')
        if ip:
            pf_rules.append(f'block drop quick from {ip} to any label "{tag}"')
            pf_rules.append(f'block drop quick from any to {ip} label "{tag}"')
    elif mode == 'internet_only':
        steps.append(f'OPNsense Isolation: drop RFC1918 LAN traffic from {ip or mac} while allowing WAN/DNS')
        if ip:
            pf_rules.append(f'block drop quick from {ip} to {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} label "{tag}"')
    elif mode == 'lan_only':
        steps.append(f'OPNsense Egress Block: allow local subnet only, block non-RFC1918 internet traffic for {ip or mac}')
        if ip:
            pf_rules.append(f'pass quick from {ip} to {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} keep state label "{tag}"')
            pf_rules.append(f'block drop quick from {ip} to any label "{tag}"')
    elif mode == 'release':
        steps.append(f'Release {mac}: unblock_sta on UniFi (if applicable) & strip all [HouseArrest] pf rules')

    if net_cidr and dns_ip:
        dtag = f'[HouseArrest] DNS Lock {net_cidr}'
        steps.append(f'Force UDP/TCP 53 from {net_cidr} -> {dns_ip}' + (' and block DoT TCP/853' if block_dot else ''))
        pf_rules.append(f'pass in quick proto {{ tcp, udp }} from {net_cidr} to {dns_ip} port 53 keep state label "{dtag}"')
        pf_rules.append(f'block drop in quick proto {{ tcp, udp }} from {net_cidr} to any port 53 label "{dtag}"')
        if block_dot:
            pf_rules.append(f'block drop in quick proto tcp from {net_cidr} to any port 853 label "{dtag}"')
    return {'steps': steps, 'pf_rules': pf_rules}


def _apply_pf_anchor(st, nets):
    """Apply all active [HouseArrest] rules cleanly inside dedicated unisense_housearrest pf anchor."""
    lines = []
    for mac, info in (st.get('arrested_macs') or {}).items():
        plan = _house_arrest_plan(info.get('mode'), mac, ip=info.get('ip') or '')
        lines.extend(plan['pf_rules'])
    net_by_id = {n['id']: n for n in nets}
    for nid, lock in (st.get('dns_lockdowns') or {}).items():
        if not lock.get('enabled'):
            continue
        cidr = lock.get('cidr') or (net_by_id.get(nid) or {}).get('cidr') or ''
        if cidr and lock.get('dns_ip'):
            plan = _house_arrest_plan('', nid, dns_ip=lock['dns_ip'], net_cidr=cidr, block_dot=bool(lock.get('block_dot', True)))
            lines.extend(plan['pf_rules'])
    ruleset = '\n'.join(lines) + ('\n' if lines else '')
    pfctl = shutil.which('pfctl') or ('/sbin/pfctl' if os.path.isfile('/sbin/pfctl') else '')
    if not pfctl:
        return {'applied_pf': False, 'rules': lines}
    try:
        res = subprocess.run(
            [pfctl, '-a', 'unisense_housearrest', '-f', '-'],
            input=ruleset, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5
        )
        return {'applied_pf': res.returncode == 0, 'pf_stderr': res.stderr.strip(), 'rules': lines}
    except (OSError, subprocess.SubprocessError) as exc:
        return {'applied_pf': False, 'pf_stderr': str(exc), 'rules': lines}


def status():
    cfg = unifi.settings()
    st = load_state()
    sys_info = _system_metrics()
    nets = _parse_config_networks()
    pulse = _fetch_unifi_pulse(cfg)
    suricata = _read_suricata_alerts()

    ap_names = {d['mac']: (d.get('name') or d.get('model') or d['mac']) for d in pulse['devices']}
    update_stalker(st, pulse['clients'], ap_names)
    threats = build_threat_watch(st, suricata, pulse['ips_events'])
    save_state(st)

    # Assemble Stalker view
    tracked_cards = []
    for mac in st['tracked_macs']:
        cur = pulse['clients'].get(mac) or {}
        ls = st['last_seen'].get(mac) or {}
        dwell_map = st['dwell'].get(mac) or {}
        fav_ap = max(dwell_map.items(), key=lambda kv: kv[1])[0] if dwell_map else (cur.get('parent_name') or ls.get('ap_name') or '')
        tracked_cards.append({
            'mac': mac,
            'name': cur.get('name') or ls.get('name') or mac,
            'online': bool(cur.get('online')),
            'blocked': bool(cur.get('blocked')),
            'ip': cur.get('ip') or '',
            'ap_name': ap_names.get(unifi.norm_mac(cur.get('parent')), '') or ls.get('ap_name') or '',
            'signal': cur.get('signal') if cur.get('signal') is not None else ls.get('signal'),
            'band': cur.get('band') or '',
            'essid': cur.get('essid') or '',
            'dwell': dwell_map,
            'favorite_ap': fav_ap,
            'presence': st['presence'].get(mac) or ([0] * 24),
        })

    # House Arrest Matrix combining OPNsense networks & UniFi WLANs
    wlans_by_vlan = {}
    for w in pulse['wlans']:
        wlans_by_vlan.setdefault(w.get('vlan') or 0, []).append(w)

    matrix = []
    for n in nets:
        if n.get('is_wan'):
            continue
        nid = n['id']
        lock = st['dns_lockdowns'].get(nid) or {}
        attached_wlans = wlans_by_vlan.get(n.get('vlan') or 0, [])
        matrix.append({
            'id': nid,
            'name': n['name'],
            'ifname': n['ifname'],
            'cidr': n['cidr'],
            'vlan': n['vlan'],
            'wlans': attached_wlans,
            'dns_lock': lock,
        })

    wired_cnt = sum(1 for c in pulse['clients'].values() if c.get('online') and c.get('link') != 'wifi')
    wifi_cnt = sum(1 for c in pulse['clients'].values() if c.get('online') and c.get('link') == 'wifi')

    return unifi.out({
        'ok': True,
        'pulse': {
            'system': sys_info,
            'controller': pulse['controller'],
            'unifi_connected': pulse['connected'],
            'unifi_error': pulse['error'],
            'health': pulse['health'],
            'devices': pulse['devices'],
            'counts': {
                'wired': wired_cnt,
                'wifi': wifi_cnt,
                'aps': sum(1 for d in pulse['devices'] if d.get('kind') == 'ap'),
                'switches': sum(1 for d in pulse['devices'] if d.get('kind') == 'switch'),
                'networks': len(matrix),
            },
        },
        'stalker': {
            'tracked': tracked_cards,
            'history': st['history'][:200],
            'webhooks': st['webhooks'],
        },
        'threats': threats,
        'house_arrest': {
            'matrix': matrix,
            'wlans': pulse['wlans'],
            'arrested': st['arrested_macs'],
            'dns_lockdowns': st['dns_lockdowns'],
        },
    })


def run_cmd():
    cmd = unifi.read_json(TOOLKIT_CMD_STAGE)
    if not cmd:
        return unifi.out({'ok': False, 'error': 'Missing command payload'})
    st = load_state()
    op = str(cmd.get('op') or '').strip().lower()
    cfg = unifi.settings()
    nets = _parse_config_networks()

    try:
        if op == 'stalk_add':
            mac = unifi.norm_mac(cmd.get('mac'))
            if not mac:
                raise ValueError('Invalid MAC address')
            if mac not in st['tracked_macs']:
                st['tracked_macs'].append(mac)
            save_state(st)
            return unifi.out({'ok': True, 'tracked_macs': st['tracked_macs']})

        if op == 'stalk_remove':
            mac = unifi.norm_mac(cmd.get('mac'))
            st['tracked_macs'] = [m for m in st['tracked_macs'] if m != mac]
            save_state(st)
            return unifi.out({'ok': True, 'tracked_macs': st['tracked_macs']})

        if op == 'stalk_clear':
            st['history'] = []
            st['dwell'] = {}
            st['presence'] = {}
            save_state(st)
            return unifi.out({'ok': True})

        if op == 'webhook_save':
            url = str(cmd.get('url') or '').strip()
            if url:
                p = urllib.parse.urlparse(url)
                if p.scheme not in ('http', 'https') or not p.netloc:
                    raise ValueError('Webhook URL must start with http:// or https://')
            fmt = str(cmd.get('format') or 'generic').lower()
            if fmt not in WEBHOOK_FORMATS:
                fmt = 'generic'
            evs = [e for e in (cmd.get('events') or []) if e in WEBHOOK_EVENTS]
            st['webhooks'] = {'url': url, 'format': fmt, 'events': evs}
            save_state(st)
            return unifi.out({'ok': True, 'webhooks': st['webhooks']})

        if op == 'webhook_test':
            res = _send_webhook(st.get('webhooks'), 'test', 'Test Alert', {'message': 'Webhook delivery verified from UniSense UI Toolkit'})
            return unifi.out({'ok': bool(res.get('sent')), **res})

        if op == 'threat_filter_save':
            raw_ips = cmd.get('ignore_ips') or []
            if isinstance(raw_ips, str):
                raw_ips = [x.strip() for x in raw_ips.split(',') if x.strip()]
            cleaned = []
            for item in raw_ips[:64]:
                ipaddress.ip_network(str(item).strip(), strict=False)
                cleaned.append(str(item).strip())
            sev = max(1, min(3, int(cmd.get('min_severity') or 1)))
            st['ignore_ips'] = cleaned
            st['min_severity'] = sev
            save_state(st)
            return unifi.out({'ok': True, 'ignore_ips': cleaned, 'min_severity': sev})

        if op == 'house_arrest':
            mac = unifi.norm_mac(cmd.get('mac'))
            if not mac:
                raise ValueError('Invalid device MAC address')
            mode = str(cmd.get('mode') or 'quarantine').lower()
            if mode not in ARREST_MODES:
                raise ValueError('Invalid House Arrest mode')
            ip = str(cmd.get('ip') or '').strip()
            if ip:
                ipaddress.ip_address(ip)
            dry_run = bool(cmd.get('dry_run'))
            plan = _house_arrest_plan(mode, mac, ip=ip)
            if dry_run:
                return unifi.out({'ok': True, 'dry_run': True, 'mode': mode, 'mac': mac, **plan})

            if mode == 'release':
                st['arrested_macs'].pop(mac, None)
            else:
                st['arrested_macs'][mac] = {
                    'mode': mode,
                    'ip': ip,
                    'note': str(cmd.get('note') or '')[:120],
                    'ts': int(time.time()),
                }
            # Sync with UniFi controller block_sta / unblock_sta for quarantine & release
            unifi_sync = None
            if cfg.get('enabled') and mode in ('quarantine', 'release'):
                try:
                    resolved = unifi.discover_or_resolve(cfg)
                    if resolved.get('url'):
                        uc = unifi.UniFiClient(resolved)
                        uc.authenticate(cfg)
                        uc.client_action(cfg, 'block_sta' if mode == 'quarantine' else 'unblock_sta', mac)
                        unifi_sync = True
                except Exception as exc:
                    unifi_sync = str(exc)

            pf_res = _apply_pf_anchor(st, nets)
            save_state(st)
            return unifi.out({'ok': True, 'dry_run': False, 'mode': mode, 'mac': mac, 'unifi_sync': unifi_sync, **plan, **pf_res})

        if op == 'dns_lockdown':
            nid = re.sub(r'[^a-zA-Z0-9_-]', '', str(cmd.get('network') or '').strip())
            if not nid:
                raise ValueError('Network ID required')
            enabled = bool(cmd.get('enabled', True))
            dns_ip = str(cmd.get('dns_ip') or '').strip()
            if enabled:
                if not dns_ip:
                    raise ValueError('Allowed DNS resolver IP required')
                ipaddress.ip_address(dns_ip)
            block_dot = bool(cmd.get('block_dot', True))
            net_obj = next((n for n in nets if n['id'] == nid), None)
            cidr = str(cmd.get('cidr') or (net_obj or {}).get('cidr') or '').strip()
            if not cidr:
                cidr = '192.168.1.0/24'
            dry_run = bool(cmd.get('dry_run'))
            plan = _house_arrest_plan('', nid, dns_ip=dns_ip, net_cidr=cidr, block_dot=block_dot) if enabled else {'steps': [f'Remove [HouseArrest] DNS Lock on {nid}'], 'pf_rules': []}
            if dry_run:
                return unifi.out({'ok': True, 'dry_run': True, 'network': nid, **plan})
            if not enabled:
                st['dns_lockdowns'].pop(nid, None)
            else:
                st['dns_lockdowns'][nid] = {'enabled': True, 'dns_ip': dns_ip, 'cidr': cidr, 'block_dot': block_dot, 'ts': int(time.time())}
            pf_res = _apply_pf_anchor(st, nets)
            save_state(st)
            return unifi.out({'ok': True, 'dry_run': False, 'network': nid, **plan, **pf_res})

        return unifi.out({'ok': False, 'error': f'Unsupported toolkit operation: {op}'})
    except (ValueError, KeyError) as exc:
        return unifi.out({'ok': False, 'error': str(exc)})


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if action == 'status':
        return status()
    if action == 'cmd':
        return run_cmd()
    return unifi.out({'ok': False, 'error': f'Unknown toolkit action: {action}'})


if __name__ == '__main__':
    sys.exit(main())
