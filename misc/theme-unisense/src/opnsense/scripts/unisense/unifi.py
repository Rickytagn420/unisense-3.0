#!/usr/local/bin/python3
"""
    UniSense Network Map: UniFi OS & UniFi Network Controller integration
    (configd: "unisense networkmap unifi|unifitest|unifidiscover")

    Supports:
      - Auto-discovery of UniFi controllers on the LAN (ARP + Ubiquiti UDP 10001)
      - Automatic detection of controller flavor:
          * "unifi-os": new UniFi OS Server (:11443, :1443) and UniFi OS consoles (:443)
                        using /api/auth/login + /proxy/network/...
          * "unifi-legacy": standalone / older UniFi Network Server (:8443)
                        using /api/login + /api/s/{site}/...
      - Both authentication modes:
          * API Key (X-API-KEY: Classic API and Integration API v1)
          * Local Account (username + password session cookies + CSRF token)

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
import http.cookiejar
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', '/conf/config.xml')
DB_DIR = os.environ.get('UNISENSE_DB') or os.environ.get('UNISENSE_DB_DIR') or '/var/db/unisense'
DISCOVERY_CACHE = os.path.join(DB_DIR, 'unifi_discovery.json')
SESSION_CACHE = os.path.join(DB_DIR, 'unifi_session.json')
DATA_CACHE = os.path.join(DB_DIR, 'unifi_data.json')
HISTORY_CACHE = os.path.join(DB_DIR, 'unifi_history.json')
CMD_STAGE = os.path.join(DB_DIR, 'unifi_cmd.json')

DISCOVERY_PORTS = (11443, 1443, 443, 8443)
DISCOVERY_TTL = 3600
MAC_RE = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')


def norm_mac(val):
    s = str(val or '').strip().lower().replace('-', ':')
    if re.match(r'^[0-9a-f]{12}$', s):
        s = ':'.join(s[i:i + 2] for i in range(0, 12, 2))
    return s if MAC_RE.match(s) else ''


def out(obj):
    print(json.dumps(obj, separators=(',', ':')))
    return 0


def read_json(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.unifi.')
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    os.replace(tmp, path)


def settings():
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        root = None
    node = root.find('OPNsense/unisense/networkmap/unifi') if root is not None else None

    def text(name, default=''):
        el = node.find(name) if node is not None else None
        return (el.text or '').strip() if el is not None and el.text else default

    cfg = {
        'enabled': text('enabled', '0') == '1',
        'url': text('url', ''),
        'site': text('site', 'default') or 'default',
        'auth_mode': text('auth_mode', 'auto') or 'auto',
        'username': text('username', ''),
        'password': text('password', ''),
        'api_key': text('api_key', ''),
        'verify_tls': text('verify_tls', '0') == '1',
        'block_wifi': text('block_wifi', '0') == '1',
        'ap_alerts': text('ap_alerts', '1') != '0',
    }
    if os.environ.get('UNISENSE_UNIFI_ENABLED') in ('0', '1'):
        cfg['enabled'] = os.environ['UNISENSE_UNIFI_ENABLED'] == '1'
    if 'UNISENSE_UNIFI_URL' in os.environ:
        cfg['url'] = os.environ['UNISENSE_UNIFI_URL'].strip()
    if 'UNISENSE_UNIFI_SITE' in os.environ:
        cfg['site'] = os.environ['UNISENSE_UNIFI_SITE'].strip() or 'default'
    if 'UNISENSE_UNIFI_AUTH' in os.environ:
        cfg['auth_mode'] = os.environ['UNISENSE_UNIFI_AUTH'].strip() or 'auto'
    if 'UNISENSE_UNIFI_USER' in os.environ:
        cfg['username'] = os.environ['UNISENSE_UNIFI_USER'].strip()
    if 'UNISENSE_UNIFI_PASS' in os.environ:
        cfg['password'] = os.environ['UNISENSE_UNIFI_PASS']
    if 'UNISENSE_UNIFI_KEY' in os.environ:
        cfg['api_key'] = os.environ['UNISENSE_UNIFI_KEY'].strip()
    if os.environ.get('UNISENSE_UNIFI_VERIFY_TLS') in ('0', '1'):
        cfg['verify_tls'] = os.environ['UNISENSE_UNIFI_VERIFY_TLS'] == '1'
    return cfg


def ssl_context(verify_tls):
    if verify_tls:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_raw(url, method='GET', headers=None, body=None, timeout=5, verify_tls=False, opener=None):
    hdrs = {'Accept': 'application/json', 'User-Agent': 'UniSense/1.0'}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode('utf-8')
            hdrs.setdefault('Content-Type', 'application/json')
        elif isinstance(body, str):
            data = body.encode('utf-8')
        else:
            data = body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_context(verify_tls)))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(8 * 1024 * 1024).decode('utf-8', errors='replace')
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as e:
        raw = e.read(1024 * 1024).decode('utf-8', errors='replace') if e.fp else ''
        return e.code, dict(e.headers or {}), raw
    except (urllib.error.URLError, OSError, ssl.SSLError, TimeoutError) as e:
        raise ConnectionError(str(getattr(e, 'reason', '') or e)) from e


def parse_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def parse_url_target(raw_url):
    """Return (base_url_or_none, host_or_none, explicit_port_or_none)."""
    s = (raw_url or '').strip().rstrip('/')
    if not s:
        return None, None, None
    if '://' not in s:
        s = 'https://' + s
    p = urllib.parse.urlparse(s)
    if not p.hostname:
        return None, None, None
    scheme = p.scheme or 'https'
    port = p.port
    host_fmt = f'[{p.hostname}]' if ':' in p.hostname else p.hostname
    if port:
        return f'{scheme}://{host_fmt}:{port}', p.hostname, port
    return f'{scheme}://{host_fmt}', p.hostname, None


def tcp_open(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_controller(base_url, verify_tls=False, timeout=2.0):
    """
    Fingerprint a controller URL to determine whether it is:
      - unifi-os: new UniFi OS Server (:11443 / :1443) or UniFi OS hardware console (:443)
      - unifi-legacy: standalone / older UniFi Network Application (:8443)
    Returns controller metadata dict or None if not a UniFi controller.
    """
    base = base_url.rstrip('/')
    info = {
        'url': base,
        'flavor': '',
        'name': '',
        'hardware': '',
        'version': '',
        'apps': [],
    }

    # 1. Check /api/system (present on UniFi OS consoles and self-hosted UniFi OS Server)
    try:
        st, _hdrs, raw = http_raw(f'{base}/api/system', timeout=timeout, verify_tls=verify_tls)
        data = parse_json(raw)
        if st == 200 and isinstance(data, dict) and any(k in data for k in ('hardware', 'ucore', 'deviceState', 'name')):
            hw = data.get('hardware')
            info['flavor'] = 'unifi-os'
            info['name'] = str(data.get('name') or '')
            info['hardware'] = str(hw.get('shortname') or '') if isinstance(hw, dict) else ''
            apps = []
            for key in ('network', 'protect', 'access', 'talk', 'connect'):
                raw_apps = data.get('apps') or data.get('applications') or {}
                if isinstance(raw_apps, dict) and raw_apps.get(key):
                    apps.append(key)
                elif isinstance(raw_apps, list) and any(isinstance(a, dict) and str(a.get('name') or '').lower() == key for a in raw_apps):
                    apps.append(key)
            if not apps:
                apps = ['network']
                for app_name, probe in (('protect', '/proxy/protect/api/bootstrap'), ('access', '/proxy/access/api/v2/system')):
                    try:
                        ast, _, _ = http_raw(f'{base}{probe}', timeout=min(timeout, 0.8), verify_tls=verify_tls)
                        if ast in (200, 401, 403):
                            apps.append(app_name)
                    except ConnectionError:
                        pass
            info['apps'] = apps
            return info
    except ConnectionError:
        return None

    # 2. Check /proxy/network/status or /proxy/network/integration/v1/info (UniFi OS Network proxy)
    for path in ('/proxy/network/status', '/proxy/network/integration/v1/info', '/proxy/network/api/s/default/stat/health'):
        try:
            st, _hdrs, raw = http_raw(f'{base}{path}', timeout=timeout, verify_tls=verify_tls)
            data = parse_json(raw)
            if st in (200, 401, 403) and isinstance(data, dict):
                info['flavor'] = 'unifi-os'
                return info
        except ConnectionError:
            return None

    # 3. Check /status (classic / legacy standalone UniFi Network Application)
    try:
        st, _hdrs, raw = http_raw(f'{base}/status', timeout=timeout, verify_tls=verify_tls)
        data = parse_json(raw)
        if st == 200 and isinstance(data, dict) and isinstance(data.get('meta'), dict) and data['meta'].get('rc') == 'ok':
            info['flavor'] = 'unifi-legacy'
            info['version'] = str(data['meta'].get('server_version') or '')
            return info
    except ConnectionError:
        return None

    # 4. Fallback check for legacy API or standalone integration endpoint
    for path in ('/api/s/default/stat/health', '/integration/v1/info'):
        try:
            st, _hdrs, raw = http_raw(f'{base}{path}', timeout=timeout, verify_tls=verify_tls)
            data = parse_json(raw)
            if st in (200, 401, 403) and isinstance(data, dict):
                info['flavor'] = 'unifi-legacy'
                return info
        except ConnectionError:
            return None

    return None


def _is_lan_ipv4(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.version == 4 and not ip.is_loopback and not ip.is_multicast and not ip.is_unspecified


def _udp_ubnt_discover(timeout=0.6):
    """Send Ubiquiti L2 discovery probe (UDP 10001) to catch UniFi OS appliances quickly."""
    found = set()
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(timeout)
        sock.sendto(b'\x01\x00\x00\x00', ('255.255.255.255', 10001))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                _data, addr = sock.recvfrom(2048)
                if addr and _is_lan_ipv4(addr[0]):
                    found.add(addr[0])
            except socket.timeout:
                break
    except OSError:
        pass
    finally:
        if sock is not None:
            sock.close()
    return found


def candidate_hosts():
    """Collect candidate IPv4 hosts from env override, ARP table, DHCP leases, and UDP 10001."""
    env_hosts = os.environ.get('UNISENSE_UNIFI_DISCOVER_HOSTS', '').strip()
    if env_hosts:
        return [h.strip() for h in env_hosts.split(',') if h.strip()]

    hosts = []
    seen = set()

    def add(ip_str):
        if ip_str not in seen and _is_lan_ipv4(ip_str):
            seen.add(ip_str)
            hosts.append(ip_str)

    for ip_str in _udp_ubnt_discover():
        add(ip_str)

    # FreeBSD/OPNsense ARP table: "? (192.168.1.50) at aa:bb:..."
    try:
        arp_out = subprocess.run(['/usr/sbin/arp', '-an'], capture_output=True, text=True, timeout=4).stdout
        for m in re.finditer(r'\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)', arp_out, re.I):
            add(m.group(1))
    except (OSError, subprocess.SubprocessError):
        pass

    # Kea CSV / Dnsmasq leases if present
    for path in ('/var/db/kea/kea-leases4.csv', '/var/db/dnsmasq.leases'):
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    for m in re.finditer(r'\b(\d+\.\d+\.\d+\.\d+)\b', line):
                        add(m.group(1))
        except OSError:
            pass

    return hosts


def discover_controllers(host=None, verify_tls=False):
    """
    Scan candidate hosts across DISCOVERY_PORTS and return detected UniFi controllers.
    If host is specified, scans only that host across DISCOVERY_PORTS.
    """
    hosts = [host] if host else candidate_hosts()
    if not hosts:
        return []

    open_targets = []
    pairs = [(h, p) for h in hosts for p in DISCOVERY_PORTS]
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(pairs)))) as pool:
        futs = {pool.submit(tcp_open, h, p, 0.35): (h, p) for h, p in pairs}
        for fut in as_completed(futs):
            h, p = futs[fut]
            if fut.result():
                fmt = f'[{h}]' if ':' in h else h
                open_targets.append((h, p, f'https://{fmt}:{p}'))

    if not open_targets:
        return []

    found = []
    with ThreadPoolExecutor(max_workers=min(16, len(open_targets))) as pool:
        futs = {pool.submit(detect_controller, u, verify_tls, 2.0): (h, p, u) for h, p, u in open_targets}
        for fut in as_completed(futs):
            h, p, _u = futs[fut]
            res = fut.result()
            if res:
                res['host'] = h
                res['port'] = p
                found.append(res)

    port_rank = {p: i for i, p in enumerate(DISCOVERY_PORTS)}
    found.sort(key=lambda c: (0 if c['flavor'] == 'unifi-os' else 1, port_rank.get(c['port'], 99), c['host']))
    return found


def resolve_controller(cfg, force_discover=False):
    """
    Resolve the target controller metadata dict:
      - Explicit URL with port -> detect flavor on that URL
      - Host/URL without port -> detect across DISCOVERY_PORTS on that host
      - Empty URL -> use cached discovery if alive, otherwise scan the LAN
    """
    base_url, host, explicit_port = parse_url_target(cfg.get('url', ''))
    verify_tls = bool(cfg.get('verify_tls'))

    if base_url and explicit_port:
        info = detect_controller(base_url, verify_tls=verify_tls)
        if not info:
            raise ConnectionError(f'No UniFi controller responded at {base_url}')
        info['discovered'] = False
        return info

    if host and not explicit_port:
        hits = discover_controllers(host=host, verify_tls=verify_tls)
        if not hits:
            raise ConnectionError(f'No UniFi controller found on {host} (checked ports 11443, 1443, 443, 8443)')
        hits[0]['discovered'] = True
        return hits[0]

    # Auto-discover across the LAN
    if not force_discover:
        cached = read_json(DISCOVERY_CACHE)
        if cached.get('url') and time.time() - float(cached.get('ts') or 0) < DISCOVERY_TTL:
            info = detect_controller(cached['url'], verify_tls=verify_tls, timeout=1.5)
            if info:
                info['discovered'] = True
                return info

    hits = discover_controllers(verify_tls=verify_tls)
    if not hits:
        raise ConnectionError('No UniFi OS or UniFi Network instance found on the network')
    best = hits[0]
    best['discovered'] = True
    write_json(DISCOVERY_CACHE, {'url': best['url'], 'flavor': best['flavor'], 'ts': int(time.time())}, mode=0o644)
    return best


class UniFiClient:
    """Talks to both UniFi OS and Legacy UniFi Network using API Key or Local Account."""

    def __init__(self, ctrl, cfg):
        self.base = ctrl['url'].rstrip('/')
        self.flavor = ctrl['flavor']
        self.site = cfg.get('site') or 'default'
        self.verify_tls = bool(cfg.get('verify_tls'))
        self.prefix = '/proxy/network' if self.flavor == 'unifi-os' else ''
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl_context(self.verify_tls)),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ''

    def _load_cookies(self, username):
        cache = read_json(SESSION_CACHE)
        entry = cache.get(f'{self.base}|{username}')
        if not isinstance(entry, dict):
            return False
        if time.time() - float(entry.get('ts') or 0) > 1800:
            return False
        self.csrf = str(entry.get('csrf') or '')
        for c in entry.get('cookies') or []:
            cookie = http.cookiejar.Cookie(
                version=0, name=c['name'], value=c['value'], port=None, port_specified=False,
                domain=c['domain'], domain_specified=bool(c['domain']), domain_initial_dot=c['domain'].startswith('.'),
                path=c.get('path') or '/', path_specified=True, secure=bool(c.get('secure')),
                expires=None, discard=True, comment=None, comment_url=None, rest={}, rfc2109=False,
            )
            self.jar.set_cookie(cookie)
        return len(self.jar) > 0

    def _save_cookies(self, username):
        cache = read_json(SESSION_CACHE)
        cookies = [
            {'name': c.name, 'value': c.value, 'domain': c.domain, 'path': c.path, 'secure': c.secure}
            for c in self.jar
        ]
        cache[f'{self.base}|{username}'] = {'ts': int(time.time()), 'csrf': self.csrf, 'cookies': cookies}
        write_json(SESSION_CACHE, cache, mode=0o600)

    def _login(self, username, password):
        self.jar.clear()
        self.csrf = ''
        login_path = '/api/auth/login' if self.flavor == 'unifi-os' else '/api/login'
        payload = {'username': username, 'password': password}
        if self.flavor == 'unifi-os':
            payload['rememberMe'] = False
        st, hdrs, raw = http_raw(
            f'{self.base}{login_path}', method='POST', body=payload,
            timeout=6, verify_tls=self.verify_tls, opener=self.opener,
        )
        if st not in (200, 204):
            msg = raw
            parsed = parse_json(raw)
            if isinstance(parsed, dict):
                msg = parsed.get('message') or (parsed.get('meta') or {}).get('msg') or parsed.get('error') or raw
            raise PermissionError(f'UniFi login failed ({st}): {str(msg)[:120]}')
        for k, v in hdrs.items():
            if k.lower() in ('x-csrf-token', 'x-updated-csrf-token') and v:
                self.csrf = v
        self._save_cookies(username)

    def _get_json(self, path, headers=None, use_opener=True):
        hdrs = dict(headers or {})
        if self.csrf:
            hdrs.setdefault('X-CSRF-Token', self.csrf)
        st, _h, raw = http_raw(
            f'{self.base}{path}', headers=hdrs, timeout=8, verify_tls=self.verify_tls,
            opener=self.opener if use_opener else None,
        )
        if st in (401, 403):
            raise PermissionError(f'HTTP {st}')
        if st == 404:
            raise FileNotFoundError(f'HTTP 404: {path}')
        if st >= 400:
            raise RuntimeError(f'HTTP {st}: {raw[:120]}')
        data = parse_json(raw)
        if data is None:
            raise RuntimeError(f'Invalid JSON from {path}')
        return data

    def _post_json(self, path, payload, headers=None, use_opener=True):
        hdrs = dict(headers or {})
        if self.csrf:
            hdrs.setdefault('X-CSRF-Token', self.csrf)
        st, hdr_out, raw = http_raw(
            f'{self.base}{path}', method='POST', headers=hdrs, body=payload,
            timeout=8, verify_tls=self.verify_tls, opener=self.opener if use_opener else None,
        )
        for k, v in hdr_out.items():
            if k.lower() in ('x-csrf-token', 'x-updated-csrf-token') and v:
                self.csrf = v
        if st in (401, 403):
            raise PermissionError(f'HTTP {st}')
        if st == 404:
            raise FileNotFoundError(f'HTTP 404: {path}')
        if st >= 400:
            parsed = parse_json(raw)
            msg = (parsed.get('meta') or {}).get('msg') if isinstance(parsed, dict) else raw
            raise RuntimeError(f'HTTP {st}: {str(msg or raw)[:120]}')
        return parse_json(raw) or {}

    def _put_json(self, path, payload, headers=None, use_opener=True):
        hdrs = dict(headers or {})
        if self.csrf:
            hdrs.setdefault('X-CSRF-Token', self.csrf)
        st, hdr_out, raw = http_raw(
            f'{self.base}{path}', method='PUT', headers=hdrs, body=payload,
            timeout=8, verify_tls=self.verify_tls, opener=self.opener if use_opener else None,
        )
        for k, v in hdr_out.items():
            if k.lower() in ('x-csrf-token', 'x-updated-csrf-token') and v:
                self.csrf = v
        if st in (401, 403):
            raise PermissionError(f'HTTP {st}')
        if st == 404:
            raise FileNotFoundError(f'HTTP 404: {path}')
        if st >= 400:
            parsed = parse_json(raw)
            msg = (parsed.get('meta') or {}).get('msg') if isinstance(parsed, dict) else raw
            raise RuntimeError(f'HTTP {st}: {str(msg or raw)[:120]}')
        return parse_json(raw) or {}

    def _api_call(self, cfg, method, path, payload=None):
        mode = (cfg.get('auth_mode') or 'auto').lower()
        has_key = bool(cfg.get('api_key'))
        has_local = bool(cfg.get('username') and cfg.get('password'))
        fn = self._get_json if method == 'GET' else (self._put_json if method == 'PUT' else self._post_json)
        if mode in ('auto', 'api_key') and has_key:
            hdrs = {'X-API-KEY': cfg['api_key']}
            try:
                return fn(path, hdrs, use_opener=False) if method == 'GET' else fn(path, payload, headers=hdrs, use_opener=False)
            except (PermissionError, FileNotFoundError):
                if mode == 'api_key' or not has_local:
                    raise
        if mode in ('auto', 'local') and has_local:
            self._ensure_local_session(cfg['username'], cfg['password'])
            try:
                return fn(path) if method == 'GET' else fn(path, payload)
            except PermissionError:
                self._login(cfg['username'], cfg['password'])
                return fn(path) if method == 'GET' else fn(path, payload)
        raise ValueError('Configure an API key or a local UniFi username and password')

    def _ensure_local_session(self, username, password):
        if not self._load_cookies(username):
            self._login(username, password)

    def fetch_sites(self, cfg):
        mode = (cfg.get('auth_mode') or 'auto').lower()
        has_key = bool(cfg.get('api_key'))
        has_local = bool(cfg.get('username') and cfg.get('password'))
        if mode in ('auto', 'api_key') and has_key:
            hdrs = {'X-API-KEY': cfg['api_key']}
            try:
                doc = self._get_json(f'{self.prefix}/api/self/sites', headers=hdrs, use_opener=False)
                return [{'name': str(s.get('name') or ''), 'desc': str(s.get('desc') or s.get('name') or '')}
                        for s in (doc.get('data') or []) if s.get('name')]
            except Exception:
                try:
                    doc = self._get_json(f'{self.prefix}/integration/v1/sites', headers=hdrs, use_opener=False)
                    return [{'name': str(s.get('internalReference') or s.get('name') or ''),
                             'desc': str(s.get('name') or s.get('internalReference') or '')}
                            for s in (doc.get('data') or []) if s.get('internalReference') or s.get('name')]
                except Exception:
                    if mode == 'api_key':
                        raise
        if mode in ('auto', 'local') and has_local:
            self._ensure_local_session(cfg['username'], cfg['password'])
            try:
                doc = self._get_json(f'{self.prefix}/api/self/sites')
            except PermissionError:
                self._login(cfg['username'], cfg['password'])
                doc = self._get_json(f'{self.prefix}/api/self/sites')
            return [{'name': str(s.get('name') or ''), 'desc': str(s.get('desc') or s.get('name') or '')}
                    for s in (doc.get('data') or []) if s.get('name')]
        raise ValueError('Configure an API key or a local UniFi username and password')

    def run_command(self, cfg, cmd_name, mac):
        endpoints = {
            'locate': ('devmgr', {'cmd': 'set-locate', 'mac': mac}),
            'unlocate': ('devmgr', {'cmd': 'unset-locate', 'mac': mac}),
            'restart': ('devmgr', {'cmd': 'restart', 'mac': mac}),
            'rf_scan': ('devmgr', {'cmd': 'spectrum-scan', 'mac': mac}),
            'upgrade': ('devmgr', {'cmd': 'upgrade', 'mac': mac}),
            'reconnect': ('stamgr', {'cmd': 'kick-sta', 'mac': mac}),
            'block_sta': ('stamgr', {'cmd': 'block-sta', 'mac': mac}),
            'unblock_sta': ('stamgr', {'cmd': 'unblock-sta', 'mac': mac}),
            'authorize_guest': ('stamgr', {'cmd': 'authorize-guest', 'mac': mac}),
            'unauthorize_guest': ('stamgr', {'cmd': 'unauthorize-guest', 'mac': mac}),
        }
        if cmd_name not in endpoints:
            raise ValueError(f'Unsupported UniFi action: {cmd_name}')
        mgr, payload = endpoints[cmd_name]
        path = f'{self.prefix}/api/s/{self.site}/cmd/{mgr}'
        mode = (cfg.get('auth_mode') or 'auto').lower()
        has_key = bool(cfg.get('api_key'))
        has_local = bool(cfg.get('username') and cfg.get('password'))
        if mode in ('auto', 'api_key') and has_key:
            try:
                return self._post_json(path, payload, headers={'X-API-KEY': cfg['api_key']}, use_opener=False)
            except (PermissionError, FileNotFoundError):
                if mode == 'api_key' or not has_local:
                    raise
        if mode in ('auto', 'local') and has_local:
            self._ensure_local_session(cfg['username'], cfg['password'])
            try:
                return self._post_json(path, payload)
            except PermissionError:
                self._login(cfg['username'], cfg['password'])
                return self._post_json(path, payload)
        raise ValueError('Configure an API key or a local UniFi username and password')

    def fetch_events(self, cfg, limit=30):
        path = f'{self.prefix}/api/s/{self.site}/stat/event?_limit={int(limit)}'
        mode = (cfg.get('auth_mode') or 'auto').lower()
        has_key = bool(cfg.get('api_key'))
        has_local = bool(cfg.get('username') and cfg.get('password'))
        raw = []
        if mode in ('auto', 'api_key') and has_key:
            try:
                raw = self._get_json(path, headers={'X-API-KEY': cfg['api_key']}, use_opener=False).get('data') or []
            except Exception:
                if mode == 'api_key' or not has_local:
                    raw = []
        if not raw and mode in ('auto', 'local') and has_local:
            self._ensure_local_session(cfg['username'], cfg['password'])
            try:
                raw = self._get_json(path).get('data') or []
            except PermissionError:
                self._login(cfg['username'], cfg['password'])
                raw = self._get_json(path).get('data') or []
        events = []
        for ev in raw[:limit]:
            if not isinstance(ev, dict):
                continue
            events.append({
                'time': int(ev.get('time') or 0),
                'key': str(ev.get('key') or ''),
                'msg': str(ev.get('msg') or ''),
                'subsystem': str(ev.get('subsystem') or ''),
                'ap': norm_mac(ev.get('ap')),
                'user': norm_mac(ev.get('user')),
                'ssid': str(ev.get('ssid') or ''),
            })
        return events

    def fetch_manage(self, cfg):
        wlans_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/wlanconf').get('data') or []
        devs_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
        try:
            settings_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/setting').get('data') or []
        except Exception:
            settings_raw = []
        try:
            ug_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/usergroup').get('data') or []
        except Exception:
            ug_raw = []
        try:
            vouchers_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/voucher').get('data') or []
        except Exception:
            vouchers_raw = []
        try:
            spec_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/spectrumscan').get('data') or []
        except Exception:
            spec_raw = []
        wlans = []
        for w in wlans_raw:
            if not isinstance(w, dict) or not w.get('_id'):
                continue
            sched_list = w.get('schedule_with_duration') or w.get('schedule') or []
            wlans.append({
                'id': str(w['_id']),
                'name': str(w.get('name') or ''),
                'enabled': bool(w.get('enabled', True)),
                'security': str(w.get('security') or 'wpapsk'),
                'wpa_mode': str(w.get('wpa_mode') or 'wpa2'),
                'wpa3_support': bool(w.get('wpa3_support')),
                'pmf_mode': str(w.get('pmf_mode') or 'disabled'),
                'hide_ssid': bool(w.get('hide_ssid')),
                'vlan_enabled': bool(w.get('vlan_enabled')),
                'vlan': int(w.get('vlan') or 0) if w.get('vlan') else None,
                'is_guest': bool(w.get('is_guest')),
                'fast_roaming_enabled': bool(w.get('fast_roaming_enabled')),
                'uapsd_enabled': bool(w.get('uapsd_enabled')),
                'bss_transition': bool(w.get('bss_transition', True)),
                'mac_filter_enabled': bool(w.get('mac_filter_enabled')),
                'mac_filter_policy': str(w.get('mac_filter_policy') or 'allow'),
                'mac_filter_list': [m for m in (norm_mac(x) for x in (w.get('mac_filter_list') or [])) if m],
                'wlan_bands': [b for b in (w.get('wlan_bands') or []) if b in ('2g', '5g', '6g')],
                'usergroup_id': str(w.get('usergroup_id') or ''),
                'schedule_enabled': bool(w.get('schedule_enabled')),
                'schedule': sched_list if isinstance(sched_list, list) else [],
                'has_passphrase': bool(w.get('x_passphrase')),
            })
        aps = []
        for d in devs_raw:
            if not isinstance(d, dict) or not d.get('_id'):
                continue
            kind = _infra_kind(d.get('type')) or 'ap'
            if kind not in ('ap', 'switch'):
                continue
            rt_stats = {str((r or {}).get('radio') or ''): r for r in (d.get('radio_table_stats') or []) if isinstance(r, dict)}
            radios = []
            for r in d.get('radio_table') or []:
                if not isinstance(r, dict):
                    continue
                rk = str(r.get('radio') or '')
                st = rt_stats.get(rk, {})
                radios.append({
                    'radio': rk,
                    'band': _radio_band(rk),
                    'channel': str(r.get('channel') if r.get('channel') is not None else 'auto'),
                    'ht': str(r.get('ht') or '20'),
                    'tx_power_mode': str(r.get('tx_power_mode') or 'auto'),
                    'cur_channel': st.get('channel'),
                    'cu_total': st.get('cu_total'),
                    'cu_self_rx': st.get('cu_self_rx'),
                    'cu_self_tx': st.get('cu_self_tx'),
                    'tx_power': st.get('tx_power'),
                    'dfs': bool(st.get('dfs')),
                })
            up = d.get('uplink') if isinstance(d.get('uplink'), dict) else {}
            aps.append({
                'id': str(d['_id']),
                'mac': norm_mac(d.get('mac')),
                'name': str(d.get('name') or d.get('model') or ''),
                'model': str(d.get('model') or ''),
                'version': str(d.get('version') or ''),
                'upgradable': bool(d.get('upgradable')),
                'upgrade_to_firmware': str(d.get('upgrade_to_firmware') or ''),
                'uplink_type': str(up.get('type') or 'wire').lower(),
                'uplink_speed': int(up.get('speed') or 0),
                'kind': kind,
                'online': int(d.get('state') or 0) == 1,
                'led_override': str(d.get('led_override') or 'default'),
                'radios': radios,
            })
        vouchers = []
        for v in vouchers_raw[:50]:
            if not isinstance(v, dict) or not v.get('code'):
                continue
            vouchers.append({
                'id': str(v.get('_id') or ''),
                'code': str(v.get('code') or ''),
                'duration': int(v.get('duration') or 0),
                'quota': int(v.get('quota') or 1),
                'used': int(v.get('used') or 0),
                'qos_rate_max_down': int(v.get('qos_rate_max_down') or 0),
                'qos_rate_max_up': int(v.get('qos_rate_max_up') or 0),
                'note': str(v.get('note') or ''),
                'create_time': int(v.get('create_time') or 0),
            })
        spectrum = []
        for sp in spec_raw[:40]:
            if not isinstance(sp, dict) or not sp.get('channel'):
                continue
            spectrum.append({
                'channel': int(sp.get('channel') or 0),
                'band': _radio_band(sp.get('radio')),
                'utilization': int(sp.get('utilization') or sp.get('cu_total') or 0),
                'interference': int(sp.get('interference') or 0),
                'bss_count': int(sp.get('num_bss') or len(sp.get('bss_list') or [])),
                'ap_mac': norm_mac(sp.get('ap_mac') or sp.get('mac')),
            })
        site_cfg = {'led_enabled': None, 'auto_upgrade': None, 'mesh_enabled': None}
        for s in settings_raw:
            if not isinstance(s, dict):
                continue
            key = s.get('key')
            if key == 'mgmt':
                site_cfg['led_enabled'] = bool(s.get('led_enabled', True))
                site_cfg['auto_upgrade'] = bool(s.get('auto_upgrade', False))
            elif key == 'connectivity':
                site_cfg['mesh_enabled'] = bool(s.get('enabled', False))
        usergroups = []
        for ug in ug_raw:
            if not isinstance(ug, dict) or not ug.get('_id'):
                continue
            usergroups.append({
                'id': str(ug['_id']),
                'name': str(ug.get('name') or 'Default'),
                'qos_rate_max_down': int(ug.get('qos_rate_max_down') or -1),
                'qos_rate_max_up': int(ug.get('qos_rate_max_up') or -1),
            })
        return {
            'wlans': wlans, 'devices': aps, 'site_settings': site_cfg,
            'usergroups': usergroups, 'vouchers': vouchers, 'spectrum': spectrum,
        }

    def apply_command(self, cfg, cmd):
        op = cmd.get('op')
        if op == 'wlan_save':
            wid = str(cmd.get('id') or '').strip()
            if not re.match(r'^[0-9a-f]{16,32}$', wid, re.I):
                raise ValueError('Invalid WLAN ID')
            wlans = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/wlanconf').get('data') or []
            cur = next((w for w in wlans if str(w.get('_id')) == wid), None)
            if not cur:
                raise ValueError('WLAN not found')
            body = {}
            if 'name' in cmd:
                nm = str(cmd['name']).strip()
                if not nm or len(nm) > 32:
                    raise ValueError('SSID name must be 1 to 32 characters')
                body['name'] = nm
            if 'enabled' in cmd:
                body['enabled'] = bool(cmd['enabled'])
            if 'hide_ssid' in cmd:
                body['hide_ssid'] = bool(cmd['hide_ssid'])
            if 'vlan_enabled' in cmd:
                body['vlan_enabled'] = bool(cmd['vlan_enabled'])
            if cmd.get('vlan_enabled') and cmd.get('vlan'):
                v = int(cmd['vlan'])
                if v < 2 or v > 4094:
                    raise ValueError('VLAN ID must be between 2 and 4094')
                body['vlan'] = str(v)
            if cmd.get('passphrase'):
                pw = str(cmd['passphrase'])
                if len(pw) < 8 or len(pw) > 63:
                    raise ValueError('Wi-Fi passphrase must be 8 to 63 characters')
                body['x_passphrase'] = pw
            if 'pmf_mode' in cmd and cmd['pmf_mode'] in ('disabled', 'optional', 'required'):
                body['pmf_mode'] = cmd['pmf_mode']
            if 'wpa3_support' in cmd:
                body['wpa3_support'] = bool(cmd['wpa3_support'])
            if 'is_guest' in cmd:
                body['is_guest'] = bool(cmd['is_guest'])
            if 'fast_roaming_enabled' in cmd:
                body['fast_roaming_enabled'] = bool(cmd['fast_roaming_enabled'])
            if 'uapsd_enabled' in cmd:
                body['uapsd_enabled'] = bool(cmd['uapsd_enabled'])
            if 'bss_transition' in cmd:
                body['bss_transition'] = bool(cmd['bss_transition'])
            if 'mac_filter_enabled' in cmd:
                body['mac_filter_enabled'] = bool(cmd['mac_filter_enabled'])
            if 'mac_filter_policy' in cmd and cmd['mac_filter_policy'] in ('allow', 'deny'):
                body['mac_filter_policy'] = cmd['mac_filter_policy']
            if isinstance(cmd.get('mac_filter_list'), list):
                body['mac_filter_list'] = [m for m in (norm_mac(x) for x in cmd['mac_filter_list']) if m][:128]
            if isinstance(cmd.get('wlan_bands'), list):
                bands = [b for b in cmd['wlan_bands'] if b in ('2g', '5g', '6g')]
                if bands:
                    body['wlan_bands'] = bands
            if 'usergroup_id' in cmd and re.match(r'^[0-9a-f]{16,32}$', str(cmd['usergroup_id'] or ''), re.I):
                body['usergroup_id'] = str(cmd['usergroup_id'])
            if 'schedule_enabled' in cmd:
                body['schedule_enabled'] = bool(cmd['schedule_enabled'])
            if isinstance(cmd.get('schedule'), list):
                sched = [str(s).strip() for s in cmd['schedule'] if isinstance(s, str) and re.match(r'^(mon|tue|wed|thu|fri|sat|sun)\|[0-9]{4}-[0-9]{4}$', s.strip(), re.I)]
                body['schedule_with_duration'] = sched
            return self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/wlanconf/{wid}', body)

        if op == 'device_save':
            mac = norm_mac(cmd.get('mac'))
            if not mac:
                raise ValueError('Invalid device MAC')
            devs = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
            cur = next((d for d in devs if norm_mac(d.get('mac')) == mac), None)
            if not cur or not cur.get('_id'):
                raise ValueError('UniFi device not found')
            did = str(cur['_id'])
            body = {}
            if 'name' in cmd:
                nm = str(cmd['name']).strip()
                if not nm or len(nm) > 64:
                    raise ValueError('Device name must be 1 to 64 characters')
                body['name'] = nm
            if cmd.get('led_override') in ('default', 'on', 'off'):
                body['led_override'] = cmd['led_override']
            if isinstance(cmd.get('radios'), list) and isinstance(cur.get('radio_table'), list):
                by_radio = {str(r.get('radio')): r for r in cmd['radios'] if isinstance(r, dict) and r.get('radio')}
                new_rt = []
                for rt in cur['radio_table']:
                    rk = str((rt or {}).get('radio') or '')
                    upd = dict(rt)
                    if rk in by_radio:
                        patch = by_radio[rk]
                        if 'channel' in patch:
                            ch = str(patch['channel']).strip().lower()
                            upd['channel'] = 'auto' if ch in ('', 'auto') else int(ch)
                        if str(patch.get('ht') or '') in ('20', '40', '80', '160'):
                            upd['ht'] = int(patch['ht'])
                        if patch.get('tx_power_mode') in ('auto', 'low', 'medium', 'high'):
                            upd['tx_power_mode'] = patch['tx_power_mode']
                    new_rt.append(upd)
                body['radio_table'] = new_rt
            return self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/device/{did}', body)

        if op == 'client_save':
            mac = norm_mac(cmd.get('mac'))
            if not mac:
                raise ValueError('Invalid client MAC')
            users = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/user').get('data') or []
            cur = next((u for u in users if norm_mac(u.get('mac')) == mac), None)
            if not cur or not cur.get('_id'):
                raise ValueError('Client not found in UniFi known users')
            uid = str(cur['_id'])
            body = {}
            if 'name' in cmd:
                body['name'] = str(cmd['name']).strip()[:64]
            if 'note' in cmd:
                body['note'] = str(cmd['note']).strip()[:256]
            if 'usergroup_id' in cmd:
                ug_id = str(cmd['usergroup_id'] or '').strip()
                if ug_id == '' or re.match(r'^[0-9a-f]{16,32}$', ug_id, re.I):
                    body['usergroup_id'] = ug_id
            if 'use_fixedip' in cmd:
                use_fix = bool(cmd['use_fixedip'])
                body['use_fixedip'] = use_fix
                if use_fix:
                    fip = str(cmd.get('fixed_ip') or '').strip()
                    try:
                        ipaddress.IPv4Address(fip)
                    except ValueError as e:
                        raise ValueError('Invalid IPv4 address for Fixed IP') from e
                    body['fixed_ip'] = fip
            return self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/user/{uid}', body)

        if op == 'usergroup_save':
            ug_id = str(cmd.get('id') or '').strip()
            nm = str(cmd.get('name') or '').strip()[:64]
            if not nm:
                raise ValueError('Profile name is required')
            down = int(cmd.get('qos_rate_max_down') or -1)
            up = int(cmd.get('qos_rate_max_up') or -1)
            body = {'name': nm, 'qos_rate_max_down': down, 'qos_rate_max_up': up}
            if ug_id:
                if not re.match(r'^[0-9a-f]{16,32}$', ug_id, re.I):
                    raise ValueError('Invalid profile ID')
                return self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/usergroup/{ug_id}', body)
            return self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/rest/usergroup', body)

        if op == 'site_save':
            res = {}
            settings_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/setting').get('data') or []
            by_key = {s.get('key'): s for s in settings_raw if isinstance(s, dict)}
            if 'led_enabled' in cmd or 'auto_upgrade' in cmd:
                mgmt = by_key.get('mgmt')
                if mgmt and mgmt.get('_id'):
                    p = {}
                    if 'led_enabled' in cmd:
                        p['led_enabled'] = bool(cmd['led_enabled'])
                    if 'auto_upgrade' in cmd:
                        p['auto_upgrade'] = bool(cmd['auto_upgrade'])
                    res['mgmt'] = self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/setting/mgmt/{mgmt["_id"]}', p)
            if 'mesh_enabled' in cmd:
                conn = by_key.get('connectivity')
                if conn and conn.get('_id'):
                    res['connectivity'] = self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/setting/connectivity/{conn["_id"]}',
                                                         {'enabled': bool(cmd['mesh_enabled'])})
            return res

        if op == 'sync_names':
            names = cmd.get('names') if isinstance(cmd.get('names'), dict) else {}
            users = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/rest/user').get('data') or []
            devs = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
            by_user = {norm_mac(u.get('mac')): u for u in users if norm_mac(u.get('mac')) and u.get('_id')}
            by_dev = {norm_mac(d.get('mac')): d for d in devs if norm_mac(d.get('mac')) and d.get('_id')}
            updated = 0
            for raw_m, nm in names.items():
                m = norm_mac(raw_m)
                nm = str(nm or '').strip()[:64]
                if not m or not nm:
                    continue
                if m in by_dev and by_dev[m].get('name') != nm:
                    self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/device/{by_dev[m]["_id"]}', {'name': nm})
                    updated += 1
                elif m in by_user and by_user[m].get('name') != nm:
                    self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/user/{by_user[m]["_id"]}', {'name': nm})
                    updated += 1
            return {'updated': updated}

        if op == 'poe_cycle':
            mac = norm_mac(cmd.get('mac'))
            port_idx = int(cmd.get('port_idx') or 0)
            if not mac or port_idx < 1 or port_idx > 128:
                raise ValueError('Invalid switch MAC or port_idx')
            return self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/cmd/devmgr',
                                  {'cmd': 'power-cycle', 'mac': mac, 'port_idx': port_idx})

        if op == 'port_set':
            mac = norm_mac(cmd.get('mac'))
            port_idx = int(cmd.get('port_idx') or 0)
            poe_mode = str(cmd.get('poe_mode') or '').lower()
            if not mac or port_idx < 1 or port_idx > 128 or poe_mode not in ('auto', 'off', 'pasv24', 'passthrough'):
                raise ValueError('Invalid switch port settings')
            devs = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
            cur = next((d for d in devs if norm_mac(d.get('mac')) == mac), None)
            if not cur or not cur.get('_id'):
                raise ValueError('Switch not found')
            overrides = [dict(o) for o in (cur.get('port_overrides') or []) if isinstance(o, dict)]
            hit = next((o for o in overrides if int(o.get('port_idx') or 0) == port_idx), None)
            if hit:
                hit['poe_mode'] = poe_mode
            else:
                overrides.append({'port_idx': port_idx, 'poe_mode': poe_mode})
            return self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/device/{cur["_id"]}',
                                  {'port_overrides': overrides})

        if op == 'auto_optimize_channels':
            devs = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
            try:
                spec_raw = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/spectrumscan').get('data') or []
            except Exception:
                spec_raw = []
            spec_util = {}
            for sp in spec_raw:
                ch = int((sp or {}).get('channel') or 0)
                if ch:
                    spec_util[ch] = max(spec_util.get(ch, 0), int(sp.get('utilization') or 0))
            pool_2g = [1, 6, 11]
            pool_5g = [36, 44, 149, 157, 40, 48]
            used_2g, used_5g = set(), set()
            updated = []
            for d in devs:
                if _infra_kind((d or {}).get('type')) != 'ap' or not d.get('_id'):
                    continue
                new_rt = []
                changed_ap = False
                for rt in d.get('radio_table') or []:
                    upd = dict(rt)
                    rk = str(rt.get('radio') or '')
                    if rk == 'ng':
                        cands = sorted(pool_2g, key=lambda ch: (1 if ch in used_2g else 0, spec_util.get(ch, 0)))
                        upd['channel'] = cands[0]
                        used_2g.add(cands[0])
                        changed_ap = True
                    elif rk == 'na':
                        cands = sorted(pool_5g, key=lambda ch: (1 if ch in used_5g else 0, spec_util.get(ch, 0)))
                        upd['channel'] = cands[0]
                        used_5g.add(cands[0])
                        changed_ap = True
                    new_rt.append(upd)
                if changed_ap:
                    self._api_call(cfg, 'PUT', f'{self.prefix}/api/s/{self.site}/rest/device/{d["_id"]}', {'radio_table': new_rt})
                    updated.append({'mac': norm_mac(d.get('mac')), 'name': str(d.get('name') or d.get('model') or '')})
            return {'updated': len(updated), 'devices': updated}

        if op == 'rolling_upgrade':
            devs = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
            targets = [norm_mac(m) for m in (cmd.get('macs') or []) if norm_mac(m)]
            started = []
            for d in devs:
                m = norm_mac((d or {}).get('mac'))
                if not m or (targets and m not in targets) or (not targets and not d.get('upgradable')):
                    continue
                self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/cmd/devmgr', {'cmd': 'upgrade', 'mac': m})
                started.append(m)
            return {'upgrading': started}

        if op == 'create_voucher':
            count = max(1, min(20, int(cmd.get('count') or 1)))
            expire = max(5, min(525600, int(cmd.get('expire') or 1440)))
            quota = max(0, min(100, int(cmd.get('quota') or 1)))
            body = {'cmd': 'create-voucher', 'n': count, 'expire': expire, 'quota': quota}
            if cmd.get('down') and int(cmd['down']) > 0:
                body['down'] = int(cmd['down'])
            if cmd.get('up') and int(cmd['up']) > 0:
                body['up'] = int(cmd['up'])
            if cmd.get('note'):
                body['note'] = str(cmd['note']).strip()[:64]
            self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/cmd/hotspot', body)
            vouchers = self._api_call(cfg, 'GET', f'{self.prefix}/api/s/{self.site}/stat/voucher').get('data') or []
            return {'created': count, 'latest': [{'code': str(v.get('code') or ''), 'duration': int(v.get('duration') or 0)} for v in vouchers[:count]]}

        if op == 'delete_voucher':
            vid = str(cmd.get('id') or '').strip()
            if not re.match(r'^[0-9a-f]{16,32}$', vid, re.I):
                raise ValueError('Invalid voucher ID')
            return self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/cmd/hotspot',
                                  {'cmd': 'delete-voucher', '_id': vid})

        if op == 'backup_trigger':
            return self._api_call(cfg, 'POST', f'{self.prefix}/api/s/{self.site}/cmd/backup', {'cmd': 'backup'})

        raise ValueError(f'Unsupported UniFi command: {op}')

    def fetch_classic_with_local(self, username, password):
        if not self._load_cookies(username):
            self._login(username, password)
        try:
            devices = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
        except PermissionError:
            self._login(username, password)
            devices = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/device').get('data') or []
        clients = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/sta').get('data') or []
        try:
            known = self._get_json(f'{self.prefix}/api/s/{self.site}/rest/user').get('data') or []
        except Exception:
            known = []
        try:
            rogues = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/rogueap').get('data') or []
        except Exception:
            rogues = []
        return normalize_classic(devices, clients, known, raw_rogues=rogues)

    def fetch_with_api_key(self, api_key):
        hdrs = {'X-API-KEY': api_key}
        # First try Classic API (richer fields like signal, channel, essid, sw_port)
        try:
            devices = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/device', headers=hdrs, use_opener=False).get('data') or []
            clients = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/sta', headers=hdrs, use_opener=False).get('data') or []
            try:
                known = self._get_json(f'{self.prefix}/api/s/{self.site}/rest/user', headers=hdrs, use_opener=False).get('data') or []
            except Exception:
                known = []
            try:
                rogues = self._get_json(f'{self.prefix}/api/s/{self.site}/stat/rogueap', headers=hdrs, use_opener=False).get('data') or []
            except Exception:
                rogues = []
            return normalize_classic(devices, clients, known, raw_rogues=rogues)
        except (PermissionError, FileNotFoundError):
            pass

        # Fallback: Official Integration API v1
        sites_doc = self._get_json(f'{self.prefix}/integration/v1/sites', headers=hdrs, use_opener=False)
        sites = sites_doc.get('data') or []
        site_id = ''
        for s in sites:
            ref = str(s.get('internalReference') or '').lower()
            sname = str(s.get('name') or '').lower()
            if self.site.lower() in (ref, sname, str(s.get('id') or '').lower()):
                site_id = str(s.get('id') or '')
                break
        if not site_id and sites:
            site_id = str(sites[0].get('id') or '')
        if not site_id:
            raise RuntimeError(f'UniFi site "{self.site}" not found in Integration API')

        devices = self._paginate_v1(f'{self.prefix}/integration/v1/sites/{site_id}/devices', hdrs)
        clients = self._paginate_v1(f'{self.prefix}/integration/v1/sites/{site_id}/clients', hdrs)
        return normalize_integration(devices, clients)

    def _paginate_v1(self, path, hdrs):
        items = []
        offset = 0
        limit = 200
        for _ in range(25):
            doc = self._get_json(f'{path}?offset={offset}&limit={limit}', headers=hdrs, use_opener=False)
            batch = doc.get('data') or []
            items.extend(batch)
            total = doc.get('totalCount')
            if len(batch) < limit or (isinstance(total, int) and len(items) >= total):
                break
            offset += limit
        return items


def _infra_kind(dtype):
    t = str(dtype or '').lower()
    if t in ('uap', 'ap') or 'uap' in t or 'accesspoint' in t:
        return 'ap'
    if t in ('usw', 'switch') or 'usw' in t or 'switch' in t:
        return 'switch'
    if t in ('ugw', 'udm', 'uxg', 'ucg', 'router', 'gateway'):
        return 'router'
    return ''


def _radio_band(radio):
    r = str(radio or '').lower()
    if r in ('ng', 'b', 'g', 'n', '2g', '2.4g'):
        return '2.4G'
    if r in ('na', 'a', 'ac', 'ax', '5g'):
        return '5G'
    if r in ('6e', '6g', 'be'):
        return '6G'
    return ''


def _norm_rssi_dbm(val):
    """Normalize UniFi signal (-30..-95 dBm) or positive SNR rssi (1..75 -> SNR-95 dBm)."""
    try:
        v = int(val)
    except (TypeError, ValueError):
        return None
    if -100 <= v <= -20:
        return v
    if 1 <= v <= 75:
        return max(-95, min(-20, v - 95))
    return None


def normalize_classic(raw_devices, raw_clients, raw_known, raw_rogues=None):
    """Normalize UniFi Classic API stat/device + stat/sta + rest/user (+ rogueap) into {mac: device}."""
    out_devs = {}
    bssid_to_ap = {}
    ap_macs = set()

    for d in raw_devices or []:
        mac = norm_mac(d.get('mac'))
        if not mac:
            continue
        kind = _infra_kind(d.get('type')) or 'ap'
        if kind == 'ap':
            ap_macs.add(mac)
            bssid_to_ap[mac] = mac
        uplink = d.get('uplink') if isinstance(d.get('uplink'), dict) else {}
        up_mac = norm_mac(uplink.get('uplink_mac'))
        up_type = str(uplink.get('type') or '').lower()
        ssids = []
        for vap in d.get('vap_table') or []:
            v = vap or {}
            essid = str(v.get('essid') or '').strip()
            if essid and essid not in ssids:
                ssids.append(essid)
            bm = norm_mac(v.get('bssid'))
            if bm and kind == 'ap':
                bssid_to_ap[bm] = mac
        radios = []
        for r in d.get('radio_table_stats') or d.get('radio_table') or []:
            if not isinstance(r, dict):
                continue
            band = _radio_band(r.get('radio'))
            ch = r.get('channel')
            if band or ch:
                radios.append({
                    'radio': str(r.get('radio') or ''),
                    'band': band,
                    'channel': ch,
                    'ht': r.get('ht'),
                    'tx_power': r.get('tx_power'),
                    'cu': r.get('cu_total'),
                    'cu_rx': r.get('cu_self_rx'),
                    'cu_tx': r.get('cu_self_tx'),
                    'dfs': bool(r.get('dfs')),
                })
        name = str(d.get('name') or '').strip()
        model = str(d.get('model') or '').strip()
        sw_ports = []
        if kind == 'switch':
            for p in d.get('port_table') or []:
                if not isinstance(p, dict) or not p.get('port_idx'):
                    continue
                sw_ports.append({
                    'port_idx': int(p['port_idx']),
                    'name': str(p.get('name') or f"Port {p['port_idx']}"),
                    'up': bool(p.get('up')),
                    'speed': int(p.get('speed') or 0),
                    'poe_enable': bool(p.get('poe_enable')),
                    'poe_power': str(p.get('poe_power') or ''),
                    'poe_mode': str(p.get('poe_mode') or ''),
                })
        out_devs[mac] = {
            'mac': mac,
            'ip': str(d.get('ip') or ''),
            'name': name or model,
            'hostname': model,
            'vendor': 'Ubiquiti',
            'model': model,
            'version': str(d.get('version') or ''),
            'upgradable': bool(d.get('upgradable')),
            'upgrade_to_firmware': str(d.get('upgrade_to_firmware') or ''),
            'uplink_type': up_type,
            'uplink_speed': int(uplink.get('speed') or 0),
            'uplink_rssi': _norm_rssi_dbm(uplink.get('rssi') if uplink.get('rssi') is not None else uplink.get('signal')),
            'neighbors': {},
            'uptime': int(d.get('uptime') or 0),
            'locating': bool(d.get('locating')),
            'satisfaction': d.get('satisfaction'),
            'radios': radios,
            'ports': sw_ports,
            'kind': kind,
            'online': int(d.get('state') or 0) == 1,
            'parent': up_mac if up_mac and up_mac != mac else '',
            'link': 'wifi' if up_type == 'wireless' else 'cable',
            'ssids': ssids,
            'clients': int(d.get('num_sta') or 0),
            'known_only': False,
        }

    # Populate AP-to-AP neighbor signal strength map from wireless uplinks, scan tables & rogueap scans
    def _record_nbr(a_mac, b_mac, dbm):
        if not a_mac or not b_mac or a_mac == b_mac or dbm is None:
            return
        if a_mac not in out_devs or b_mac not in out_devs:
            return
        for src, dst in ((a_mac, b_mac), (b_mac, a_mac)):
            nbrs = out_devs[src].setdefault('neighbors', {})
            if dst not in nbrs or dbm > nbrs[dst]:
                nbrs[dst] = dbm

    prefix_groups = {}
    for am in ap_macs:
        prefix_groups.setdefault(am[:14], []).append(am)
    unique_prefixes = {p: ms[0] for p, ms in prefix_groups.items() if len(ms) == 1}

    def _resolve_ap(raw_bssid):
        bm = norm_mac(raw_bssid)
        if not bm:
            return ''
        if bm in bssid_to_ap:
            return bssid_to_ap[bm]
        return unique_prefixes.get(bm[:14], '')

    for d in raw_devices or []:
        am = norm_mac(d.get('mac'))
        if not am or am not in ap_macs:
            continue
        upl = d.get('uplink') if isinstance(d.get('uplink'), dict) else {}
        upm = norm_mac(upl.get('uplink_mac'))
        urssi = _norm_rssi_dbm(upl.get('rssi') if upl.get('rssi') is not None else upl.get('signal'))
        if upm in ap_macs and urssi is not None:
            _record_nbr(am, upm, urssi)
        for key_tbl in ('scan_table', 'neighbor_table'):
            for sc in d.get(key_tbl) or []:
                if not isinstance(sc, dict):
                    continue
                target = _resolve_ap(sc.get('bssid') or sc.get('mac'))
                dbm = _norm_rssi_dbm(sc.get('signal') if sc.get('signal') is not None else sc.get('rssi'))
                if target and dbm is not None:
                    _record_nbr(am, target, dbm)

    for rg in raw_rogues or []:
        if not isinstance(rg, dict):
            continue
        scanner = norm_mac(rg.get('ap_mac'))
        target = _resolve_ap(rg.get('bssid'))
        dbm = _norm_rssi_dbm(rg.get('signal') if rg.get('signal') is not None else rg.get('rssi'))
        if scanner in ap_macs and target and dbm is not None:
            _record_nbr(scanner, target, dbm)

    known_map = {norm_mac(u.get('mac')): u for u in (raw_known or []) if norm_mac(u.get('mac'))}
    for c in raw_clients or []:
        mac = norm_mac(c.get('mac'))
        if not mac or mac in out_devs:
            continue
        wired = bool(c.get('is_wired'))
        ap_mac = norm_mac(c.get('ap_mac'))
        sw_mac = norm_mac(c.get('sw_mac'))
        parent = sw_mac if wired and sw_mac else (ap_mac if not wired and ap_mac else (sw_mac or ap_mac))
        name = str(c.get('name') or '').strip()
        hostname = str(c.get('hostname') or '').strip()
        km = known_map.get(mac, {})
        out_devs[mac] = {
            'mac': mac,
            'ip': str(c.get('ip') or ''),
            'name': name,
            'hostname': hostname,
            'vendor': str(c.get('oui') or ''),
            'kind': 'client',
            'online': True,
            'parent': parent if parent != mac else '',
            'link': 'cable' if wired else 'wifi',
            'essid': str(c.get('essid') or ''),
            'is_guest': bool(c.get('is_guest')),
            'authorized': bool(c.get('authorized', True)),
            'fixed_ip': str(km.get('fixed_ip') or c.get('fixed_ip') or ''),
            'use_fixedip': bool(km.get('use_fixedip', c.get('use_fixedip'))),
            'radio': str(c.get('radio') or ''),
            'band': _radio_band(c.get('radio')),
            'channel': c.get('channel'),
            'signal': c.get('signal'),
            'tx_rate': int(c.get('tx_rate') or 0),
            'rx_rate': int(c.get('rx_rate') or 0),
            'tx_retries': int(c.get('tx_retries') or 0),
            'satisfaction': c.get('satisfaction'),
            'sw_port': c.get('sw_port'),
            'usergroup_id': str(c.get('usergroup_id') or ''),
            'last_seen': int(c.get('last_seen') or 0),
            'known_only': False,
        }

    for u in raw_known or []:
        mac = norm_mac(u.get('mac'))
        if not mac or mac in out_devs:
            continue
        wired = bool(u.get('is_wired'))
        ap_mac = norm_mac(u.get('last_uplink_mac') or u.get('ap_mac'))
        sw_mac = norm_mac(u.get('sw_mac'))
        parent = sw_mac if wired and sw_mac else (ap_mac or sw_mac)
        name = str(u.get('name') or '').strip()
        hostname = str(u.get('hostname') or '').strip()
        out_devs[mac] = {
            'mac': mac,
            'ip': str(u.get('last_ip') or u.get('ip') or ''),
            'name': name,
            'hostname': hostname,
            'vendor': str(u.get('oui') or ''),
            'kind': 'client',
            'online': False,
            'parent': parent if parent != mac else '',
            'link': 'cable' if wired else ('wifi' if parent else ''),
            'essid': str(u.get('essid') or ''),
            'last_seen': int(u.get('last_seen') or 0),
            'known_only': True,
        }

    return out_devs


def normalize_integration(raw_devices, raw_clients):
    """Normalize UniFi Integration API v1 devices + clients into {mac: device}."""
    out_devs = {}
    id_to_mac = {}

    for d in raw_devices or []:
        mac = norm_mac(d.get('macAddress'))
        did = str(d.get('id') or '')
        if mac and did:
            id_to_mac[did] = mac

    for d in raw_devices or []:
        mac = norm_mac(d.get('macAddress'))
        if not mac:
            continue
        feats = [str(f).lower() for f in (d.get('features') or [])]
        kind = 'ap' if 'accesspoint' in feats else ('switch' if 'switching' in feats else (_infra_kind(d.get('model')) or 'ap'))
        up_id = str(d.get('uplinkDeviceId') or '')
        up_mac = id_to_mac.get(up_id, '')
        model = str(d.get('model') or '').strip()
        name = str(d.get('name') or '').strip()
        out_devs[mac] = {
            'mac': mac,
            'ip': str(d.get('ipAddress') or ''),
            'name': name or model,
            'hostname': model,
            'vendor': 'Ubiquiti',
            'model': model,
            'kind': kind,
            'online': str(d.get('state') or '').upper() == 'ONLINE',
            'parent': up_mac if up_mac != mac else '',
            'link': 'cable',
            'ssids': [],
            'clients': 0,
            'known_only': False,
        }

    for c in raw_clients or []:
        mac = norm_mac(c.get('macAddress'))
        if not mac or mac in out_devs:
            continue
        ctype = str(c.get('type') or '').upper()
        wired = ctype == 'WIRED'
        up_mac = id_to_mac.get(str(c.get('uplinkDeviceId') or ''), '')
        if up_mac and up_mac in out_devs:
            out_devs[up_mac]['clients'] += 1
        out_devs[mac] = {
            'mac': mac,
            'ip': str(c.get('ipAddress') or ''),
            'name': str(c.get('name') or '').strip(),
            'hostname': '',
            'vendor': '',
            'kind': 'client',
            'online': True,
            'parent': up_mac if up_mac != mac else '',
            'link': 'cable' if wired else ('wifi' if ctype == 'WIRELESS' else ''),
            'essid': '',
            'known_only': False,
        }

    return out_devs


def fetch_topology(cfg, force_discover=False):
    ctrl = resolve_controller(cfg, force_discover=force_discover)
    client = UniFiClient(ctrl, cfg)
    mode = (cfg.get('auth_mode') or 'auto').lower()
    has_key = bool(cfg.get('api_key'))
    has_local = bool(cfg.get('username') and cfg.get('password'))

    if mode == 'api_key' and not has_key:
        raise ValueError('API key authentication selected, but no API key is configured')
    if mode == 'local' and not has_local:
        raise ValueError('Local account authentication selected, but username/password are not configured')
    if not has_key and not has_local:
        raise ValueError('Configure an API key or a local UniFi username and password')

    devs = None
    auth_used = ''
    errors = []

    if mode in ('auto', 'api_key') and has_key:
        try:
            devs = client.fetch_with_api_key(cfg['api_key'])
            auth_used = 'api_key'
        except Exception as e:
            errors.append(f'API key: {e}')
            if mode == 'api_key':
                raise

    if devs is None and mode in ('auto', 'local') and has_local:
        try:
            devs = client.fetch_classic_with_local(cfg['username'], cfg['password'])
            auth_used = 'local'
        except Exception as e:
            errors.append(f'Local login: {e}')
            raise RuntimeError('; '.join(errors)) from e

    if devs is None:
        raise RuntimeError('; '.join(errors) or 'Authentication failed')

    _update_history(devs, int(time.time()))

    return {
        'ok': True,
        'enabled': True,
        'block_wifi': bool(cfg.get('block_wifi')),
        'controller': {
            'url': ctrl['url'],
            'flavor': ctrl['flavor'],
            'name': ctrl.get('name') or '',
            'hardware': ctrl.get('hardware') or '',
            'version': ctrl.get('version') or '',
            'apps': ctrl.get('apps') or [],
            'site': client.site,
            'auth': auth_used,
            'discovered': bool(ctrl.get('discovered')),
        },
        'devices': devs,
        'ts': int(time.time()),
    }


def _update_history(devs, now):
    """Track AP association start times, recent roams, and 24h hourly online/signal history."""
    hist = read_json(HISTORY_CACHE)
    hour_key = str(now // 3600)
    cutoff_hr = (now // 3600) - 24
    changed = False
    for mac, d in devs.items():
        if d.get('kind') != 'client' or d.get('known_only') or not d.get('online'):
            continue
        ap = d.get('parent') or ''
        cur = hist.get(mac) if isinstance(hist.get(mac), dict) else {}
        if ap and d.get('link') == 'wifi':
            ap_name = (devs.get(ap) or {}).get('name') or ap
            if not cur.get('ap'):
                cur = {'ap': ap, 'ap_name': ap_name, 'since': now, 'roamed_from': '', 'roamed_at': 0, 'hours': cur.get('hours', {})}
                changed = True
            elif cur.get('ap') != ap:
                cur = {
                    'ap': ap,
                    'ap_name': ap_name,
                    'since': now,
                    'roamed_from': cur.get('ap_name') or cur.get('ap') or '',
                    'roamed_at': now,
                    'hours': cur.get('hours', {}),
                }
                changed = True
            elif not cur.get('since'):
                cur['since'] = now
                changed = True
            d['ap_since'] = int(cur.get('since') or now)
            if cur.get('roamed_from') and cur.get('roamed_at') and now - int(cur['roamed_at']) < 86400 * 7:
                d['roamed_from'] = cur['roamed_from']
                d['roamed_at'] = int(cur['roamed_at'])
        hrs = cur.get('hours') if isinstance(cur.get('hours'), dict) else {}
        sig_v = d.get('signal')
        if hrs.get(hour_key) != (sig_v if isinstance(sig_v, int) else 1):
            hrs[hour_key] = sig_v if isinstance(sig_v, int) else 1
            for hk in list(hrs.keys()):
                if hk.isdigit() and int(hk) < cutoff_hr:
                    del hrs[hk]
            cur['hours'] = hrs
            changed = True
        hist[mac] = cur
        d['uptime_hist'] = [[int(hk), hrs[hk]] for hk in sorted(hrs.keys()) if hk.isdigit()][-24:]
    # prune stale entries (> 30 days since last seen)
    cutoff = now - 86400 * 30
    for m in list(hist.keys()):
        if m not in devs and int((hist[m] or {}).get('since') or 0) < cutoff:
            del hist[m]
            changed = True
    if changed:
        write_json(HISTORY_CACHE, hist, mode=0o644)


def cmd_sync():
    cfg = settings()
    if not cfg['enabled']:
        return out({'ok': True, 'enabled': False, 'controller': None, 'devices': {}})
    try:
        res = fetch_topology(cfg)
        write_json(DATA_CACHE, res, mode=0o644)
        return out(res)
    except Exception as e:
        cached = read_json(DATA_CACHE)
        if cached.get('ok') and isinstance(cached.get('devices'), dict):
            cached['stale'] = True
            cached['error'] = str(e)[:200]
            return out(cached)
        return out({'ok': False, 'enabled': True, 'error': str(e)[:200], 'devices': {}})


def cmd_test():
    cfg = settings()
    try:
        res = fetch_topology(cfg, force_discover=not bool(cfg.get('url')))
        devs = res['devices']
        aps = sum(1 for d in devs.values() if d.get('kind') == 'ap')
        switches = sum(1 for d in devs.values() if d.get('kind') == 'switch')
        clients = sum(1 for d in devs.values() if d.get('kind') == 'client' and not d.get('known_only'))
        write_json(DATA_CACHE, res, mode=0o644)
        return out({
            'ok': True,
            'controller': res['controller'],
            'counts': {'aps': aps, 'switches': switches, 'clients': clients},
        })
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:240]})


def cmd_discover():
    cfg = settings()
    _, host, _ = parse_url_target(cfg.get('url', ''))
    controllers = discover_controllers(host=host, verify_tls=cfg.get('verify_tls', False))
    return out({'ok': True, 'controllers': controllers})


def cmd_sites():
    cfg = settings()
    try:
        ctrl = resolve_controller(cfg)
        sites = UniFiClient(ctrl, cfg).fetch_sites(cfg)
        return out({'ok': True, 'sites': sites})
    except Exception as e:
        return out({'ok': False, 'sites': [], 'error': str(e)[:200]})


def cmd_action(cmd_name, raw_mac):
    mac = norm_mac(raw_mac)
    if not mac:
        return out({'ok': False, 'error': 'Invalid MAC address'})
    cfg = settings()
    if not cfg['enabled']:
        return out({'ok': False, 'error': 'UniFi integration is not enabled'})
    try:
        ctrl = resolve_controller(cfg)
        UniFiClient(ctrl, cfg).run_command(cfg, cmd_name, mac)
        if cmd_name in ('locate', 'unlocate'):
            cached = read_json(DATA_CACHE)
            if isinstance(cached.get('devices'), dict) and mac in cached['devices']:
                cached['devices'][mac]['locating'] = (cmd_name == 'locate')
                write_json(DATA_CACHE, cached, mode=0o644)
        return out({'ok': True, 'action': cmd_name, 'mac': mac})
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:200]})


def cmd_events():
    cfg = settings()
    if not cfg['enabled']:
        return out({'ok': True, 'events': []})
    try:
        ctrl = resolve_controller(cfg)
        events = UniFiClient(ctrl, cfg).fetch_events(cfg)
        return out({'ok': True, 'events': events})
    except Exception as e:
        return out({'ok': False, 'events': [], 'error': str(e)[:200]})


def cmd_manage():
    cfg = settings()
    if not cfg['enabled']:
        return out({'ok': False, 'error': 'UniFi integration is not enabled'})
    try:
        ctrl = resolve_controller(cfg)
        data = UniFiClient(ctrl, cfg).fetch_manage(cfg)
        return out({'ok': True, **data})
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:220]})


def cmd_cmd():
    cfg = settings()
    if not cfg['enabled']:
        return out({'ok': False, 'error': 'UniFi integration is not enabled'})
    payload = read_json(CMD_STAGE)
    try:
        os.remove(CMD_STAGE)
    except OSError:
        pass
    if not payload or not payload.get('op'):
        return out({'ok': False, 'error': 'No staged UniFi command found'})
    try:
        ctrl = resolve_controller(cfg)
        res = UniFiClient(ctrl, cfg).apply_command(cfg, payload)
        # invalidate data cache so next refresh sees updated names/settings
        try:
            os.remove(DATA_CACHE)
        except OSError:
            pass
        return out({'ok': True, 'op': payload['op'], 'result': res})
    except Exception as e:
        return out({'ok': False, 'error': str(e)[:220]})


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'sync'
    if cmd == 'sync':
        return cmd_sync()
    if cmd == 'test':
        return cmd_test()
    if cmd == 'discover':
        return cmd_discover()
    if cmd == 'sites':
        return cmd_sites()
    if cmd == 'events':
        return cmd_events()
    if cmd == 'manage':
        return cmd_manage()
    if cmd == 'cmd':
        return cmd_cmd()
    if cmd == 'action' and len(sys.argv) >= 4:
        return cmd_action(sys.argv[2], sys.argv[3])
    return out({'ok': False, 'error': f'unknown command: {cmd}'})


if __name__ == '__main__':
    sys.exit(main())
