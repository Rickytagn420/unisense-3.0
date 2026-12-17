#!/usr/bin/env python3
"""UniFi OS & legacy UniFi Network integration tests.

    python3 tests/test-unifi.py
"""
import http.server
import importlib.util
import json
import os
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TMP = tempfile.TemporaryDirectory()
os.environ['UNISENSE_DB'] = TMP.name

spec = importlib.util.spec_from_file_location('unifi', ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/unifi.py')
unifi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unifi)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


DEVICES = [
    {'_id': '65a1b2c3d4e5f60123456001', 'mac': 'aa:bb:cc:11:22:01', 'ip': '192.168.1.20', 'name': 'Hallway AP', 'model': 'U6-Pro',
     'version': '6.6.77', 'upgradable': True, 'upgrade_to_firmware': '6.6.82',
     'uplink': {'type': 'wire', 'speed': 1000}, 'uptime': 86400, 'locating': False, 'led_override': 'default',
     'radio_table': [{'radio': 'na', 'channel': 36, 'ht': 80, 'tx_power_mode': 'auto'}],
     'radio_table_stats': [{'radio': 'na', 'channel': 36, 'cu_total': 14}],
     'type': 'uap', 'state': 1, 'num_sta': 2, 'vap_table': [{'essid': 'HomeWiFi'}, {'essid': 'IoT'}]},
]
CLIENTS = [
    {'mac': '11:22:33:44:55:01', 'ip': '192.168.20.45', 'name': 'Living Room TV', 'hostname': 'lgtv',
     'oui': 'LG', 'is_wired': False, 'ap_mac': 'AA-BB-CC-11-22-01', 'essid': 'IoT', 'radio': 'na',
     'channel': 36, 'signal': -55, 'tx_rate': 866000, 'rx_rate': 780000, 'satisfaction': 99, 'last_seen': 1765936800},
]
KNOWN = [
    {'_id': '65a1b2c3d4e5f60123456002', 'mac': '99:88:77:66:55:44', 'last_ip': '192.168.1.99', 'name': 'Old Kindle', 'oui': 'Amazon',
     'is_wired': False, 'last_uplink_mac': 'aa:bb:cc:11:22:01', 'last_seen': 1765000000},
]
WLANS = [
    {'_id': '65a1b2c3d4e5f60123456003', 'name': 'IoT', 'enabled': True, 'security': 'wpapsk',
     'wpa_mode': 'wpa2', 'wpa3_support': False, 'pmf_mode': 'optional', 'hide_ssid': False,
     'vlan_enabled': True, 'vlan': '20'},
]
SETTINGS = [
    {'_id': '65a1b2c3d4e5f60123456004', 'key': 'mgmt', 'led_enabled': True, 'auto_upgrade': False},
    {'_id': '65a1b2c3d4e5f60123456005', 'key': 'connectivity', 'enabled': True},
]


def make_cert(cert_dir):
    cert = Path(cert_dir) / 'cert.pem'
    key = Path(cert_dir) / 'key.pem'
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=127.0.0.1'],
        check=True, capture_output=True,
    )
    return cert, key


class ThreadingHTTPS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def start_mock(flavor, cert, key, api_key='secret-key', allow_classic_key=True):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def send_json(self, code, obj, extra_headers=None):
            body = json.dumps(obj).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            ln = int(self.headers.get('Content-Length') or 0)
            body = json.loads(self.rfile.read(ln) or b'{}')
            if flavor == 'unifi-os' and self.path == '/api/auth/login':
                if body.get('username') == 'ai' and body.get('password') == 'pw':
                    self.send_json(200, {'unique_id': '1'}, {'Set-Cookie': 'TOKEN=tok123; Path=/', 'X-CSRF-Token': 'csrf123'})
                else:
                    self.send_json(401, {'message': 'Invalid credentials'})
                return
            if flavor == 'unifi-legacy' and self.path == '/api/login':
                if body.get('username') == 'ai' and body.get('password') == 'pw':
                    self.send_json(200, {'meta': {'rc': 'ok'}, 'data': []}, {'Set-Cookie': 'unifises=leg123; Path=/'})
                else:
                    self.send_json(401, {'meta': {'rc': 'error', 'msg': 'api.err.Invalid'}})
                return
            if self.path.endswith('/cmd/devmgr') and body.get('cmd') in ('set-locate', 'unset-locate', 'restart', 'spectrum-scan', 'power-cycle', 'upgrade'):
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': []})
                return
            if self.path.endswith('/rest/usergroup'):
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [body]})
                return
            if self.path.endswith('/cmd/stamgr') and body.get('cmd') in ('kick-sta', 'block-sta', 'unblock-sta', 'authorize-guest', 'unauthorize-guest'):
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': []})
                return
            if self.path.endswith('/cmd/hotspot') and body.get('cmd') in ('create-voucher', 'delete-voucher'):
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'_id': '65a1b2c3d4e5f601234560aa', 'code': '12345-67890', 'duration': 1440}]})
                return
            if self.path.endswith('/cmd/backup'):
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'url': '/dl/backup/test.unf'}]})
                return
            self.send_json(404, {'error': 'not found'})

        def do_PUT(self):
            ln = int(self.headers.get('Content-Length') or 0)
            body = json.loads(self.rfile.read(ln) or b'{}')
            if '/rest/' in self.path:
                self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [body]})
                return
            self.send_json(404, {'error': 'not found'})

        def do_GET(self):
            key_hdr = self.headers.get('X-API-KEY', '')
            cookie = self.headers.get('Cookie', '')
            if flavor == 'unifi-os':
                if self.path == '/api/system':
                    self.send_json(200, {'name': 'UOS Server', 'hardware': {'shortname': 'UOSSERVER'}, 'apps': {'network': True, 'protect': True}})
                    return
                if self.path == '/proxy/network/status':
                    self.send_json(401, {'error': {'code': 401, 'message': 'Unauthorized'}})
                    return
                authed_local = 'TOKEN=tok123' in cookie
                authed_key = (key_hdr == api_key)
                if self.path == '/proxy/network/api/self/sites' and authed_local:
                    self.send_json(200, {'data': [{'name': 'default', 'desc': 'Default Site'}]})
                    return
                if self.path.startswith('/proxy/network/api/s/default/stat/event') and authed_local:
                    self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [
                        {'time': 1765936800000, 'key': 'EVT_WU_Roam', 'msg': 'Living Room TV roamed to Hallway AP', 'ap': 'aa:bb:cc:11:22:01', 'user': '11:22:33:44:55:01', 'ssid': 'IoT'}
                    ]})
                    return
                if self.path.startswith('/proxy/network/integration/v1/'):
                    if not authed_key:
                        self.send_json(401, {'error': {'code': 401, 'message': 'Unauthorized'}})
                        return
                    if self.path == '/proxy/network/integration/v1/sites':
                        self.send_json(200, {'data': [{'id': 'site-1', 'internalReference': 'default', 'name': 'Default'}]})
                        return
                    if self.path.startswith('/proxy/network/integration/v1/sites/site-1/devices'):
                        self.send_json(200, {'data': [{'id': 'dev-1', 'macAddress': 'aa:bb:cc:11:22:01', 'ipAddress': '192.168.1.20',
                                                       'name': 'Hallway AP', 'model': 'U6-Pro', 'state': 'ONLINE', 'features': ['accessPoint']}], 'totalCount': 1})
                        return
                    if self.path.startswith('/proxy/network/integration/v1/sites/site-1/clients'):
                        self.send_json(200, {'data': [{'macAddress': '11:22:33:44:55:01', 'ipAddress': '192.168.20.45',
                                                       'name': 'Living Room TV', 'type': 'WIRELESS', 'uplinkDeviceId': 'dev-1'}], 'totalCount': 1})
                        return
                if self.path.startswith('/proxy/network/api/s/default/'):
                    if not (authed_local or (authed_key and allow_classic_key)):
                        self.send_json(401, {'meta': {'rc': 'error', 'msg': 'api.err.LoginRequired'}})
                        return
                    if self.path.endswith('/stat/device'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': DEVICES})
                        return
                    if self.path.endswith('/stat/sta'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': CLIENTS})
                        return
                    if self.path.endswith('/rest/user'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': KNOWN})
                        return
                    if self.path.endswith('/rest/wlanconf'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': WLANS})
                        return
                    if self.path.endswith('/rest/setting'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': SETTINGS})
                        return
                    if self.path.endswith('/rest/usergroup'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'_id': '65a1b2c3d4e5f60123456009', 'name': 'Default', 'qos_rate_max_down': -1, 'qos_rate_max_up': -1}]})
                        return
                    if self.path.endswith('/stat/voucher'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'_id': '65a1b2c3d4e5f601234560aa', 'code': '12345-67890', 'duration': 1440, 'quota': 1, 'used': 0}]})
                        return
                    if self.path.endswith('/stat/spectrumscan'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'channel': 36, 'radio': 'na', 'utilization': 18, 'interference': 4, 'num_bss': 2}]})
                        return
                self.send_json(404, {'error': 'not found'})
            else:
                if self.path == '/status':
                    self.send_json(200, {'meta': {'rc': 'ok', 'server_version': '7.5.187'}, 'data': []})
                    return
                authed_local = 'unifises=leg123' in cookie
                authed_key = (key_hdr == api_key) and allow_classic_key
                if self.path.startswith('/api/s/default/'):
                    if not (authed_local or authed_key):
                        self.send_json(401, {'meta': {'rc': 'error', 'msg': 'api.err.LoginRequired'}})
                        return
                    if self.path.endswith('/stat/device'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': DEVICES})
                        return
                    if self.path.endswith('/stat/sta'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': CLIENTS})
                        return
                    if self.path.endswith('/rest/user'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': KNOWN})
                        return
                    if self.path.endswith('/rest/wlanconf'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': WLANS})
                        return
                    if self.path.endswith('/rest/setting'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': SETTINGS})
                        return
                    if self.path.endswith('/rest/usergroup'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'_id': '65a1b2c3d4e5f60123456009', 'name': 'Default', 'qos_rate_max_down': -1, 'qos_rate_max_up': -1}]})
                        return
                    if self.path.endswith('/stat/voucher'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'_id': '65a1b2c3d4e5f601234560aa', 'code': '12345-67890', 'duration': 1440, 'quota': 1, 'used': 0}]})
                        return
                    if self.path.endswith('/stat/spectrumscan'):
                        self.send_json(200, {'meta': {'rc': 'ok'}, 'data': [{'channel': 36, 'radio': 'na', 'utilization': 18, 'interference': 4, 'num_bss': 2}]})
                        return
                self.send_json(404, {'error': 'not found'})

    srv = ThreadingHTTPS(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# Pure unit tests first (do not require openssl)
norm = unifi.normalize_classic(DEVICES, CLIENTS, KNOWN)
t('normalizes AP mac, kind, radios and version', norm['aa:bb:cc:11:22:01']['kind'] == 'ap' and norm['aa:bb:cc:11:22:01']['ssids'] == ['HomeWiFi', 'IoT'] and norm['aa:bb:cc:11:22:01']['radios'][0]['band'] == '5G')
t('normalizes wireless client parent, band, PHY rate and link', norm['11:22:33:44:55:01']['parent'] == 'aa:bb:cc:11:22:01' and norm['11:22:33:44:55:01']['link'] == 'wifi' and norm['11:22:33:44:55:01']['band'] == '5G' and norm['11:22:33:44:55:01']['tx_rate'] == 866000)
t('marks historical rest/user as known_only', norm['99:88:77:66:55:44']['known_only'] is True and norm['99:88:77:66:55:44']['online'] is False)
nbr_devs = [
    {'_id': 'a1', 'mac': 'aa:bb:cc:11:22:01', 'type': 'uap', 'state': 1, 'name': 'Hallway AP', 'vap_table': [{'essid': 'Home', 'bssid': 'aa:bb:cc:11:22:02'}]},
    {'_id': 'a2', 'mac': 'aa:bb:cc:11:33:01', 'type': 'uap', 'state': 1, 'name': 'Office AP', 'vap_table': [{'essid': 'Home', 'bssid': 'aa:bb:cc:11:33:02'}]},
]
nbr_norm = unifi.normalize_classic(nbr_devs, [], [], raw_rogues=[{'ap_mac': 'aa:bb:cc:11:22:01', 'bssid': 'aa:bb:cc:11:33:02', 'rssi': 34}])
t('extracts AP-to-AP neighbor signal strength from stat/rogueap',
  nbr_norm['aa:bb:cc:11:22:01']['neighbors'].get('aa:bb:cc:11:33:01') == -61 and
  nbr_norm['aa:bb:cc:11:33:01']['neighbors'].get('aa:bb:cc:11:22:01') == -61, nbr_norm)

# Live HTTPS mock tests (skip if openssl is not available, e.g. minimal Windows)
try:
    cert, key = make_cert(TMP.name)
    has_openssl = True
except Exception:
    has_openssl = False

if has_openssl:
    uos = start_mock('unifi-os', cert, key, allow_classic_key=False)
    leg = start_mock('unifi-legacy', cert, key)
    uos_url = f'https://127.0.0.1:{uos.server_address[1]}'
    leg_url = f'https://127.0.0.1:{leg.server_address[1]}'

    d_uos = unifi.detect_controller(uos_url)
    d_leg = unifi.detect_controller(leg_url)
    t('detects UniFi OS flavor, hardware + apps', d_uos and d_uos['flavor'] == 'unifi-os' and d_uos['name'] == 'UOS Server' and 'protect' in (d_uos.get('apps') or []), d_uos)
    t('detects legacy UniFi Network + version', d_leg and d_leg['flavor'] == 'unifi-legacy' and d_leg['version'] == '7.5.187', d_leg)

    res_local = unifi.fetch_topology({'enabled': True, 'url': uos_url, 'site': 'default', 'auth_mode': 'local', 'username': 'ai', 'password': 'pw', 'api_key': '', 'verify_tls': False})
    t('UniFi OS local login fetches AP + Wi-Fi client', res_local['controller']['auth'] == 'local' and res_local['devices']['11:22:33:44:55:01']['parent'] == 'aa:bb:cc:11:22:01', res_local)

    res_key = unifi.fetch_topology({'enabled': True, 'url': uos_url, 'site': 'default', 'auth_mode': 'api_key', 'username': '', 'password': '', 'api_key': 'secret-key', 'verify_tls': False})
    t('UniFi OS API key falls back to Integration API v1', res_key['controller']['auth'] == 'api_key' and res_key['devices']['11:22:33:44:55:01']['parent'] == 'aa:bb:cc:11:22:01', res_key)

    res_leg = unifi.fetch_topology({'enabled': True, 'url': leg_url, 'site': 'default', 'auth_mode': 'auto', 'username': 'ai', 'password': 'pw', 'api_key': '', 'verify_tls': False})
    t('Legacy controller auto-auth falls back to local login', res_leg['controller']['flavor'] == 'unifi-legacy' and res_leg['controller']['auth'] == 'local', res_leg)

    uos_cfg = {'enabled': True, 'url': uos_url, 'site': 'default', 'auth_mode': 'local', 'username': 'ai', 'password': 'pw', 'api_key': '', 'verify_tls': False}
    sites_res = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).fetch_sites(uos_cfg)
    t('fetch_sites lists controller sites', sites_res and sites_res[0]['name'] == 'default', sites_res)
    act_loc = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).run_command(uos_cfg, 'locate', 'aa:bb:cc:11:22:01')
    act_kick = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).run_command(uos_cfg, 'reconnect', '11:22:33:44:55:01')
    act_blk = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).run_command(uos_cfg, 'block_sta', '11:22:33:44:55:01')
    act_unblk = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).run_command(uos_cfg, 'unblock_sta', '11:22:33:44:55:01')
    act_rf = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).run_command(uos_cfg, 'rf_scan', 'aa:bb:cc:11:22:01')
    t('UniFi write commands locate, rf_scan, reconnect, block_sta + unblock_sta succeed',
      all(r.get('meta', {}).get('rc') == 'ok' for r in (act_loc, act_rf, act_kick, act_blk, act_unblk)))
    evs = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg).fetch_events(uos_cfg)
    t('fetch_events returns UniFi roam/status events', evs and evs[0]['key'] == 'EVT_WU_Roam', evs)
    uc = unifi.UniFiClient({'url': uos_url, 'flavor': 'unifi-os'}, uos_cfg)
    mg = uc.fetch_manage(uos_cfg)
    t('fetch_manage returns SSIDs, AP radios, usergroups and site settings',
      mg['wlans'][0]['name'] == 'IoT' and mg['devices'][0]['radios'][0]['channel'] == '36' and
      mg['site_settings']['mesh_enabled'] is True and mg['usergroups'][0]['name'] == 'Default', mg)
    r_wlan = uc.apply_command(uos_cfg, {'op': 'wlan_save', 'id': '65a1b2c3d4e5f60123456003', 'name': 'IoT-New', 'enabled': True, 'vlan_enabled': True, 'vlan': '20', 'fast_roaming_enabled': True, 'is_guest': False, 'mac_filter_enabled': True, 'mac_filter_policy': 'allow', 'mac_filter_list': ['11:22:33:44:55:01']})
    r_ap = uc.apply_command(uos_cfg, {'op': 'device_save', 'mac': 'aa:bb:cc:11:22:01', 'name': 'Hallway AP 2', 'led_override': 'off', 'radios': [{'radio': 'na', 'channel': '44', 'ht': '80', 'tx_power_mode': 'medium'}]})
    r_cli = uc.apply_command(uos_cfg, {'op': 'client_save', 'mac': '99:88:77:66:55:44', 'name': 'Kids Kindle', 'usergroup_id': '65a1b2c3d4e5f60123456009'})
    r_ug = uc.apply_command(uos_cfg, {'op': 'usergroup_save', 'name': 'Guest 20M', 'qos_rate_max_down': 20000, 'qos_rate_max_up': 10000})
    r_poe = uc.apply_command(uos_cfg, {'op': 'poe_cycle', 'mac': 'aa:bb:cc:11:22:09', 'port_idx': 1})
    r_site = uc.apply_command(uos_cfg, {'op': 'site_save', 'led_enabled': False, 'auto_upgrade': True, 'mesh_enabled': False})
    r_sync = uc.apply_command(uos_cfg, {'op': 'sync_names', 'names': {'aa:bb:cc:11:22:01': 'Main AP', '99:88:77:66:55:44': 'Reader'}})
    t('apply_command edits WLANs, AP radios, clients, usergroups, poe_cycle, site settings and syncs names',
      r_wlan['meta']['rc'] == 'ok' and r_ap['meta']['rc'] == 'ok' and r_cli['meta']['rc'] == 'ok' and
      r_ug['meta']['rc'] == 'ok' and r_poe['meta']['rc'] == 'ok' and r_site['mgmt']['meta']['rc'] == 'ok' and r_sync['updated'] == 2)
    act_upg = uc.run_command(uos_cfg, 'upgrade', 'aa:bb:cc:11:22:01')
    act_auth = uc.run_command(uos_cfg, 'authorize_guest', '11:22:33:44:55:01')
    r_opt = uc.apply_command(uos_cfg, {'op': 'auto_optimize_channels'})
    r_roll = uc.apply_command(uos_cfg, {'op': 'rolling_upgrade'})
    r_vch = uc.apply_command(uos_cfg, {'op': 'create_voucher', 'count': 1, 'expire': 1440, 'quota': 1})
    r_vdel = uc.apply_command(uos_cfg, {'op': 'delete_voucher', 'id': '65a1b2c3d4e5f601234560aa'})
    r_bk = uc.apply_command(uos_cfg, {'op': 'backup_trigger'})
    r_fip = uc.apply_command(uos_cfg, {'op': 'client_save', 'mac': '99:88:77:66:55:44', 'use_fixedip': True, 'fixed_ip': '192.168.1.99'})
    t('new controller actions: upgrade, authorize_guest, auto_optimize, rolling_upgrade, vouchers, backup, fixed_ip',
      act_upg['meta']['rc'] == 'ok' and act_auth['meta']['rc'] == 'ok' and r_opt['updated'] >= 1 and
      'aa:bb:cc:11:22:01' in r_roll['upgrading'] and r_vch['created'] == 1 and r_vdel['meta']['rc'] == 'ok' and
      r_bk['meta']['rc'] == 'ok' and r_fip['meta']['rc'] == 'ok' and mg['vouchers'][0]['code'] == '12345-67890' and
      mg['spectrum'][0]['channel'] == 36)
    sw_norm = unifi.normalize_classic([{
        'mac': 'aa:bb:cc:11:22:09', 'type': 'usw', 'state': 1, 'name': 'Core Switch',
        'port_table': [{'port_idx': 1, 'name': 'AP Link', 'up': True, 'speed': 2500, 'poe_enable': True, 'poe_power': '7.20'}],
    }], [], [])
    t('normalize_classic extracts switch port_table with PoE power',
      sw_norm['aa:bb:cc:11:22:09']['kind'] == 'switch' and sw_norm['aa:bb:cc:11:22:09']['ports'][0]['poe_power'] == '7.20')

    # Roaming history tracking across polls
    hdevs1 = {
        'aa:bb:cc:11:22:01': {'kind': 'ap', 'name': 'Hallway AP'},
        'aa:bb:cc:11:22:02': {'kind': 'ap', 'name': 'Office AP'},
        '11:22:33:44:55:01': {'kind': 'client', 'online': True, 'known_only': False, 'link': 'wifi', 'parent': 'aa:bb:cc:11:22:01'},
    }
    unifi._update_history(hdevs1, 1000)
    hdevs2 = {
        'aa:bb:cc:11:22:01': {'kind': 'ap', 'name': 'Hallway AP'},
        'aa:bb:cc:11:22:02': {'kind': 'ap', 'name': 'Office AP'},
        '11:22:33:44:55:01': {'kind': 'client', 'online': True, 'known_only': False, 'link': 'wifi', 'parent': 'aa:bb:cc:11:22:02'},
    }
    unifi._update_history(hdevs2, 1600)
    t('roaming history tracks previous AP, roam timestamp & 24h uptime history',
      hdevs2['11:22:33:44:55:01'].get('roamed_from') == 'Hallway AP' and hdevs2['11:22:33:44:55:01'].get('ap_since') == 1600 and len(hdevs2['11:22:33:44:55:01'].get('uptime_hist') or []) >= 1, hdevs2['11:22:33:44:55:01'])

    uos.shutdown()
    leg.shutdown()
else:
    print('  skip  openssl not found; skipping live HTTPS mock checks')

TMP.cleanup()
print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
