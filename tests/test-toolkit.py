#!/usr/bin/env python3
"""Unit tests for UniSense UI Toolkit (Network Pulse, Wi-Fi Stalker, Threat Watch, House Arrest)."""
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest

TMP = tempfile.mkdtemp(prefix='unisense-tk-test-')
os.environ['UNISENSE_DB'] = TMP
os.environ['UNISENSE_CONFIG_XML'] = os.path.join(TMP, 'config.xml')
os.environ['UNISENSE_SURICATA_EVE'] = os.path.join(TMP, 'eve.json')
os.environ['UNISENSE_UNIFI_ENABLED'] = '0'

SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'misc', 'theme-unisense', 'src', 'opnsense', 'scripts', 'unisense'))
sys.path.insert(0, SCRIPTS_DIR)

import toolkit  # noqa: E402


class TestUiToolkit(unittest.TestCase):
    def setUp(self):
        for p in (toolkit.TOOLKIT_STATE, toolkit.TOOLKIT_CMD_STAGE, toolkit.CONFIG_XML, toolkit.SURICATA_EVE):
            if os.path.exists(p):
                os.unlink(p)
        with open(toolkit.CONFIG_XML, 'w', encoding='utf-8') as f:
            f.write("""<opnsense>
  <interfaces>
    <wan><enable>1</enable><if>igc0</if><ipaddr>dhcp</ipaddr><descr>WAN</descr></wan>
    <lan><enable>1</enable><if>igc1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><descr>LAN</descr></lan>
    <opt1><enable>1</enable><if>igc1_vlan20</if><ipaddr>192.168.20.1</ipaddr><subnet>24</subnet><descr>IOT</descr></opt1>
  </interfaces>
  <vlans>
    <vlan><vlanif>igc1_vlan20</vlanif><tag>20</tag></vlan>
  </vlans>
</opnsense>""")

    def test_networks_and_status(self):
        nets = toolkit._parse_config_networks()
        lan_iot = [n for n in nets if not n['is_wan']]
        self.assertEqual(len(lan_iot), 2)
        self.assertEqual(lan_iot[1]['vlan'], 20)
        self.assertEqual(lan_iot[1]['cidr'], '192.168.20.1/24')
        print('  ok   parses OPNsense interfaces & VLANs cleanly for House Arrest matrix')

    def test_stalker_transitions_dwell_and_webhook(self):
        received = []

        class HookHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                received.append(json.loads(self.rfile.read(n).decode('utf-8')))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(('127.0.0.1', 0), HookHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            st = toolkit.load_state()
            st['tracked_macs'] = ['3c:5a:b4:77:88:99']
            st['webhooks'] = {'url': f'http://127.0.0.1:{port}/hook', 'format': 'discord', 'events': ['connect', 'roam', 'disconnect']}
            ap_names = {'aa:00:00:00:00:01': 'Hallway U6', 'aa:00:00:00:00:02': 'Office U6'}

            # Initial connect
            toolkit.update_stalker(st, {'3c:5a:b4:77:88:99': {'online': True, 'parent': 'aa:00:00:00:00:01', 'name': 'Pixel-9', 'signal': -52, 'band': '5G', 'essid': 'HomeWiFi'}}, ap_names, now_ts=1000)
            # Roam after 120s
            toolkit.update_stalker(st, {'3c:5a:b4:77:88:99': {'online': True, 'parent': 'aa:00:00:00:00:02', 'name': 'Pixel-9', 'signal': -59, 'band': '5G', 'essid': 'HomeWiFi'}}, ap_names, now_ts=1120)
            # Disconnect after 60s
            toolkit.update_stalker(st, {}, ap_names, now_ts=1180)

            self.assertEqual(st['dwell']['3c:5a:b4:77:88:99']['Hallway U6'], 120)
            self.assertEqual(st['dwell']['3c:5a:b4:77:88:99']['Office U6'], 60)
            types = [e['type'] for e in st['history']]
            self.assertEqual(types, ['disconnect', 'roam', 'connect'])
            self.assertTrue(any('Wi-Fi Stalker: Pixel-9 (roam)' in p.get('content', '') for p in received))
            print('  ok   Wi-Fi Stalker detects connect/roam/disconnect, accumulates AP dwell time, and fires webhooks')
        finally:
            srv.shutdown()

    def test_threat_watch_suricata_and_filters(self):
        with open(toolkit.SURICATA_EVE, 'w', encoding='utf-8') as f:
            f.write(json.dumps({'timestamp': '2026-12-17T12:00:00+0000', 'event_type': 'alert', 'src_ip': '45.33.32.156', 'dst_ip': '192.168.1.31', 'proto': 'TCP', 'alert': {'severity': 3, 'category': 'Attempted Information Leak', 'signature': 'ET SCAN Nmap', 'action': 'blocked'}}) + '\n')
            f.write(json.dumps({'timestamp': '2026-12-17T12:01:00+0000', 'event_type': 'alert', 'src_ip': '192.168.1.50', 'dst_ip': '192.168.1.1', 'proto': 'UDP', 'alert': {'severity': 1, 'category': 'Noise', 'signature': 'Internal Broadcast', 'action': 'allowed'}}) + '\n')
        sur = toolkit._read_suricata_alerts()
        st = toolkit.load_state()
        st['ignore_ips'] = ['192.168.1.50']
        st['min_severity'] = 2
        res = toolkit.build_threat_watch(st, sur, [{'ts': 1797500000, 'source': 'UniFi IPS', 'severity': 2, 'category': 'ET P2P', 'signature': 'UniFi P2P', 'action': 'alert', 'src_ip': '198.51.100.5', 'dst_ip': '192.168.1.20'}])
        self.assertTrue(res['ids_enabled'])
        self.assertEqual(res['ignored_count'], 1)
        self.assertEqual(len(res['events']), 2)
        self.assertEqual(res['top_attackers'][0]['count'], 1)
        print('  ok   Threat Watch merges OPNsense Suricata + UniFi IPS and applies ignore_ips & severity filter')

    def test_house_arrest_and_validation(self):
        # Reject bad MAC
        with open(toolkit.TOOLKIT_CMD_STAGE, 'w', encoding='utf-8') as f:
            json.dump({'op': 'house_arrest', 'mac': 'not-a-mac', 'mode': 'quarantine'}, f)
        self.assertEqual(toolkit._house_arrest_plan('quarantine', 'aa:bb:cc:dd:ee:ff', ip='192.168.20.11')['pf_rules'][0],
                         'block drop quick from 192.168.20.11 to any label "[HouseArrest] aa:bb:cc:dd:ee:ff"')

        # Apply DNS lockdown & arrest via run_cmd cleanly
        with open(toolkit.TOOLKIT_CMD_STAGE, 'w', encoding='utf-8') as f:
            json.dump({'op': 'dns_lockdown', 'network': 'opt1', 'dns_ip': '192.168.1.1', 'block_dot': True, 'enabled': True, 'dry_run': False}, f)
        toolkit.run_cmd()
        with open(toolkit.TOOLKIT_CMD_STAGE, 'w', encoding='utf-8') as f:
            json.dump({'op': 'house_arrest', 'mac': '24:62:ab:00:00:01', 'ip': '192.168.20.11', 'mode': 'internet_only', 'note': 'IoT Camera'}, f)
        toolkit.run_cmd()
        st = toolkit.load_state()
        self.assertTrue(st['dns_lockdowns']['opt1']['enabled'])
        self.assertEqual(st['arrested_macs']['24:62:ab:00:00:01']['mode'], 'internet_only')

        # Release
        with open(toolkit.TOOLKIT_CMD_STAGE, 'w', encoding='utf-8') as f:
            json.dump({'op': 'house_arrest', 'mac': '24:62:ab:00:00:01', 'mode': 'release'}, f)
        toolkit.run_cmd()
        self.assertNotIn('24:62:ab:00:00:01', toolkit.load_state()['arrested_macs'])
        print('  ok   House Arrest DNS lockdown, isolation presets, [HouseArrest] rules & release succeed')

    def test_live_unifi_pulse_and_house_arrest(self):
        cmds = []

        class MockUniFi(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/status':
                    body = {'meta': {'rc': 'ok', 'server_version': '8.6.9'}}
                elif self.path.endswith('/stat/health'):
                    body = {'data': [{'subsystem': 'wan', 'status': 'ok', 'wan_ip': '198.51.100.1', 'isp_name': 'Fiber', 'latency': 7}]}
                elif self.path.endswith('/stat/device'):
                    body = {'data': [{'_id': 'ap1', 'mac': 'b4:fb:e4:12:34:56', 'type': 'uap', 'name': 'Hallway U6-Pro', 'model': 'U6-Pro', 'state': 1, 'version': '6.6.77'}]}
                elif self.path.endswith('/stat/sta'):
                    body = {'data': [{'mac': '24:62:ab:00:00:01', 'ip': '192.168.20.11', 'name': 'Cam', 'ap_mac': 'b4:fb:e4:12:34:56', 'is_wired': False, 'signal': -62}]}
                elif self.path.endswith('/rest/user') or self.path.endswith('/stat/rogueap'):
                    body = {'data': []}
                elif self.path.endswith('/rest/wlanconf'):
                    body = {'data': [{'_id': 'w1', 'name': 'IoT', 'enabled': True, 'vlan_enabled': True, 'vlan': 20, 'is_guest': True}]}
                elif self.path.endswith('/stat/ips/event') or self.path.endswith('/rest/alarm'):
                    body = {'data': []}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(body).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                cmds.append((self.path, json.loads(self.rfile.read(n).decode('utf-8'))))
                raw = json.dumps({'meta': {'rc': 'ok'}, 'data': []}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(('127.0.0.1', 0), MockUniFi)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        env_backup = {k: os.environ.get(k) for k in ('UNISENSE_UNIFI_ENABLED', 'UNISENSE_UNIFI_URL', 'UNISENSE_UNIFI_AUTH', 'UNISENSE_UNIFI_KEY')}
        try:
            os.environ['UNISENSE_UNIFI_ENABLED'] = '1'
            os.environ['UNISENSE_UNIFI_URL'] = f'http://127.0.0.1:{port}'
            os.environ['UNISENSE_UNIFI_AUTH'] = 'api_key'
            os.environ['UNISENSE_UNIFI_KEY'] = 'test-key-123'
            pulse = toolkit._fetch_unifi_pulse(toolkit.unifi.settings())
            self.assertTrue(pulse['connected'])
            self.assertEqual(pulse['health'][0]['wan_ip'], '198.51.100.1')
            self.assertEqual(len(pulse['devices']), 1)
            self.assertIn('24:62:ab:00:00:01', pulse['clients'])
            with open(toolkit.TOOLKIT_CMD_STAGE, 'w', encoding='utf-8') as f:
                json.dump({'op': 'house_arrest', 'mac': '24:62:ab:00:00:01', 'ip': '192.168.20.11', 'mode': 'quarantine'}, f)
            toolkit.run_cmd()
            self.assertTrue(any(p.endswith('/cmd/stamgr') and b.get('cmd') == 'block-sta' for p, b in cmds))
            print('  ok   live UniFi Network Pulse fetch and House Arrest block-sta integration succeed')
        finally:
            srv.shutdown()
            for k, v in env_backup.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestUiToolkit)
    res = unittest.TextTestRunner(verbosity=0).run(suite)
    sys.exit(0 if res.wasSuccessful() else 1)
