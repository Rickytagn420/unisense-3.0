#!/usr/bin/env python3
"""Tests for misc/theme-unisense/src/opnsense/scripts/unisense/diag.py."""
import importlib.util
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

DIAG_PATH = Path(__file__).resolve().parent.parent / 'misc' / 'theme-unisense' / 'src' / 'opnsense' / 'scripts' / 'unisense' / 'diag.py'
spec = importlib.util.spec_from_file_location('diag', DIAG_PATH)
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


ping_txt = """PING 192.168.1.31 (192.168.1.31): 56 data bytes
64 bytes from 192.168.1.31: icmp_seq=0 ttl=64 time=1.240 ms
64 bytes from 192.168.1.31: icmp_seq=1 ttl=64 time=2.510 ms
--- 192.168.1.31 ping statistics ---
4 packets transmitted, 2 packets received, 50.0% packet loss
round-trip min/avg/max/stddev = 1.240/1.875/2.510/0.635 ms
"""
p_res = diag.parse_ping_output(ping_txt)
t('parse_ping_output extracts samples, loss, min/avg/max RTT',
  p_res['sent'] == 4 and p_res['recv'] == 2 and p_res['loss_pct'] == 50.0 and p_res['avg_ms'] == 1.88 and len(p_res['samples']) == 2, p_res)

pkt = diag.build_wol_packet('aa:bb:cc:11:22:33')
t('build_wol_packet builds standard 102-byte magic frame',
  len(pkt) == 102 and pkt[:6] == b'\xff' * 6 and pkt[6:] == bytes.fromhex('aabbcc112233') * 16)

bad_wol = False
try:
    diag.build_wol_packet('not-a-mac')
except ValueError:
    bad_wol = True
t('build_wol_packet rejects invalid MACs', bad_wol)

wg_txt = """wg0\tpriv\tPUBKEYWG0ABC1234567890\t51820\toff
wg0\tPEER1KEYABCDEF12345678\t(none)\t203.0.113.5:51820\t10.9.0.2/32\t1765936800\t1048576\t524288\t25
"""
ifaces, peers = diag.parse_wg_dump(wg_txt)
t('parse_wg_dump parses WireGuard interfaces and peers',
  len(ifaces) == 1 and ifaces[0]['peers'] == 1 and ifaces[0]['rx'] == 1048576 and
  len(peers) == 1 and peers[0]['endpoint'] == '203.0.113.5:51820' and peers[0]['handshake'] == 1765936800,
  (ifaces, peers))

with tempfile.TemporaryDirectory() as tmp:
    diag.LOG_DIR = tmp
    (Path(tmp) / 'system').mkdir()
    (Path(tmp) / 'system' / 'latest.log').write_text('line1\nline2\nline3\n')
    buf = io.StringIO()
    with redirect_stdout(buf):
        diag.cmd_logs('system')
    lres = json.loads(buf.getvalue())
    t('cmd_logs tails allowlisted log streams cleanly', lres['ok'] is True and lres['lines'] == ['line1', 'line2', 'line3'], lres)

    buf2 = io.StringIO()
    with redirect_stdout(buf2):
        diag.cmd_logs('../etc/passwd')
    t('cmd_logs rejects path traversal / unknown streams', json.loads(buf2.getvalue())['ok'] is False)

    buf3 = io.StringIO()
    with redirect_stdout(buf3):
        diag.cmd_snapshot('bad/name;rm')
    t('cmd_snapshot rejects unsafe snapshot names', json.loads(buf3.getvalue())['ok'] is False)

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
