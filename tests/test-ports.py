#!/usr/bin/env python3
"""Network Map port tests: physical ports in natural order, what runs over each
(VLANs, bridges, laggs, PPPoE from the configuration), cable status and speed,
and who is behind which bridge port.

    python3 tests/test-ports.py
"""
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ports', ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/ports.py')
ports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ports)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


IFCONFIG = """igc0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\toptions=4e027bb<RXCSUM,TXCSUM,VLAN_MTU>
\tether 7c:2b:e1:00:00:00
\tmedia: Ethernet autoselect (2500Base-T <full-duplex>)
\tstatus: active
\tnd6 options=29<PERFORMNUD,IFDISABLED,NO_DAD>
igc1: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:01
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
igc2: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:02
\tmedia: Ethernet autoselect
\tstatus: no carrier
igc10: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:0a
\thwaddr 7c:2b:e1:00:00:aa
\tmedia: Ethernet autoselect
\tstatus: no carrier
igc3: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:03
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
enc0: flags=0 metric 0 mtu 1536
pflog0: flags=20100<PROMISC,PPROMISC> metric 0 mtu 33152
bridge0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 58:9c:fc:10:ff:01
\tinet 10.10.0.1 netmask 0xffffff00 broadcast 10.10.0.255
\tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
\tmember: vlan01 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\t        ifmaxaddr 0 port 9 priority 128 path cost 20000
\tmember: igc3 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\tmember: igc1 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\tgroups: bridge
vlan01: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:02
\tvlan: 20 vlanproto: 802.1q vlanpcp: 0 parent interface: igc2
\tmedia: Ethernet autoselect
\tstatus: no carrier
\tgroups: vlan
igc4: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
igc5: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:05
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
lagg0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tlaggproto lacp lagghash l2,l3,l4
\tlaggport: igc4 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tlaggport: igc5 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tmedia: Ethernet autoselect
\tstatus: active
vlan02: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tvlan: 50 vlanproto: 802.1q vlanpcp: 0 parent interface: lagg0
\tmedia: Ethernet autoselect
\tstatus: active
pppoe0: flags=1008851<UP,POINTOPOINT,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1492
\tinet 106.68.245.161 --> 10.20.0.1 netmask 0xffffffff
"""
ADDR = """a4:83:e7:11:22:33 Vlan1 igc1 1185 flags=0<>
b4:fb:e4:12:34:56 Vlan1 igc3 1190 flags=0<>
f0:2f:74:44:55:66 Vlan1 vlan01 900 flags=0<>
7c:2b:e1:00:00:01 Vlan1 igc1 0 flags=1<STATIC>
garbage line
"""
CONFIG = """<?xml version="1.0"?><opnsense><ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if>
<ports>igc0</ports></ppp></ppps></opnsense>"""

ifs = ports.parse_ifconfig(IFCONFIG)
t('every interface parsed', {'igc0', 'igc10', 'bridge0', 'vlan01', 'pppoe0', 'lo0'} <= set(ifs))
t('bridge members', ifs['bridge0']['members'] == ['vlan01', 'igc3', 'igc1'], ifs['bridge0']['members'])
t('VLAN parent', ifs['vlan01']['parent'] == 'igc2')
t('a changed MAC: the hardware one', ifs['igc10']['ether'] == '7c:2b:e1:00:00:aa', ifs['igc10']['ether'])

with tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False) as f:
    f.write(CONFIG)
ppp = ports.ppp_ports(f.name)
t('PPPoE port from the configuration', ppp == {'pppoe0': ['igc0']}, ppp)
t('no configuration: nothing', ports.ppp_ports('/nonexistent.xml') == {})

out = ports.build(ifs, ppp, {'bridge0': ADDR})
names = [p['name'] for p in out['ports']]
t('physical ports only, natural order', names == ['igc0', 'igc1', 'igc2', 'igc3', 'igc4', 'igc5', 'igc10'], names)
by = {p['name']: p for p in out['ports']}
t('WAN: PPPoE runs over igc0', by['igc0']['carries'] == ['igc0', 'pppoe0'], by['igc0']['carries'])
t('bridge over its members', 'bridge0' in by['igc1']['carries'] and 'bridge0' in by['igc3']['carries'])
t('bridge through a VLAN member reaches its port', by['igc2']['carries'] == ['igc2', 'bridge0', 'vlan01'], by['igc2']['carries'])
t('a lagg over its ports, and a VLAN over the lagg', by['igc4']['carries'] == ['igc4', 'lagg0', 'vlan02'] and by['igc5']['carries'] == ['igc5', 'lagg0', 'vlan02'],
  (by['igc4']['carries'], by['igc5']['carries']))
t('cable and speed', by['igc0']['up'] and by['igc0']['speed'] == '2500Base-T' and not by['igc2']['up'] and by['igc2']['speed'] == '')
t('who is behind which port', out['macs'] == {'a4:83:e7:11:22:33': 'igc1', 'b4:fb:e4:12:34:56': 'igc3', 'f0:2f:74:44:55:66': 'igc2'}, out['macs'])
t('JSON out', json.loads(json.dumps(out)) == out)
t('nothing to read: empty', ports.build({}, {}, {}) == {'ports': [], 'macs': {}})
loop = ports.parse_ifconfig("bridge1: flags=1 mtu 1500\n\tmember: bridge2 flags=0\nbridge2: flags=1 mtu 1500\n\tmember: bridge1 flags=0\n")
t('a loop of bridges ends', ports.build(loop, {}, {}) == {'ports': [], 'macs': {}})

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
