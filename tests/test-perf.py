#!/usr/bin/env python3
"""
UniSense performance budgets: the heavy paths on busy-network sizes, each in its own process,
with its wall time and peak memory checked against a budget.

The budgets are about 3x what a 2-core sandbox measures, so a slow CI runner passes and a real
slowdown (an algorithm gone quadratic, a copy of a big list kept in memory) still fails.
A firewall's own numbers will differ (a Celeron N5105 is slower than the sandbox); the point
is to catch regressions, not to promise a time.

    python3 tests/test-perf.py
"""
import gzip
import json
import os
import random
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(Path(__file__).resolve().parent))

PASS = FAIL = 0


def t(name, ok, detail=''):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('  ok   %s' % name)
    else:
        FAIL += 1
        print('  FAIL %s %s' % (name, detail))


def measure(code, env=None, timeout=600):
    """run python code in a fresh process -> (seconds, peak MB, stdout)"""
    wrapper = ('import resource, time, sys\n'
               't0 = time.time()\n' + code + '\n'
               'sys.stderr.write("PERF %.3f %d\\n" % (time.time() - t0, '
               'resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024))\n')
    r = subprocess.run([sys.executable, '-c', wrapper], capture_output=True, text=True, timeout=timeout,
                       env=dict(os.environ, **(env or {})), cwd=str(SCRIPTS))
    line = [ln for ln in r.stderr.splitlines() if ln.startswith('PERF ')]
    if r.returncode != 0 or not line:
        return None, None, r.stdout + r.stderr[-800:]
    _, secs, mb = line[-1].split()
    return float(secs), int(mb), r.stdout


def budget(name, secs, mb, max_secs, max_mb, out=''):
    if secs is None:
        t(name, False, out)
        return
    t('%s: %.2f s (budget %d s), %d MB peak (budget %d MB)' % (name, secs, max_secs, mb, max_mb),
      secs <= max_secs and mb <= max_mb)


def public_list(path, n, seed=7):
    """n public IPv4 addresses and /24s, as threat lists have them"""
    rnd = random.Random(seed)
    out = []
    while len(out) < n:
        a = rnd.getrandbits(32)
        if (a >> 24) in (0, 10, 100, 127, 169, 172, 192, 198, 203) or a >= 0xe0000000:
            continue
        if rnd.random() < .2:
            a &= 0xffffff00
            out.append('%d.%d.%d.%d/24' % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255))
        else:
            out.append('%d.%d.%d.%d' % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255))
    Path(path).write_text('\n'.join(out) + '\n')


def states(n, seed=3):
    """pfctl -vvs state for n LAN connections out to the Internet"""
    rnd = random.Random(seed)
    rows = []
    for i in range(n):
        lan = '10.10.%d.%d' % (rnd.randint(0, 3), rnd.randint(2, 254))
        rem = '%d.%d.%d.%d' % (rnd.choice([8, 23, 31, 45, 52, 77, 103, 142, 151, 185]), rnd.randint(0, 255),
                               rnd.randint(0, 255), rnd.randint(1, 254))
        sp, rp = rnd.randint(1024, 65000), rnd.choice([443, 80, 53, 3478, 27015])
        rows.append('all tcp 115.64.181.190:%d (%s:%d) -> %s:%d       ESTABLISHED:ESTABLISHED\n'
                    '   [1 + 1] wscale 8  [1 + 1] wscale 8\n'
                    '   age 00:01:%02d, expires in 23:59:00, 10:10 pkts, %d:%d bytes, rule 7\n'
                    '   id: %016x creatorid: 9dac8f5a\n' % (sp, lan, sp, rem, rp, i % 60, rnd.randint(100, 10 ** 7),
                                                           rnd.randint(100, 10 ** 8), i))
    return ''.join(rows)


def main():
    work = Path(tempfile.mkdtemp(prefix='usn-perf-'))
    print('Shield: threat lists (download check and table build)')
    for n, max_s, max_mb in ((300000, 9, 330), (1000000, 30, 900)):
        lst = work / ('list-%d.txt' % n)
        public_list(lst, n)
        secs, mb, out = measure(
            'import shield as sh\n'
            'feed = sh.parse_feed(open(%r).read())\n'
            'out = sh.ranges_to_entries(sh.lines_to_ranges(feed))\n'
            'print(len(out))' % str(lst))
        budget('%dk addresses' % (n // 1000), secs, mb, max_s, max_mb, out)

    print('Traffic Map: a minute\'s sample on a busy network')
    import importlib.util
    spec = importlib.util.spec_from_file_location('tmt', str(ROOT / 'tests/test-trafficmap.py'))
    tmt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tmt)
    asn_gz = work / 'asn.tsv.gz'
    with gzip.open(asn_gz, 'wt') as f:
        for r in tmt.ASN_ROWS:
            f.write('\t'.join(r) + '\n')
    geo = work / 'geo'
    geo.mkdir()
    month = time.strftime('%Y-%m', time.gmtime())
    with gzip.open(geo / ('dbip-country-lite-%s.csv.gz' % month), 'wt') as f:
        for r in tmt.GEO_ROWS:
            f.write('%s,%s,%s\n' % r)
    ifc = work / 'ifconfig'
    ifc.write_text('#!/bin/sh\ncat <<"EOF"\n' + tmt.IFCONFIG + 'EOF\n')
    ifc.chmod(0o755)
    env = {'UNISENSE_DB_DIR': str(work / 'db'), 'UNISENSE_FLOW_CACHE': str(work / 'cache.json'),
           'UNISENSE_ASN_URL': asn_gz.as_uri(), 'UNISENSE_GEO_URL': geo.as_uri() + '/dbip-country-lite-{month}.csv.gz',
           'UNISENSE_IFCONFIG': str(ifc), 'UNISENSE_STATES_FILE': str(work / 'states.txt'),
           'UNISENSE_CONFIG_XML': str(work / 'nope.xml'), 'UNISENSE_HISTORY': str(work / 'hist.json'),
           'UNISENSE_DEVICES': str(work / 'devices.json'), 'UNISENSE_HISTORY_FLUSH': '0'}
    r = subprocess.run([sys.executable, str(SCRIPTS / 'trafficmap.py'), 'update'], capture_output=True, text=True,
                       env=dict(os.environ, **env), timeout=300)
    t('databases built for the test', r.returncode == 0, r.stdout + r.stderr)
    for n, max_s, max_mb in ((5000, 3, 250), (20000, 6, 300)):
        (work / 'states.txt').write_text(states(n))
        for f in ('cache.json', 'hist.json', 'devices.json'):
            if (work / f).exists():
                (work / f).unlink()
        measure("import trafficmap as tm\ntm.cmd_sample()", env)   # first: baseline
        secs, mb, out = measure("import trafficmap as tm\ntm.cmd_sample()", env)
        budget('%dk connections' % (n // 1000), secs, mb, max_s, max_mb, out)

    print('Privacy: List health')
    try:
        import duckdb  # noqa: F401
        have_duck = True
    except ImportError:
        have_duck = False
    if not have_duck:
        t('List health (skipped: no duckdb here)', not os.environ.get('CI'))
    else:
        import hashlib
        cache = work / 'bl'
        cache.mkdir()
        conf = '[blocklist_a]\ndescription=UniSense Privacy\ncache_ttl=72000\n'
        rnd = random.Random(5)
        for k in range(3):
            url = 'https://lists.example/%d.txt' % k
            conf += 'blocklists.l%d=%s\n' % (k, url)
            with open(cache / hashlib.md5(url.encode()).hexdigest(), 'w') as f:
                for i in range(250000):
                    f.write('*.h%d.zone%d.example\n' % (rnd.randint(0, 400000), i % 900))
        (work / 'bl.conf').write_text(conf)
        lenv = {'UNISENSE_BL_CONF': str(work / 'bl.conf'), 'UNISENSE_BL_CACHE': str(cache),
                'UNISENSE_LISTS': str(work / 'lists.json'), 'UNISENSE_DNSBL': str(work / 'none')}
        secs, mb, out = measure('sys.argv = ["lists.py", "--force"]\nimport lists\nlists.main()', lenv)
        budget('750k list lines', secs, mb, 15, 500, out)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
