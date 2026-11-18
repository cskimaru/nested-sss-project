#!/usr/bin/env python3
"""
EC-T2 — Network Resilience Under Impairment (NSS-EC)
=====================================================
Mirrors SNPD T2.  Applies tc-netem impairment and measures whether NSS-EC
maintains integrity and throughput.

Design:
  File size  : 500 MB (same as T2 paper)
  Iterations : 10 per condition (same as T2 paper)
  Conditions (T2a symmetric — all CSPs share same additional impairment):
    Baseline (tc off)
    RTT +50 ms, +100 ms, +200 ms on top of base delay
    Packet loss 0.5%, 2.0%
    Bandwidth cap 100 Mbit/s
  Conditions (T2b asymmetric — each CSP gets different total RTT):
    Step 0: Japan 0, APAC 25, US 50 ms (mild)
    Step 1: Japan 50, APAC 75, US 100 ms
    Step 2: Japan 100, APAC 125, US 150 ms
    Step 3: Japan 150, APAC 175, US 200 ms
    Step 4: Japan 200, APAC 225, US 250 ms

Expected outcome vs SNPD T2:
  - NSS-EC should show same or better throughput drop pattern (more shards to
    download means more parallelism, slightly more resilient to single-link loss).
  - Integrity: 100% expected (AES-256-GCM tag rejects any corrupt shard).
  - RS decode should mask up to 3 missing/corrupted shards.

Run (requires root for tc):
  sudo python3 EC_T2_network_resilience.py

Results saved to: results/EC_T2_network_resilience_results.json
"""

import sys, os, json, time, secrets, subprocess
from pathlib import Path
from statistics import mean, median

sys.path.insert(0, str(Path(__file__).parent))
from nss_ec_core import (NSSEC, apply_tcp_tuning, make_test_file, sha256_hex,
                          SERVER, NET, _run, _detect_iface, teardown_tc)

RESULTS_DIR = Path(__file__).parent / 'results'
RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE = RESULTS_DIR / 'EC_T2_network_resilience_results.json'

FILE_SIZE_MB = 500
ITERATIONS   = 10

# T2a symmetric conditions (extra delay/loss added uniformly to all CSPs)
T2A_CONDITIONS = [
    {'name': 'baseline',       'extra_delay_ms': 0,   'loss_pct': 0,   'bw_mbit': None},
    {'name': 'RTT+50ms',       'extra_delay_ms': 50,  'loss_pct': 0,   'bw_mbit': None},
    {'name': 'RTT+100ms',      'extra_delay_ms': 100, 'loss_pct': 0,   'bw_mbit': None},
    {'name': 'RTT+200ms',      'extra_delay_ms': 200, 'loss_pct': 0,   'bw_mbit': None},
    {'name': 'loss_0.5pct',    'extra_delay_ms': 0,   'loss_pct': 0.5, 'bw_mbit': None},
    {'name': 'loss_2.0pct',    'extra_delay_ms': 0,   'loss_pct': 2.0, 'bw_mbit': None},
    {'name': 'BW_100Mbit',     'extra_delay_ms': 0,   'loss_pct': 0,   'bw_mbit': 100},
]

# T2b asymmetric: per-CSP total RTT steps (ms)
T2B_STEPS = [
    {'name': 'step0_mild',   'Japan':   0, 'APAC':  25, 'US':  50},
    {'name': 'step1',        'Japan':  50, 'APAC':  75, 'US': 100},
    {'name': 'step2',        'Japan': 100, 'APAC': 125, 'US': 150},
    {'name': 'step3',        'Japan': 150, 'APAC': 175, 'US': 200},
    {'name': 'step4',        'Japan': 200, 'APAC': 225, 'US': 250},
]


def _apply_symmetric(extra_ms, loss_pct, bw_mbit):
    """Apply uniform additional impairment on top of default NET profile."""
    iface = _detect_iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99',
          'htb', 'rate', '10gbit'])
    for port, (csp_name, cid) in {9000: ('Japan', '1:10'), 9010: ('APAC', '1:20'),
                                    9020: ('US', '1:30')}.items():
        base  = NET[csp_name]
        rate  = f"{bw_mbit if bw_mbit else base['rate_mbit']}mbit"
        delay = base['delay_ms'] + extra_ms
        jit   = base['jitter_ms']
        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:',
              'classid', cid, 'htb', 'rate', rate, 'burst', '256k'])
        netem = ['tc', 'qdisc', 'add', 'dev', iface, 'parent', cid,
                 'handle', f'{port}:', 'netem',
                 'delay', f'{delay}ms', f'{jit}ms', 'distribution', 'normal']
        if loss_pct > 0:
            netem += ['loss', f'{loss_pct}%']
        _run(netem)
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:',
              'handle', str(port), 'fw', 'classid', cid])


def _apply_asymmetric(rtts_ms: dict):
    """Apply per-CSP RTT independently (asymmetric test)."""
    iface = _detect_iface()
    _run(['tc', 'qdisc', 'del', 'dev', iface, 'root'])
    _run(['tc', 'qdisc', 'add', 'dev', iface, 'root', 'handle', '1:', 'htb', 'default', '99'])
    _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:', 'classid', '1:99',
          'htb', 'rate', '10gbit'])
    for port, (csp_name, cid) in {9000: ('Japan', '1:10'), 9010: ('APAC', '1:20'),
                                    9020: ('US', '1:30')}.items():
        bw = NET[csp_name]['rate_mbit']
        # cap asymmetric test to 100 Mbit/s per CSP
        rate  = f'{min(bw, 100)}mbit'
        delay = rtts_ms[csp_name]
        _run(['tc', 'class', 'add', 'dev', iface, 'parent', '1:',
              'classid', cid, 'htb', 'rate', rate, 'burst', '256k'])
        _run(['tc', 'qdisc', 'add', 'dev', iface, 'parent', cid,
              'handle', f'{port}:', 'netem', 'delay', f'{delay}ms', '1ms'])
        _run(['iptables', '-t', 'mangle', '-A', 'OUTPUT', '-p', 'tcp',
              '--dport', str(port), '-j', 'MARK', '--set-mark', str(port)])
        _run(['tc', 'filter', 'add', 'dev', iface, 'parent', '1:',
              'handle', str(port), 'fw', 'classid', cid])


def run_condition(nss, cond_name, all_results):
    data_in = make_test_file(FILE_SIZE_MB)
    hash_in = sha256_hex(data_in)
    cond_rows = []
    for it in range(1, ITERATIONS + 1):
        try:
            fid, meta, up_t = nss.upload(data_in)
            data_out, dl_t  = nss.download(meta['file_id'], meta)
            ok = (sha256_hex(data_out) == hash_in)
            up_tp = FILE_SIZE_MB / (up_t['total_ms'] / 1000)
            dl_tp = FILE_SIZE_MB / (dl_t['total_ms'] / 1000)
            rec = {'condition': cond_name, 'iteration': it,
                   'upload_tp_mbs': round(up_tp, 2),
                   'download_tp_mbs': round(dl_tp, 2),
                   'upload_ms': round(up_t['total_ms'], 1),
                   'download_ms': round(dl_t['total_ms'], 1),
                   'integrity': ok}
        except Exception as exc:
            rec = {'condition': cond_name, 'iteration': it,
                   'error': str(exc), 'integrity': False}
        cond_rows.append(rec)
        all_results.append(rec)
        RESULT_FILE.write_text(json.dumps(all_results, indent=2))
        ok_str = rec.get('integrity', False)
        up = rec.get('upload_tp_mbs', '?')
        dl = rec.get('download_tp_mbs', '?')
        print(f'  it={it:02d} up={up} dl={dl} ok={ok_str}', flush=True)
    return cond_rows


def run_ec_t2():
    if os.geteuid() != 0:
        print('[EC-T2] WARNING: not root — tc shaping unavailable, only baseline runs')
    apply_tcp_tuning()
    nss = NSSEC()
    all_results = []

    # ── T2a symmetric ─────────────────────────────────────────────────────────
    for cond in T2A_CONDITIONS:
        print(f'\n[EC-T2a] condition={cond["name"]}', flush=True)
        try:
            if cond['name'] == 'baseline':
                teardown_tc()
            else:
                _apply_symmetric(cond['extra_delay_ms'], cond['loss_pct'],
                                  cond['bw_mbit'])
            run_condition(nss, f'T2a_{cond["name"]}', all_results)
        finally:
            teardown_tc()

    # ── T2b asymmetric ────────────────────────────────────────────────────────
    for step in T2B_STEPS:
        name = step['name']
        rtts = {k: step[k] for k in ('Japan', 'APAC', 'US')}
        print(f'\n[EC-T2b] condition={name}  RTT={rtts}', flush=True)
        try:
            _apply_asymmetric(rtts)
            run_condition(nss, f'T2b_{name}', all_results)
        finally:
            teardown_tc()

    _print_summary(all_results)
    print(f'\n[EC-T2] Results saved to {RESULT_FILE}')


def _print_summary(results):
    from collections import defaultdict
    by_cond = defaultdict(list)
    for r in results:
        if 'error' not in r:
            by_cond[r['condition']].append(r)
    print('\n── EC-T2 Summary ───────────────────────────────────────')
    for cond, rows in sorted(by_cond.items()):
        ups = [r['upload_tp_mbs'] for r in rows]
        dls = [r['download_tp_mbs'] for r in rows]
        ok  = sum(r['integrity'] for r in rows)
        print(f'  {cond:30s}  UL={mean(ups):.1f} MB/s  DL={mean(dls):.1f} MB/s  '
              f'integrity={ok}/{len(rows)}')


if __name__ == '__main__':
    run_ec_t2()
