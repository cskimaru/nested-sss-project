#!/usr/bin/env python3
"""
EC-T4 — Data Availability Under Cloud Failure (NSS-EC)
=======================================================
This is the KEY TEST that motivated the NSS-EC extension.

SNPD T4 (NSS without RS) showed:
  - When one cloud is offline, 6 of 9 DATA pieces are still accessible.
  - Master key could always be recovered (k=2 SSS shares from 2 clouds).
  - BUT: the 3 pieces held by the offline cloud are PERMANENTLY LOST.
  - Conference reviewer feedback: "data availability" needs improvement.

NSS-EC addresses this:
  - RS encode (zfec k=6, m=3, n=9): any 6 of 9 shards reconstruct the file.
  - 1 cloud offline → 3 shards unavailable → 6 of 9 still present → FULL RECOVERY.
  - 2 clouds offline → 6 shards unavailable → only 3 present → RECOVERY FAILS (correct).
  - Storage overhead: 1.5× (9 shards vs 6 data for the same file).

Design:
  File sizes  : 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000 MB
  Iterations  : 10 per (size × scenario) = 1000 total
  Scenarios   :
    A — All 3 CSPs online      (baseline)
    B — Japan offline          (1 cloud fails; CSP with 2 ms RTT)
    C — APAC offline           (1 cloud fails; CSP with 80 ms RTT)
    D — US offline             (1 cloud fails; CSP with 180 ms RTT)
    E — Japan+APAC offline     (2 clouds fail; should FAIL to recover — correct behaviour)
    F — Japan+US offline       (2 clouds fail; should FAIL)
    G — APAC+US offline        (2 clouds fail; should FAIL)

Expected outcomes:
  Scenarios A–D: 100% data recovery (RS enables reconstruction from 6 shards).
  Scenarios E–G: 0% data recovery (RS requires 6 shards; only 3 available) — EXPECTED.
  All A–D download throughput: higher than "all online" NSS (less data to transfer).
  Storage overhead: reported for every upload.

Run:
  sudo python3 EC_T4_data_availability.py

Results saved to: results/EC_T4_data_availability_results.json
"""

import sys, os, json, time, secrets
from pathlib import Path
from statistics import mean, median

sys.path.insert(0, str(Path(__file__).parent))
from nss_ec_core import NSSEC, apply_tcp_tuning, make_test_file, sha256_hex

RESULTS_DIR = Path(__file__).parent / 'results'
RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE = RESULTS_DIR / 'EC_T4_data_availability_results.json'

FILE_SIZES  = list(range(100, 1001, 100))
ITERATIONS  = 10

SCENARIOS = [
    {'name': 'A_all_online',          'offline': []},
    {'name': 'B_Japan_offline',       'offline': ['Japan']},
    {'name': 'C_APAC_offline',        'offline': ['APAC']},
    {'name': 'D_US_offline',          'offline': ['US']},
    {'name': 'E_Japan_APAC_offline',  'offline': ['Japan', 'APAC'],  'expect_fail': True},
    {'name': 'F_Japan_US_offline',    'offline': ['Japan', 'US'],    'expect_fail': True},
    {'name': 'G_APAC_US_offline',     'offline': ['APAC', 'US'],     'expect_fail': True},
]


def run_ec_t4():
    apply_tcp_tuning()
    nss = NSSEC()
    all_results = []

    for scenario in SCENARIOS:
        for size_mb in FILE_SIZES:
            print(f'\n[EC-T4] scenario={scenario["name"]}  size={size_mb}MB', flush=True)
            for it in range(1, ITERATIONS + 1):
                data_in = make_test_file(size_mb)
                hash_in = sha256_hex(data_in)

                # Upload (all 3 CSPs always available at upload time)
                try:
                    fid, meta, up_t = nss.upload(data_in)
                except Exception as exc:
                    all_results.append({'scenario': scenario['name'], 'size_mb': size_mb,
                                        'iteration': it, 'phase': 'upload', 'error': str(exc)})
                    continue

                # Download with the specified offline CSPs
                expect_fail = scenario.get('expect_fail', False)
                try:
                    data_out, dl_t = nss.download(meta['file_id'], meta,
                                                   offline_csps=scenario['offline'])
                    ok     = sha256_hex(data_out) == hash_in
                    up_tp  = size_mb / (up_t['total_ms'] / 1000)
                    dl_tp  = size_mb / (dl_t['total_ms'] / 1000)
                    # Storage overhead: NSS-EC always stores 9 shards, each = file/6 + RS padding
                    # Overhead ratio = 9/6 = 1.5×
                    overhead = 1.5
                    rec = {
                        'scenario':        scenario['name'],
                        'offline_csps':    scenario['offline'],
                        'size_mb':         size_mb,
                        'iteration':       it,
                        'recovery_ok':     ok,
                        'expected_fail':   expect_fail,
                        'correct_outcome': ok == (not expect_fail),
                        'upload_ms':       round(up_t['total_ms'], 1),
                        'download_ms':     round(dl_t['total_ms'], 1),
                        'upload_tp_mbs':   round(up_tp, 2),
                        'download_tp_mbs': round(dl_tp, 2),
                        'storage_overhead': overhead,
                    }
                    flag = '✓' if rec['correct_outcome'] else '✗'
                    print(f'  it={it:02d} {flag} recovery={ok} '
                          f'up={up_tp:.1f} dl={dl_tp:.1f} MB/s', flush=True)

                except Exception as exc:
                    # If expect_fail and we get an exception — that IS the correct outcome
                    correct = expect_fail and ('shards' in str(exc).lower()
                                               or 'need' in str(exc).lower())
                    rec = {
                        'scenario':        scenario['name'],
                        'offline_csps':    scenario['offline'],
                        'size_mb':         size_mb,
                        'iteration':       it,
                        'recovery_ok':     False,
                        'expected_fail':   expect_fail,
                        'correct_outcome': correct,
                        'error':           str(exc),
                    }
                    flag = '✓' if correct else '✗'
                    print(f'  it={it:02d} {flag} exception={exc}', flush=True)

                all_results.append(rec)
                RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    _print_summary(all_results)
    print(f'\n[EC-T4] Results saved to {RESULT_FILE}')


def _print_summary(results):
    from collections import defaultdict
    by_sc = defaultdict(list)
    for r in results:
        by_sc[r['scenario']].append(r)
    print('\n── EC-T4 Summary ───────────────────────────────────────')
    for sc, rows in sorted(by_sc.items()):
        correct = sum(r.get('correct_outcome', False) for r in rows)
        total   = len(rows)
        recoveries = [r for r in rows if r.get('recovery_ok') and not r.get('expected_fail')]
        dl_tps = [r['download_tp_mbs'] for r in rows if 'download_tp_mbs' in r]
        dl_str = f'DL_med={median(dl_tps):.1f} MB/s' if dl_tps else ''
        print(f'  {sc:35s}  correct={correct}/{total}  {dl_str}')


if __name__ == '__main__':
    run_ec_t4()
