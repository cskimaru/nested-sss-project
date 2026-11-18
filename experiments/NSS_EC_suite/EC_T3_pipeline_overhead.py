#!/usr/bin/env python3
"""
EC-T3 — Pipeline Stage Overhead (NSS-EC)
=========================================
Mirrors SNPD T3.  Measures per-stage wall-clock time share in the NSS-EC pipeline.

NSS-EC pipeline stages:
  RS encode  — zfec encode to 9 shards (CPU-bound, proportional to file size)
  AES-GCM    — 9 × encrypt or 9 × decrypt (CPU + AES-NI hardware)
  SSS        — Shamir split/recover over M521 (sub-ms, file-size independent)
  S3 PUT     — parallel uploads to 3 CSPs (network I/O dominant)
  RS decode  — zfec decode from 6+ shards on download (CPU-bound)
  S3 GET     — parallel downloads from 3 CSPs

Design:
  File sizes : 100, 300, 500, 700, 1000 MB
  Iterations : 30 per size (same methodology as SNPD T3)
  Network    : default testbed profile (tc-netem active: Japan 2 ms, APAC 80 ms, US 180 ms)

Expected outcome vs SNPD T3:
  - S3 network I/O still dominates (87–93% of total time expected).
  - RS encode/decode adds measurable CPU time (zfec is fast but not zero).
  - AES-GCM overhead similar (9 shards in NSS-EC vs 9 pieces in NSS paper).
  - HKDF ≈ 0.2 ms and SSS < 0.1 ms remain negligible.

Run:
  sudo python3 EC_T3_pipeline_overhead.py

Results saved to: results/EC_T3_pipeline_overhead_results.json
"""

import sys, json, time, secrets
from pathlib import Path
from statistics import mean, median, stdev

sys.path.insert(0, str(Path(__file__).parent))
from nss_ec_core import NSSEC, apply_tcp_tuning, make_test_file, sha256_hex, setup_tc_netem

RESULTS_DIR = Path(__file__).parent / 'results'
RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE = RESULTS_DIR / 'EC_T3_pipeline_overhead_results.json'

FILE_SIZES  = [100, 300, 500, 700, 1000]
ITERATIONS  = 30


def run_ec_t3():
    apply_tcp_tuning()
    setup_tc_netem()   # apply default testbed latencies
    nss = NSSEC()
    all_results = []

    for size_mb in FILE_SIZES:
        print(f'\n[EC-T3] size={size_mb}MB  ({ITERATIONS} iterations)', flush=True)
        for it in range(1, ITERATIONS + 1):
            data_in = make_test_file(size_mb)
            hash_in = sha256_hex(data_in)
            try:
                fid, meta, up_t = nss.upload(data_in)
                data_out, dl_t  = nss.download(meta['file_id'], meta)
                ok = sha256_hex(data_out) == hash_in
                up_tp = size_mb / (up_t['total_ms'] / 1000)
                dl_tp = size_mb / (dl_t['total_ms'] / 1000)
                rec = {
                    'size_mb':   size_mb,
                    'iteration': it,
                    'integrity': ok,
                    # Upload stage breakdown (ms)
                    'up_rs_ms':    round(up_t['rs_ms'],   2),
                    'up_sss_ms':   round(up_t['sss_ms'],  2),
                    'up_aes_ms':   round(up_t['aes_ms'],  2),
                    'up_net_ms':   round(up_t['net_ms'],  2),
                    'up_total_ms': round(up_t['total_ms'], 2),
                    'up_tp_mbs':   round(up_tp, 2),
                    # Download stage breakdown (ms)
                    'dl_net_ms':   round(dl_t['net_ms'],  2),
                    'dl_sss_ms':   round(dl_t['sss_ms'],  2),
                    'dl_aes_ms':   round(dl_t['aes_ms'],  2),
                    'dl_rs_ms':    round(dl_t['rs_ms'],   2),
                    'dl_total_ms': round(dl_t['total_ms'], 2),
                    'dl_tp_mbs':   round(dl_tp, 2),
                }
                net_pct = 100 * up_t['net_ms'] / up_t['total_ms']
                print(f'  it={it:02d} up={up_tp:.1f} dl={dl_tp:.1f} MB/s  '
                      f'net={net_pct:.0f}%  rs={up_t["rs_ms"]:.0f}ms  '
                      f'aes={up_t["aes_ms"]:.0f}ms  ok={ok}', flush=True)
            except Exception as exc:
                rec = {'size_mb': size_mb, 'iteration': it,
                       'error': str(exc), 'integrity': False}
                print(f'  it={it:02d} ERROR: {exc}', flush=True)
            all_results.append(rec)
            RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    _print_summary(all_results)
    print(f'\n[EC-T3] Results saved to {RESULT_FILE}')


def _print_summary(results):
    print('\n── EC-T3 Summary (medians, ms) ─────────────────────────')
    hdr = f'{"Size":>8} {"RS_up":>7} {"AES_up":>7} {"S3_PUT":>8} {"UP_ms":>8} {"UP_MB/s":>7} '
    hdr += f'{"S3_GET":>8} {"RS_dl":>7} {"DL_ms":>8} {"DL_MB/s":>7}'
    print(hdr)
    for size_mb in FILE_SIZES:
        rows = [r for r in results if r.get('size_mb') == size_mb and 'error' not in r]
        if not rows:
            continue
        def med(key): return round(median([r[key] for r in rows]), 1)
        print(f'{size_mb:>7}MB '
              f'{med("up_rs_ms"):>7} {med("up_aes_ms"):>7} {med("up_net_ms"):>8} '
              f'{med("up_total_ms"):>8} {med("up_tp_mbs"):>7} '
              f'{med("dl_net_ms"):>8} {med("dl_rs_ms"):>7} '
              f'{med("dl_total_ms"):>8} {med("dl_tp_mbs"):>7}')


if __name__ == '__main__':
    run_ec_t3()
