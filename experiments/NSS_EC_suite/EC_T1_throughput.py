#!/usr/bin/env python3
"""
EC-T1 — Parallel vs Sequential Upload/Download Throughput (NSS-EC)
===================================================================
Mirrors SNPD T1 but with the full NSS-EC pipeline (RS encode + AES-GCM + SSS).

Design:
  File sizes : 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000 MB  (8 sizes)
  Iterations : 30 per (size × mode)
  Modes      : PARALLEL (all 3 CSPs upload simultaneously, intra-CSP also parallel)
               SEQUENTIAL (one CSP at a time)
  Metric     : end-to-end upload throughput (MB/s), download throughput (MB/s),
               integrity verification (SHA-256 match), 128-bit GCM tag pass rate.

Expected outcome vs SNPD T1:
  - Parallel still faster than sequential (1.5× speedup expected).
  - Absolute throughput lower than NSS (no RS): 1.5× storage overhead, more CPU for
    RS encode/decode, but pipelined AES-GCM over 9 shards vs 9 sequential in NSS.
  - 100% integrity pass expected.

Run:
  sudo python3 EC_T1_throughput.py
  (sudo needed for TCP buffer tuning; will run without sudo at reduced throughput)

Results saved to: results/EC_T1_throughput_results.json
"""

import sys, os, json, time, hashlib, secrets
from pathlib import Path
from statistics import mean, median, stdev

sys.path.insert(0, str(Path(__file__).parent))
from nss_ec_core import NSSEC, apply_tcp_tuning, make_test_file, sha256_hex

RESULTS_DIR = Path(__file__).parent / 'results'
RESULTS_DIR.mkdir(exist_ok=True)
RESULT_FILE = RESULTS_DIR / 'EC_T1_throughput_results.json'

FILE_SIZES  = list(range(100, 1001, 100))   # 100..1000 MB
ITERATIONS  = 30                             # per size × mode

def run_ec_t1():
    apply_tcp_tuning()
    nss = NSSEC()
    all_results = []

    for mode in ['parallel', 'sequential']:
        for size_mb in FILE_SIZES:
            print(f'\n[EC-T1] mode={mode} size={size_mb}MB', flush=True)
            for it in range(1, ITERATIONS + 1):
                data_in   = make_test_file(size_mb)
                hash_in   = sha256_hex(data_in)

                try:
                    # Upload
                    if mode == 'parallel':
                        fid, meta, up_timing = nss.upload(data_in)
                    else:
                        # Sequential: upload CSPs one at a time
                        # Temporarily override NSSEC to use max_workers=1
                        import nss_ec_core as _core
                        orig = _core.ThreadPoolExecutor
                        class _Seq1:
                            def __init__(self, max_workers=None):
                                self._ex = orig(max_workers=1)
                            def __enter__(self): return self._ex.__enter__()
                            def __exit__(self, *a): return self._ex.__exit__(*a)
                        _core.ThreadPoolExecutor = _Seq1
                        fid, meta, up_timing = nss.upload(data_in)
                        _core.ThreadPoolExecutor = orig

                    # Download (all CSPs available)
                    data_out, dl_timing = nss.download(meta['file_id'], meta)
                    hash_out = sha256_hex(data_out)
                    integrity = (hash_out == hash_in)

                    up_tp = size_mb / (up_timing['total_ms'] / 1000)
                    dl_tp = size_mb / (dl_timing['total_ms'] / 1000)

                    rec = {
                        'mode':         mode,
                        'size_mb':      size_mb,
                        'iteration':    it,
                        'upload_ms':    round(up_timing['total_ms'], 1),
                        'download_ms':  round(dl_timing['total_ms'], 1),
                        'upload_tp_mbs':   round(up_tp, 2),
                        'download_tp_mbs': round(dl_tp, 2),
                        'integrity':    integrity,
                        'timing_up':    {k: round(v, 2) for k, v in up_timing.items()
                                         if k != 'per_csp_ms'},
                    }
                    print(f'  it={it:02d} up={up_tp:.1f} MB/s dl={dl_tp:.1f} MB/s '
                          f'ok={integrity}', flush=True)

                except Exception as exc:
                    rec = {'mode': mode, 'size_mb': size_mb, 'iteration': it,
                           'error': str(exc), 'integrity': False}
                    print(f'  it={it:02d} ERROR: {exc}', flush=True)

                all_results.append(rec)

                # Save after every iteration
                RESULT_FILE.write_text(json.dumps(all_results, indent=2))

    _print_summary(all_results)
    print(f'\n[EC-T1] Results saved to {RESULT_FILE}')

def _print_summary(results):
    print('\n── EC-T1 Summary ───────────────────────────────────────')
    for mode in ['parallel', 'sequential']:
        for size_mb in FILE_SIZES:
            rows = [r for r in results if r.get('mode') == mode
                    and r.get('size_mb') == size_mb and 'error' not in r]
            if not rows:
                continue
            ups = [r['upload_tp_mbs'] for r in rows]
            dls = [r['download_tp_mbs'] for r in rows]
            print(f'  {mode:12s} {size_mb:4d}MB  '
                  f'UL med={median(ups):.1f} mean={mean(ups):.1f}  '
                  f'DL med={median(dls):.1f} mean={mean(dls):.1f}  '
                  f'integrity={sum(r["integrity"] for r in rows)}/{len(rows)}')

if __name__ == '__main__':
    run_ec_t1()
