# NSS-EC Experiment Suite

## Background

The SNPD 2026-I paper (T1–T8) evaluated the **NSS** system: file split into 9 equal
pieces, each stored once per provider, Shamir SSS (k=2, n=3) on the master key only.

**Conference feedback** (reviewer): data availability is the key concern. When one
cloud is offline, the master key is recoverable (SSS threshold met) but the 3 data
pieces stored on that cloud are **permanently lost**.

**NSS-EC** (this suite) adds Reed-Solomon erasure coding at the data layer:
- zfec (k=6, m=3, n=9): any 6 of 9 shards reconstruct the file.
- 1 cloud offline → 3 shards unavailable → 6 of 9 still present → **full data recovery**.
- 2 clouds offline → 6 shards missing → recovery fails (correct).
- Storage overhead: 1.5× (9 shards vs 6 data shards per file).

## Files

| File | Description |
|------|-------------|
| `nss_ec_core.py` | Shared pipeline: RS encode/decode, AES-256-GCM, HKDF, Shamir SSS, S3 upload/download |
| `EC_T1_throughput.py` | Parallel vs sequential throughput (mirrors SNPD T1) |
| `EC_T2_network_resilience.py` | Throughput under latency/loss impairment (mirrors SNPD T2) |
| `EC_T3_pipeline_overhead.py` | Per-stage wall-clock breakdown (mirrors SNPD T3) |
| `EC_T4_data_availability.py` | **KEY TEST**: 1-cloud and 2-cloud offline scenarios |
| `EC_T5_T6_T7_T8_security.py` | Shannon entropy, tamper detection, threshold proof, key mismatch |

## Running the Suite

**All tests require the HP Z2 SFF G4 workstation with TrueNAS SCALE 25 testbed.**

```bash
# Install dependencies (once)
pip install boto3 cryptography zfec --break-system-packages

# Run all security tests (no root needed)
python3 EC_T5_T6_T7_T8_security.py

# Run throughput + pipeline tests (root for TCP tuning)
sudo python3 EC_T1_throughput.py
sudo python3 EC_T3_pipeline_overhead.py

# Run network resilience (root for tc-netem)
sudo python3 EC_T2_network_resilience.py

# Run availability test (the KEY NSS-EC contribution — no root needed)
python3 EC_T4_data_availability.py
```

## Testbed Configuration

| CSP (MinIO) | Port | RTT | Bandwidth |
|-------------|------|-----|-----------|
| Japan       | 9000 | 2 ms ± 0.5 ms | 1000 Mbit/s |
| APAC        | 9010 | 80 ms ± 5 ms  | 100 Mbit/s  |
| US          | 9020 | 180 ms ± 10 ms | 50 Mbit/s  |

## Results

Each script saves a JSON file to `results/` after every iteration (safe to interrupt).

Mapping to thesis chapter:

| Experiment | Thesis section | SNPD counterpart |
|------------|----------------|-----------------|
| EC-T1 | 4.4 Performance (NSS-EC) | T1 |
| EC-T2 | 4.4 Network resilience (NSS-EC) | T2 |
| EC-T3 | 4.4 Pipeline breakdown (NSS-EC) | T3 |
| **EC-T4** | **4.5 Data Availability (KEY)** | T4 (limitation overcome) |
| EC-T5 | 4.3 Confidentiality | T5 |
| EC-T6 | 4.3 Integrity | T6 |
| EC-T7 | 4.3 Availability threshold | T7 |
| EC-T8 | 4.3 Key-data mismatch | T8 |
