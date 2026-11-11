# NSS-EC — Nested Secret Sharing with Erasure Coding

**Cryptographically Sovereign Multi-Cloud Storage**  
KIT Master's Thesis | Noah Kimaru | 2026

---

## Overview

NSS-EC is a cryptographic pipeline for secure multi-cloud storage that achieves data sovereignty without requiring jurisdiction-specific infrastructure. It composes three production-grade cryptographic primitives in a nested pipeline:

1. **Reed-Solomon erasure coding** (zfec, k=6, m=3, n=9) — splits plaintext into 9 shards with 3-shard redundancy
2. **AES-256-GCM per-shard encryption** (HKDF-SHA256 derived keys) — each shard is independently encrypted
3. **Shamir Secret Sharing** (GF(2^521-1), k=2, n=3) — master key distributed across providers so no single provider can reconstruct it

---

## Repository Structure

```
nested-sss-project/
├── experiments/               # All experiments T01–T16
│   ├── T01_sequential_vs_parallel/
│   ├── T02_bandwidth_impact/
│   ├── T03_latency/
│   ├── T04_recovery_performance/
│   ├── T05_confidentiality/
│   ├── T06_integrity/
│   ├── T07_availability/
│   ├── T08_key_distribution/
│   ├── T09_provider_replacement/
│   ├── T10_data_availability_erasure/
│   ├── T11_proactive_resharing/
│   ├── T12_storage_efficiency/
│   ├── T13_sequential_failure/
│   ├── T14_throughput_diagnostic/
│   ├── T15_memory_profiling/
│   └── T16_pipeline_optimisation/
├── reports/                   # Word/PDF reports per experiment
├── thesis/                    # Master's thesis (Overleaf LaTeX + Word)
├── src/                       # Core NSS-EC library (shared across experiments)
├── config/                    # MinIO endpoints and credentials
└── misc/                      # Diagnostic and utility scripts
```

Each experiment folder contains the experiment script(s) and a `results/` subfolder with its JSON output.

---

## Experiment Summary

| ID | Title | Status |
|----|-------|--------|
| T01 | Sequential vs Parallel Upload Performance | Complete |
| T02 | Bandwidth Impact | Complete |
| T03 | Performance Under Network Latency | Complete |
| T04 | Download and Recovery Performance | Complete |
| T05 | Confidentiality — Single Provider Breach | Complete |
| T06 | Integrity — Corruption Detection | Complete |
| T07 | Availability — Cloud Failure Tolerance | Complete |
| T08 | Key Distribution Validation | Complete |
| T09 | Provider Replacement via Re-sharing | Complete |
| T10 | Data Availability with Erasure Coding | Complete |
| T11 | Proactive Secret Sharing — Periodic Re-keying | Complete |
| T12 | Storage Efficiency Comparison | Complete |
| T13 | Sequential Provider Failure Recovery | Complete |
| T14 | Throughput Diagnostic — TCP and boto3 Tuning | Complete |
| T15 | Memory Utilisation and Pipeline Stage Profiling | Complete |
| T16 | Pipeline Optimisation — Batch vs Stream | Part A ✓  Part B ✓  Part C pending |

---

## Infrastructure

- **MinIO on TrueNAS** at `133.16.241.50` — three CSP instances on ports 9000, 9010, 9020
- **HP Workstation** at `133.16.241.60` — experiment runner (user: nkimr25, venv: ~/nss_env)
- **Network emulation** via `tc netem + HTB`: Japan 1Gbit/2ms, APAC 100Mbit/80ms, US 50Mbit/180ms

---

## Key Libraries

| Layer | Library |
|-------|---------|
| Erasure coding | zfec |
| Encryption | pyca/cryptography (AES-256-GCM, HKDF-SHA256) |
| Secret sharing | Custom Shamir over GF(2^521-1) |
| Cloud transport | boto3 (S3-compatible) |
| Network emulation | tc netem / HTB |
