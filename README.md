# Nested Secret Sharing Scheme (SSS) - Performance Evaluation

Multi-cloud data protection system using nested secret sharing with comprehensive performance testing.

## Architecture

- **9-piece distribution** (3 pieces per cloud provider)
- **2-of-3 Shamir threshold** for key recovery
- **XOR encryption** with NumPy optimization
- **Parallel upload** to 3 cloud providers

## Performance Results

- **Peak Throughput:** 95.1 MB/s (83% efficiency vs raw storage)
- **Parallel Advantage:** 21-110% faster than sequential
- **Latency Resilient:** Maintains 53 MB/s with mixed latency

## Installation
```bash
pip install -r requirements.txt --break-system-packages
```

## Test Configuration

Configure your MinIO endpoints in each test file:
```python
endpoints = [
    {'url': 'http://your-server:9000', 'bucket': 'bucket-1'},
    {'url': 'http://your-server:9010', 'bucket': 'bucket-2'},
    {'url': 'http://your-server:9020', 'bucket': 'bucket-3'}
]
```

## Running Tests

### Test 1: Sequential vs Parallel with Latency
```bash
python3 tests/test_complete_latency.py
```
Tests both upload approaches with different network latencies (0ms to 150ms).

**Results:** `results/sequential_vs_parallel_latency.txt`

### Test 2: Bandwidth Limitations
```bash
python3 tests/test_bandwidth_limits.py
```
Simulates clouds with different upload speeds.

**Results:** `results/bandwidth_limits_test.txt`

### Test 3: Computational Overhead
```bash
python3 tests/test_computational_overhead.py
```
Breaks down time spent in each component (encryption, SSS, network).

**Results:** `results/computational_overhead.txt`

### Test 4: Recovery Performance
```bash
python3 tests/test_recovery_fixed.py
```
Tests download and reconstruction performance.

**Results:** `results/recovery_performance.txt`

## Key Findings

### 1. Latency Impact
| Latency | Sequential | Parallel | Improvement |
|---------|-----------|----------|-------------|
| 0ms | 78.4 MB/s | 95.1 MB/s | +21.2% |
| 5ms | 51.2 MB/s | 73.9 MB/s | +44.3% |
| 150ms | 31.1 MB/s | 52.2 MB/s | +68.1% |

### 2. Bandwidth Bottleneck
System limited by **slowest cloud**:
- All fast (100 MB/s): 70.4 MB/s
- One slow (10 MB/s): 26.5 MB/s (72% degradation)

### 3. Computational Overhead
With NumPy optimization:
- Encryption: 16% of total time
- Network: 54% of total time
- 4x speedup vs pure Python

## Test Environment

- **Hardware:** TrueNAS with 3 MinIO instances
- **Network:** Local (no proxy required)
- **Python:** 3.12+
- **NumPy:** 2.4.0

## Citation

If you use this code for research, please cite:
```
[Your SNPD2026 paper citation]
```

## License

[Add your license]

## Contact

[Your contact information]
