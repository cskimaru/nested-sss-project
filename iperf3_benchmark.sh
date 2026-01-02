#!/bin/bash
SERVER="133.16.241.50"
DURATION=10
ITERATIONS=5
OUTPUT_DIR="$HOME/nested-sss-project/network_tests"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RESULTS_DIR="$OUTPUT_DIR/$TIMESTAMP"

mkdir -p "$RESULTS_DIR"

echo "=============================================="
echo "iperf3 Benchmark - $ITERATIONS Iterations"
echo "Server: $SERVER"
echo "Results: $RESULTS_DIR"
echo "=============================================="

echo ""
echo ">>> TEST 1: TCP Upload (VM → TrueNAS)"
for i in $(seq 1 $ITERATIONS); do
    echo "  Run $i/$ITERATIONS..."
    iperf3 -c $SERVER -t $DURATION -J > "$RESULTS_DIR/upload_run${i}.json"
    sleep 2
done

echo ""
echo ">>> TEST 2: TCP Download (TrueNAS → VM)"
for i in $(seq 1 $ITERATIONS); do
    echo "  Run $i/$ITERATIONS..."
    iperf3 -c $SERVER -t $DURATION -R -J > "$RESULTS_DIR/download_run${i}.json"
    sleep 2
done

echo ""
echo ">>> TEST 3: Parallel 3 Streams"
for i in $(seq 1 $ITERATIONS); do
    echo "  Run $i/$ITERATIONS..."
    iperf3 -c $SERVER -t $DURATION -P 3 -J > "$RESULTS_DIR/parallel_run${i}.json"
    sleep 2
done

echo ""
echo "All tests complete! Results in: $RESULTS_DIR"
echo ""
echo ">>> Generating Summary..."

python3 << PYTHON
import json
import os
import statistics

results_dir = "$RESULTS_DIR"

def extract_bandwidth(filepath):
    try:
        with open(filepath) as f:
            data = json.load(f)
            if 'end' in data and 'sum_sent' in data['end']:
                return data['end']['sum_sent']['bits_per_second'] / 1000000
            elif 'end' in data and 'sum' in data['end']:
                return data['end']['sum']['bits_per_second'] / 1000000
    except:
        return None
    return None

def analyze_test(prefix, name):
    values = []
    for i in range(1, 6):
        filepath = os.path.join(results_dir, f"{prefix}_run{i}.json")
        if os.path.exists(filepath):
            bw = extract_bandwidth(filepath)
            if bw:
                values.append(bw)
    if values:
        mean = statistics.mean(values)
        stdev = statistics.stdev(values) if len(values) > 1 else 0
        print(f"\n{name}:")
        print(f"  Mean: {mean:.2f} Mbits/sec ({mean/8:.2f} MB/s)")
        print(f"  Std Dev: {stdev:.2f} Mbits/sec")
        print(f"  Min: {min(values):.2f} | Max: {max(values):.2f}")
        return {'mean': mean, 'stdev': stdev, 'values': values}
    return None

print("=" * 50)
print("BENCHMARK SUMMARY")
print("=" * 50)
analyze_test('upload', 'TCP Upload (VM -> TrueNAS)')
analyze_test('download', 'TCP Download (TrueNAS -> VM)')
analyze_test('parallel', 'Parallel 3 Streams')
PYTHON
