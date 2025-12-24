#!/usr/bin/env python3
"""
Performance Profiler for Nested Secret Sharing System
Provides CPU, Memory, and detailed timing metrics
"""
import os
import time
import threading
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime

# Try to import psutil, use fallback if not available
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    print("Warning: psutil not available, using basic profiling")


@dataclass
class OperationMetrics:
    """Metrics for a single operation"""
    operation_name: str
    start_time: float = 0.0
    end_time: float = 0.0
    duration_sec: float = 0.0
    cpu_percent_start: float = 0.0
    cpu_percent_end: float = 0.0
    cpu_percent_avg: float = 0.0
    memory_mb_start: float = 0.0
    memory_mb_end: float = 0.0
    memory_mb_peak: float = 0.0
    bytes_processed: int = 0
    throughput_mbps: float = 0.0


class PerformanceProfiler:
    """Performance profiling for research metrics"""
    
    def __init__(self):
        if PSUTIL_AVAILABLE:
            self.process = psutil.Process(os.getpid())
        else:
            self.process = None
        self.operations: Dict[str, OperationMetrics] = {}
        self.current_operation: Optional[str] = None
        self._monitoring = False
        self._cpu_samples: List[float] = []
        self._memory_samples: List[float] = []
        self._monitor_thread: Optional[threading.Thread] = None
    
    def _get_cpu_percent(self) -> float:
        """Get CPU percent, with fallback"""
        if PSUTIL_AVAILABLE and self.process:
            try:
                return self.process.cpu_percent()
            except:
                pass
        return 0.0
    
    def _get_memory_mb(self) -> float:
        """Get memory in MB, with fallback"""
        if PSUTIL_AVAILABLE and self.process:
            try:
                return self.process.memory_info().rss / (1024 * 1024)
            except:
                pass
        # Fallback: read from /proc on Linux
        try:
            with open('/proc/self/status', 'r') as f:
                for line in f:
                    if line.startswith('VmRSS:'):
                        return int(line.split()[1]) / 1024  # KB to MB
        except:
            pass
        return 0.0
    
    def start_operation(self, operation_name: str, bytes_to_process: int = 0):
        """Start timing an operation"""
        metrics = OperationMetrics(operation_name=operation_name)
        metrics.start_time = time.perf_counter()
        metrics.cpu_percent_start = self._get_cpu_percent()
        metrics.memory_mb_start = self._get_memory_mb()
        metrics.bytes_processed = bytes_to_process
        
        self.operations[operation_name] = metrics
        self.current_operation = operation_name
        
        self._start_monitoring()
        return metrics
    
    def end_operation(self, operation_name: str) -> OperationMetrics:
        """End timing an operation"""
        if operation_name not in self.operations:
            raise ValueError(f"Operation {operation_name} was not started")
        
        self._stop_monitoring()
        
        metrics = self.operations[operation_name]
        metrics.end_time = time.perf_counter()
        metrics.duration_sec = metrics.end_time - metrics.start_time
        metrics.cpu_percent_end = self._get_cpu_percent()
        metrics.memory_mb_end = self._get_memory_mb()
        
        if self._cpu_samples:
            metrics.cpu_percent_avg = sum(self._cpu_samples) / len(self._cpu_samples)
        if self._memory_samples:
            metrics.memory_mb_peak = max(self._memory_samples)
        
        if metrics.duration_sec > 0 and metrics.bytes_processed > 0:
            metrics.throughput_mbps = (metrics.bytes_processed / (1024 * 1024)) / metrics.duration_sec
        
        self.current_operation = None
        self._cpu_samples = []
        self._memory_samples = []
        
        return metrics
    
    def _start_monitoring(self):
        """Start background monitoring"""
        self._monitoring = True
        self._cpu_samples = []
        self._memory_samples = []
        
        def monitor():
            while self._monitoring:
                try:
                    self._cpu_samples.append(self._get_cpu_percent())
                    self._memory_samples.append(self._get_memory_mb())
                except:
                    pass
                time.sleep(0.1)
        
        self._monitor_thread = threading.Thread(target=monitor, daemon=True)
        self._monitor_thread.start()
    
    def _stop_monitoring(self):
        """Stop background monitoring"""
        self._monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=0.5)
    
    class ProfileContext:
        """Context manager for profiling"""
        def __init__(self, profiler, operation_name: str, bytes_to_process: int = 0):
            self.profiler = profiler
            self.operation_name = operation_name
            self.bytes_to_process = bytes_to_process
            self.metrics = None
        
        def __enter__(self):
            self.profiler.start_operation(self.operation_name, self.bytes_to_process)
            return self
        
        def __exit__(self, exc_type, exc_val, exc_tb):
            self.metrics = self.profiler.end_operation(self.operation_name)
            return False
    
    def profile(self, operation_name: str, bytes_to_process: int = 0):
        """Create profiling context manager"""
        return self.ProfileContext(self, operation_name, bytes_to_process)
    
    def get_system_info(self) -> Dict:
        """Get system information"""
        info = {
            "platform": os.uname().sysname if hasattr(os, 'uname') else "Unknown",
            "psutil_available": PSUTIL_AVAILABLE
        }
        
        if PSUTIL_AVAILABLE:
            try:
                info["cpu_count"] = psutil.cpu_count()
                info["cpu_count_physical"] = psutil.cpu_count(logical=False)
                info["total_memory_gb"] = psutil.virtual_memory().total / (1024**3)
                info["available_memory_gb"] = psutil.virtual_memory().available / (1024**3)
            except:
                pass
        else:
            # Fallback for Linux
            try:
                info["cpu_count"] = os.cpu_count()
                with open('/proc/meminfo', 'r') as f:
                    for line in f:
                        if line.startswith('MemTotal:'):
                            info["total_memory_gb"] = int(line.split()[1]) / (1024**2)
                        elif line.startswith('MemAvailable:'):
                            info["available_memory_gb"] = int(line.split()[1]) / (1024**2)
            except:
                info["cpu_count"] = os.cpu_count() or 1
        
        return info
    
    def get_current_usage(self) -> Dict:
        """Get current resource usage"""
        return {
            "cpu_percent": self._get_cpu_percent(),
            "memory_mb": self._get_memory_mb()
        }
    
    def profile_cloud_operations(self, cloud_timings: Dict[str, float]) -> Dict:
        """Analyze timing variance across clouds"""
        if not cloud_timings:
            return {"error": "No cloud timings"}
        
        times = list(cloud_timings.values())
        avg_time = sum(times) / len(times)
        
        variance = sum((t - avg_time) ** 2 for t in times) / len(times)
        std_dev = variance ** 0.5
        
        return {
            "cloud_timings": cloud_timings,
            "min_time_sec": round(min(times), 4),
            "max_time_sec": round(max(times), 4),
            "avg_time_sec": round(avg_time, 4),
            "std_dev_sec": round(std_dev, 4),
            "fastest_cloud": min(cloud_timings, key=cloud_timings.get),
            "slowest_cloud": max(cloud_timings, key=cloud_timings.get),
            "timing_spread_percent": round(((max(times) - min(times)) / avg_time) * 100, 2) if avg_time > 0 else 0
        }
    
    def calculate_statistics(self, values: List[float]) -> Dict:
        """Calculate statistics"""
        if not values:
            return {"error": "No values"}
        
        n = len(values)
        mean = sum(values) / n
        variance = sum((x - mean) ** 2 for x in values) / n
        std_dev = variance ** 0.5
        sorted_values = sorted(values)
        
        return {
            "count": n,
            "min": round(min(values), 6),
            "max": round(max(values), 6),
            "mean": round(mean, 6),
            "median": round(sorted_values[n // 2], 6),
            "std_dev": round(std_dev, 6)
        }
    
    def generate_performance_report(self) -> Dict:
        """Generate performance report"""
        report = {
            "report_title": "Performance Analysis Report",
            "generated_at": datetime.now().isoformat(),
            "system_info": self.get_system_info(),
            "operations": {}
        }
        
        for name, metrics in self.operations.items():
            report["operations"][name] = {
                "duration_sec": round(metrics.duration_sec, 4),
                "cpu_percent_avg": round(metrics.cpu_percent_avg, 2),
                "memory_mb_peak": round(metrics.memory_mb_peak, 2),
                "throughput_mbps": round(metrics.throughput_mbps, 4)
            }
        
        return report


if __name__ == "__main__":
    profiler = PerformanceProfiler()
    
    print("=== SYSTEM INFO ===")
    print(profiler.get_system_info())
    
    print("\n=== PROFILE TEST ===")
    with profiler.profile("test_op", bytes_to_process=1024*1024) as ctx:
        data = os.urandom(1024 * 1024)
        time.sleep(0.3)
    
    print(f"Duration: {ctx.metrics.duration_sec:.4f} sec")
    print(f"Memory: {ctx.metrics.memory_mb_peak:.2f} MB")
    
    print("\nPerformance Profiler ready!")
