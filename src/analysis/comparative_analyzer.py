#!/usr/bin/env python3
"""
Comparative Analyzer for Nested Secret Sharing System
Compares SSS performance against baselines for Tier-1 publication
"""
import os
import time
import hashlib
from typing import Dict, List, Tuple
from datetime import datetime


class ComparativeAnalyzer:
    """Compare Nested SSS against baseline methods"""
    
    def __init__(self):
        self.comparisons: Dict[str, Dict] = {}
    
    # ========================================
    # BASELINE: RAW TRANSFER (No encryption)
    # ========================================
    
    def measure_raw_transfer_baseline(self, data: bytes) -> Dict:
        """
        Measure raw data transfer time (no encryption, no SSS)
        This is the theoretical minimum time
        """
        size_bytes = len(data)
        
        # Simulate raw write
        start = time.perf_counter()
        # Just hash the data to simulate minimal processing
        _ = hashlib.sha256(data).digest()
        end = time.perf_counter()
        
        raw_time = end - start
        
        result = {
            "operation": "raw_transfer_baseline",
            "size_bytes": size_bytes,
            "size_kb": size_bytes / 1024,
            "time_sec": raw_time,
            "throughput_mbps": (size_bytes / (1024 * 1024)) / raw_time if raw_time > 0 else 0
        }
        
        self.comparisons["raw_baseline"] = result
        return result
    
    # ========================================
    # BASELINE: AES-ONLY (No SSS)
    # ========================================
    
    def measure_aes_only_baseline(self, data: bytes, aes_encrypt_func) -> Dict:
        """
        Measure AES encryption only (no secret sharing)
        Shows the overhead of encryption alone
        """
        size_bytes = len(data)
        
        # Generate key
        key = os.urandom(32)
        
        # Measure encryption time
        start = time.perf_counter()
        encrypted = aes_encrypt_func(data, key)
        encrypt_time = time.perf_counter() - start
        
        result = {
            "operation": "aes_only_baseline",
            "size_bytes": size_bytes,
            "size_kb": size_bytes / 1024,
            "encryption_time_sec": encrypt_time,
            "throughput_mbps": (size_bytes / (1024 * 1024)) / encrypt_time if encrypt_time > 0 else 0,
            "encrypted_size_bytes": len(encrypted) if isinstance(encrypted, bytes) else size_bytes
        }
        
        self.comparisons["aes_baseline"] = result
        return result
    
    # ========================================
    # STORAGE OVERHEAD ANALYSIS
    # ========================================
    
    def calculate_storage_overhead(self, 
                                    original_size: int,
                                    total_stored_size: int,
                                    num_pieces: int,
                                    num_clouds: int) -> Dict:
        """
        Calculate storage overhead of the SSS scheme
        
        Traditional SSS: n * original_size (each share = original size)
        Our scheme: Uses encryption + SSS on keys only
        """
        # Traditional SSS overhead (each share = full size)
        traditional_sss_total = original_size * num_pieces
        traditional_overhead = ((traditional_sss_total - original_size) / original_size) * 100
        
        # Our scheme overhead
        our_overhead = ((total_stored_size - original_size) / original_size) * 100
        
        # Theoretical minimum (just replication factor)
        replication_factor = num_pieces / num_clouds
        minimum_total = original_size * replication_factor
        
        result = {
            "original_size_bytes": original_size,
            "original_size_kb": original_size / 1024,
            "total_stored_bytes": total_stored_size,
            "total_stored_kb": total_stored_size / 1024,
            "num_pieces": num_pieces,
            "num_clouds": num_clouds,
            "our_overhead_percent": round(our_overhead, 2),
            "traditional_sss_overhead_percent": round(traditional_overhead, 2),
            "overhead_savings_percent": round(traditional_overhead - our_overhead, 2),
            "storage_efficiency": round((original_size / total_stored_size) * 100, 2),
            "replication_factor": round(total_stored_size / original_size, 2)
        }
        
        self.comparisons["storage_overhead"] = result
        return result
    
    # ========================================
    # OVERHEAD BREAKDOWN
    # ========================================
    
    def calculate_operation_overhead(self,
                                      split_time: float,
                                      encrypt_time: float,
                                      sss_time: float,
                                      upload_time: float,
                                      total_time: float) -> Dict:
        """
        Break down overhead by operation type
        Shows where time is spent in the pipeline
        """
        # Calculate percentages
        total_ops = split_time + encrypt_time + sss_time + upload_time
        
        result = {
            "split_time_sec": round(split_time, 4),
            "split_percent": round((split_time / total_time) * 100, 2) if total_time > 0 else 0,
            "encrypt_time_sec": round(encrypt_time, 4),
            "encrypt_percent": round((encrypt_time / total_time) * 100, 2) if total_time > 0 else 0,
            "sss_time_sec": round(sss_time, 4),
            "sss_percent": round((sss_time / total_time) * 100, 2) if total_time > 0 else 0,
            "upload_time_sec": round(upload_time, 4),
            "upload_percent": round((upload_time / total_time) * 100, 2) if total_time > 0 else 0,
            "total_time_sec": round(total_time, 4),
            "crypto_overhead_percent": round(((encrypt_time + sss_time) / total_time) * 100, 2) if total_time > 0 else 0,
            "network_percent": round((upload_time / total_time) * 100, 2) if total_time > 0 else 0
        }
        
        self.comparisons["operation_overhead"] = result
        return result
    
    # ========================================
    # SSS vs ENCRYPTION COMPARISON
    # ========================================
    
    def compare_sss_vs_aes(self, 
                           sss_time: float, 
                           aes_time: float,
                           file_size_kb: float) -> Dict:
        """
        Compare SSS overhead vs pure AES encryption
        """
        overhead_sec = sss_time - aes_time
        overhead_percent = ((sss_time - aes_time) / aes_time) * 100 if aes_time > 0 else 0
        
        result = {
            "file_size_kb": file_size_kb,
            "sss_total_time_sec": round(sss_time, 4),
            "aes_only_time_sec": round(aes_time, 4),
            "sss_overhead_sec": round(overhead_sec, 4),
            "sss_overhead_percent": round(overhead_percent, 2),
            "sss_throughput_kbps": round(file_size_kb / sss_time, 2) if sss_time > 0 else 0,
            "aes_throughput_kbps": round(file_size_kb / aes_time, 2) if aes_time > 0 else 0,
            "acceptable_overhead": overhead_percent < 100  # Less than 2x is acceptable
        }
        
        self.comparisons["sss_vs_aes"] = result
        return result
    
    # ========================================
    # RECOVERY TIME OBJECTIVE (RTO)
    # ========================================
    
    def calculate_rto(self,
                      download_time: float,
                      decrypt_time: float,
                      reconstruct_time: float,
                      sss_reconstruct_time: float) -> Dict:
        """
        Calculate Recovery Time Objective for enterprise metrics
        RTO = Time to recover data after initiating recovery
        """
        total_rto = download_time + decrypt_time + reconstruct_time + sss_reconstruct_time
        
        result = {
            "download_time_sec": round(download_time, 4),
            "decrypt_time_sec": round(decrypt_time, 4),
            "reconstruct_time_sec": round(reconstruct_time, 4),
            "sss_reconstruct_time_sec": round(sss_reconstruct_time, 4),
            "total_rto_sec": round(total_rto, 4),
            "rto_minutes": round(total_rto / 60, 2),
            "rto_rating": "EXCELLENT" if total_rto < 60 else 
                         "GOOD" if total_rto < 300 else
                         "ACCEPTABLE" if total_rto < 900 else "NEEDS_IMPROVEMENT"
        }
        
        self.comparisons["rto"] = result
        return result
    
    # ========================================
    # NETWORK SPEED IMPACT ANALYSIS
    # ========================================
    
    def analyze_network_impact(self,
                                file_size_kb: float,
                                measured_time_sec: float,
                                network_speed_mbps: float) -> Dict:
        """
        Analyze how network speed affects overall performance
        """
        # Theoretical transfer time at given network speed
        theoretical_time = (file_size_kb / 1024) / network_speed_mbps
        
        # Processing overhead
        processing_overhead = measured_time_sec - theoretical_time
        
        # Estimate times at different network speeds
        estimates = {}
        for speed_name, speed_mbps in [("10Mbps", 1.25), ("100Mbps", 12.5), 
                                        ("1Gbps", 125), ("10Gbps", 1250)]:
            transfer_time = (file_size_kb / 1024) / speed_mbps
            total_time = transfer_time + processing_overhead
            estimates[speed_name] = {
                "transfer_time_sec": round(transfer_time, 4),
                "total_time_sec": round(total_time, 4),
                "throughput_kbps": round(file_size_kb / total_time, 2) if total_time > 0 else 0
            }
        
        result = {
            "file_size_kb": file_size_kb,
            "measured_time_sec": round(measured_time_sec, 4),
            "network_speed_mbps": network_speed_mbps,
            "theoretical_transfer_sec": round(theoretical_time, 4),
            "processing_overhead_sec": round(processing_overhead, 4),
            "processing_overhead_percent": round((processing_overhead / measured_time_sec) * 100, 2) if measured_time_sec > 0 else 0,
            "network_estimates": estimates
        }
        
        self.comparisons["network_impact"] = result
        return result
    
    # ========================================
    # SCALABILITY PROJECTION
    # ========================================
    
    def project_scalability(self,
                            benchmarks: List[Dict],
                            target_sizes_gb: List[float] = [1, 10, 100]) -> Dict:
        """
        Project performance for larger file sizes based on benchmarks
        """
        if len(benchmarks) < 2:
            return {"error": "Need at least 2 benchmark points for projection"}
        
        # Extract data points
        sizes_kb = [b.get("size_kb", b.get("file_size_kb", 0)) for b in benchmarks]
        times_sec = [b.get("upload_time_sec", b.get("total_time_sec", 0)) for b in benchmarks]
        
        # Simple linear regression for time vs size
        n = len(sizes_kb)
        sum_x = sum(sizes_kb)
        sum_y = sum(times_sec)
        sum_xy = sum(x * y for x, y in zip(sizes_kb, times_sec))
        sum_x2 = sum(x * x for x in sizes_kb)
        
        # Slope and intercept
        slope = (n * sum_xy - sum_x * sum_y) / (n * sum_x2 - sum_x * sum_x) if (n * sum_x2 - sum_x * sum_x) != 0 else 0
        intercept = (sum_y - slope * sum_x) / n
        
        # Project for target sizes
        projections = {}
        for size_gb in target_sizes_gb:
            size_kb = size_gb * 1024 * 1024
            projected_time_sec = slope * size_kb + intercept
            projected_time_hours = projected_time_sec / 3600
            
            projections[f"{size_gb}GB"] = {
                "size_kb": size_kb,
                "projected_time_sec": round(projected_time_sec, 2),
                "projected_time_hours": round(projected_time_hours, 2),
                "projected_throughput_kbps": round(size_kb / projected_time_sec, 2) if projected_time_sec > 0 else 0
            }
        
        result = {
            "benchmark_points": len(benchmarks),
            "regression_slope": round(slope, 8),
            "regression_intercept": round(intercept, 4),
            "projections": projections,
            "model_quality": "LINEAR"
        }
        
        self.comparisons["scalability"] = result
        return result
    
    # ========================================
    # COMPREHENSIVE COMPARISON REPORT
    # ========================================
    
    def generate_comparison_report(self) -> Dict:
        """Generate comprehensive comparison report"""
        report = {
            "report_title": "Comparative Analysis Report - Nested Secret Sharing System",
            "generated_at": datetime.now().isoformat(),
            "comparisons": self.comparisons,
            "summary": self._generate_summary()
        }
        return report
    
    def _generate_summary(self) -> Dict:
        """Generate summary of all comparisons"""
        summary = {
            "total_comparisons": len(self.comparisons),
            "analyses_performed": list(self.comparisons.keys())
        }
        
        if "sss_vs_aes" in self.comparisons:
            summary["sss_overhead"] = f"{self.comparisons['sss_vs_aes']['sss_overhead_percent']}%"
        
        if "storage_overhead" in self.comparisons:
            summary["storage_efficiency"] = f"{self.comparisons['storage_overhead']['storage_efficiency']}%"
        
        if "rto" in self.comparisons:
            summary["rto_rating"] = self.comparisons['rto']['rto_rating']
        
        return summary


# Standalone test
if __name__ == "__main__":
    analyzer = ComparativeAnalyzer()
    
    print("=== STORAGE OVERHEAD TEST ===")
    result = analyzer.calculate_storage_overhead(
        original_size=1024*1024,  # 1MB
        total_stored_size=1024*1024*1.5,  # 1.5MB stored
        num_pieces=9,
        num_clouds=3
    )
    print(f"Our overhead: {result['our_overhead_percent']}%")
    print(f"Traditional SSS would be: {result['traditional_sss_overhead_percent']}%")
    print(f"Savings: {result['overhead_savings_percent']}%")
    
    print("\n=== OPERATION OVERHEAD TEST ===")
    result = analyzer.calculate_operation_overhead(
        split_time=0.001,
        encrypt_time=0.015,
        sss_time=0.002,
        upload_time=0.150,
        total_time=0.168
    )
    print(f"Crypto overhead: {result['crypto_overhead_percent']}%")
    print(f"Network: {result['network_percent']}%")
    
    print("\n=== RTO TEST ===")
    result = analyzer.calculate_rto(
        download_time=0.10,
        decrypt_time=0.02,
        reconstruct_time=0.001,
        sss_reconstruct_time=0.003
    )
    print(f"Total RTO: {result['total_rto_sec']} sec")
    print(f"Rating: {result['rto_rating']}")
    
    print("\n=== SCALABILITY PROJECTION ===")
    benchmarks = [
        {"size_kb": 100, "upload_time_sec": 0.037},
        {"size_kb": 1024, "upload_time_sec": 0.159},
        {"size_kb": 10240, "upload_time_sec": 1.449},
        {"size_kb": 102400, "upload_time_sec": 23.50},
    ]
    result = analyzer.project_scalability(benchmarks, target_sizes_gb=[1, 10, 100])
    for size, proj in result["projections"].items():
        print(f"{size}: {proj['projected_time_hours']} hours")
    
    print("\n✓ Comparative Analyzer module ready!")
