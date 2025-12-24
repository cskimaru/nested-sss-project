#!/usr/bin/env python3
"""
Results Generator for Nested Secret Sharing System
Generates publication-ready output (CSV, JSON, LaTeX tables) for Tier-1 papers
"""
import os
import json
import csv
from typing import Dict, List, Any, Optional
from datetime import datetime
from pathlib import Path


class ResultsGenerator:
    """Generate publication-ready results for research papers"""
    
    def __init__(self, output_dir: str = "results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.results: Dict[str, Any] = {}
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # ========================================
    # DATA COLLECTION
    # ========================================
    
    def add_benchmark_result(self, test_name: str, metrics: Dict):
        """Add a benchmark result"""
        if "benchmarks" not in self.results:
            self.results["benchmarks"] = []
        
        self.results["benchmarks"].append({
            "test_name": test_name,
            "timestamp": datetime.now().isoformat(),
            **metrics
        })
    
    def add_security_result(self, test_name: str, metrics: Dict):
        """Add a security analysis result"""
        if "security" not in self.results:
            self.results["security"] = []
        
        self.results["security"].append({
            "test_name": test_name,
            "timestamp": datetime.now().isoformat(),
            **metrics
        })
    
    def add_availability_result(self, test_name: str, metrics: Dict):
        """Add an availability test result"""
        if "availability" not in self.results:
            self.results["availability"] = []
        
        self.results["availability"].append({
            "test_name": test_name,
            "timestamp": datetime.now().isoformat(),
            **metrics
        })
    
    # ========================================
    # CSV EXPORT
    # ========================================
    
    def export_benchmarks_csv(self, filename: str = None) -> str:
        """Export benchmark results to CSV"""
        if "benchmarks" not in self.results or not self.results["benchmarks"]:
            return "No benchmark results to export"
        
        filename = filename or f"benchmarks_{self.timestamp}.csv"
        filepath = self.output_dir / filename
        
        # Get all unique keys
        all_keys = set()
        for result in self.results["benchmarks"]:
            all_keys.update(result.keys())
        
        # Sort keys for consistent output
        fieldnames = sorted(all_keys)
        
        with open(filepath, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for result in self.results["benchmarks"]:
                writer.writerow(result)
        
        return str(filepath)
    
    def export_all_csv(self) -> Dict[str, str]:
        """Export all results to CSV files"""
        exported = {}
        
        for category in ["benchmarks", "security", "availability"]:
            if category in self.results and self.results[category]:
                filename = f"{category}_{self.timestamp}.csv"
                filepath = self.output_dir / filename
                
                all_keys = set()
                for result in self.results[category]:
                    all_keys.update(result.keys())
                
                fieldnames = sorted(all_keys)
                
                with open(filepath, 'w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    for result in self.results[category]:
                        writer.writerow(result)
                
                exported[category] = str(filepath)
        
        return exported
    
    # ========================================
    # JSON EXPORT
    # ========================================
    
    def export_json(self, filename: str = None) -> str:
        """Export all results to JSON"""
        filename = filename or f"results_{self.timestamp}.json"
        filepath = self.output_dir / filename
        
        output = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "project": "Nested Secret Sharing System",
                "target_conference": "SNPD2026"
            },
            "results": self.results
        }
        
        with open(filepath, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        
        return str(filepath)
    
    # ========================================
    # LATEX TABLE GENERATION
    # ========================================
    
    def generate_benchmark_table_latex(self) -> str:
        """Generate LaTeX table for benchmark results"""
        if "benchmarks" not in self.results:
            return "% No benchmark results"
        
        latex = []
        latex.append("\\begin{table}[htbp]")
        latex.append("\\centering")
        latex.append("\\caption{Performance Benchmark Results}")
        latex.append("\\label{tab:benchmarks}")
        latex.append("\\begin{tabular}{|l|r|r|r|r|r|}")
        latex.append("\\hline")
        latex.append("\\textbf{File Size} & \\textbf{Upload (s)} & \\textbf{Download (s)} & \\textbf{Throughput (KB/s)} & \\textbf{CPU (\\%)} & \\textbf{Memory (MB)} \\\\")
        latex.append("\\hline")
        
        for result in self.results["benchmarks"]:
            size = result.get("size_kb", result.get("file_size_kb", "N/A"))
            upload = result.get("upload_time_sec", result.get("total_time_sec", 0))
            download = result.get("download_time_sec", 0)
            throughput = result.get("throughput_kbps", 0)
            cpu = result.get("cpu_percent_avg", 0)
            memory = result.get("memory_mb_peak", 0)
            
            latex.append(f"{size} KB & {upload:.4f} & {download:.4f} & {throughput:.2f} & {cpu:.1f} & {memory:.1f} \\\\")
        
        latex.append("\\hline")
        latex.append("\\end{tabular}")
        latex.append("\\end{table}")
        
        return "\n".join(latex)
    
    def generate_security_table_latex(self) -> str:
        """Generate LaTeX table for security results"""
        if "security" not in self.results:
            return "% No security results"
        
        latex = []
        latex.append("\\begin{table}[htbp]")
        latex.append("\\centering")
        latex.append("\\caption{Security Analysis Results}")
        latex.append("\\label{tab:security}")
        latex.append("\\begin{tabular}{|l|l|l|}")
        latex.append("\\hline")
        latex.append("\\textbf{Test} & \\textbf{Result} & \\textbf{Status} \\\\")
        latex.append("\\hline")
        
        for result in self.results["security"]:
            test_name = result.get("test_name", "Unknown")
            # Extract key metric
            if "entropy" in str(result).lower():
                value = result.get("encrypted_entropy", result.get("average_entropy", "N/A"))
                status = "PASS" if float(value) >= 7.5 else "FAIL"
            elif "unique" in str(result).lower():
                value = result.get("all_unique", False)
                status = "PASS" if value else "FAIL"
            else:
                value = result.get("result", "N/A")
                status = result.get("status", "N/A")
            
            latex.append(f"{test_name} & {value} & {status} \\\\")
        
        latex.append("\\hline")
        latex.append("\\end{tabular}")
        latex.append("\\end{table}")
        
        return "\n".join(latex)
    
    # ========================================
    # MARKDOWN REPORT
    # ========================================
    
    def generate_markdown_report(self) -> str:
        """Generate a comprehensive Markdown report"""
        md = []
        md.append("# Nested Secret Sharing System - Experimental Results")
        md.append(f"\n**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        md.append(f"**Target Conference:** SNPD2026")
        md.append("")
        
        # Benchmark Results
        if "benchmarks" in self.results and self.results["benchmarks"]:
            md.append("## Performance Benchmarks")
            md.append("")
            md.append("| File Size | Upload (s) | Download (s) | Throughput (KB/s) | Status |")
            md.append("|-----------|------------|--------------|-------------------|--------|")
            
            for r in self.results["benchmarks"]:
                size = r.get("size_kb", r.get("file_size_kb", "N/A"))
                upload = r.get("upload_time_sec", r.get("total_time_sec", 0))
                download = r.get("download_time_sec", 0)
                throughput = r.get("throughput_kbps", 0)
                status = "✓" if r.get("success", r.get("match", True)) else "✗"
                md.append(f"| {size} KB | {upload:.4f} | {download:.4f} | {throughput:.2f} | {status} |")
            md.append("")
        
        # Security Results
        if "security" in self.results and self.results["security"]:
            md.append("## Security Analysis")
            md.append("")
            md.append("| Test | Result | Status |")
            md.append("|------|--------|--------|")
            
            for r in self.results["security"]:
                test = r.get("test_name", "Unknown")
                result_val = r.get("result", r.get("value", "N/A"))
                status = "✓ PASS" if r.get("passed", True) else "✗ FAIL"
                md.append(f"| {test} | {result_val} | {status} |")
            md.append("")
        
        # Availability Results
        if "availability" in self.results and self.results["availability"]:
            md.append("## Availability Tests")
            md.append("")
            md.append("| Test | Clouds Down | Recovery | Status |")
            md.append("|------|-------------|----------|--------|")
            
            for r in self.results["availability"]:
                test = r.get("test_name", "Unknown")
                clouds = r.get("clouds_down", 0)
                recovery = r.get("recovery_success", "N/A")
                status = "✓" if r.get("expected_result", True) else "✗"
                md.append(f"| {test} | {clouds} | {recovery} | {status} |")
            md.append("")
        
        return "\n".join(md)
    
    def save_markdown_report(self, filename: str = None) -> str:
        """Save Markdown report to file"""
        filename = filename or f"RESULTS_REPORT_{self.timestamp}.md"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            f.write(self.generate_markdown_report())
        
        return str(filepath)
    
    # ========================================
    # STATISTICAL SUMMARY
    # ========================================
    
    def generate_statistics_summary(self) -> Dict:
        """Generate statistical summary of all results"""
        summary = {}
        
        if "benchmarks" in self.results and self.results["benchmarks"]:
            upload_times = [r.get("upload_time_sec", r.get("total_time_sec", 0)) 
                          for r in self.results["benchmarks"]]
            throughputs = [r.get("throughput_kbps", 0) for r in self.results["benchmarks"]]
            
            summary["benchmarks"] = {
                "total_tests": len(self.results["benchmarks"]),
                "upload_time_avg": sum(upload_times) / len(upload_times) if upload_times else 0,
                "upload_time_min": min(upload_times) if upload_times else 0,
                "upload_time_max": max(upload_times) if upload_times else 0,
                "throughput_avg": sum(throughputs) / len(throughputs) if throughputs else 0,
                "all_passed": all(r.get("success", r.get("match", True)) 
                                 for r in self.results["benchmarks"])
            }
        
        if "security" in self.results and self.results["security"]:
            summary["security"] = {
                "total_tests": len(self.results["security"]),
                "all_passed": all(r.get("passed", True) for r in self.results["security"])
            }
        
        if "availability" in self.results and self.results["availability"]:
            summary["availability"] = {
                "total_tests": len(self.results["availability"]),
                "all_passed": all(r.get("expected_result", True) 
                                 for r in self.results["availability"])
            }
        
        return summary
    
    # ========================================
    # COMPLETE EXPORT
    # ========================================
    
    def export_all(self) -> Dict[str, str]:
        """Export all results in all formats"""
        exported = {}
        
        # JSON
        exported["json"] = self.export_json()
        
        # CSV files
        csv_files = self.export_all_csv()
        exported.update(csv_files)
        
        # Markdown report
        exported["markdown"] = self.save_markdown_report()
        
        # LaTeX tables
        latex_file = self.output_dir / f"tables_{self.timestamp}.tex"
        with open(latex_file, 'w') as f:
            f.write("% LaTeX Tables for SNPD2026 Paper\n")
            f.write("% Generated: " + datetime.now().isoformat() + "\n\n")
            f.write(self.generate_benchmark_table_latex())
            f.write("\n\n")
            f.write(self.generate_security_table_latex())
        exported["latex"] = str(latex_file)
        
        return exported


# Standalone test
if __name__ == "__main__":
    generator = ResultsGenerator(output_dir="test_results")
    
    # Add sample benchmark results
    generator.add_benchmark_result("100KB_test", {
        "size_kb": 100,
        "upload_time_sec": 0.037,
        "download_time_sec": 0.022,
        "throughput_kbps": 2728,
        "success": True
    })
    
    generator.add_benchmark_result("1MB_test", {
        "size_kb": 1024,
        "upload_time_sec": 0.159,
        "download_time_sec": 0.118,
        "throughput_kbps": 6441,
        "success": True
    })
    
    # Add sample security results
    generator.add_security_result("entropy_analysis", {
        "encrypted_entropy": 7.95,
        "passed": True
    })
    
    generator.add_security_result("key_uniqueness", {
        "all_unique": True,
        "passed": True
    })
    
    # Add sample availability results
    generator.add_availability_result("single_cloud_failure", {
        "clouds_down": 1,
        "recovery_success": True,
        "expected_result": True
    })
    
    # Export all
    print("=== EXPORT TEST ===")
    exported = generator.export_all()
    for fmt, path in exported.items():
        print(f"{fmt}: {path}")
    
    print("\n=== MARKDOWN PREVIEW ===")
    print(generator.generate_markdown_report()[:500] + "...")
    
    print("\n=== STATISTICS SUMMARY ===")
    print(generator.generate_statistics_summary())
    
    print("\n✓ Results Generator module ready!")
