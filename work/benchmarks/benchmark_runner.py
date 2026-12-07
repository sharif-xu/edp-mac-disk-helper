import subprocess, json, sys
from pathlib import Path

root = Path(__file__).resolve().parent
v062_dir = root / 'v062'
v100_dir = root / 'v100'
run_script = root / 'run_bench.py'

def run_once(target_dir, tag):
    cmd = [sys.executable, str(run_script), '--target-dir', str(target_dir), '--tag', tag]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)

print("Running 5 independent verified benchmark iterations for v0.6.2 and v1.0.0...")
runs_062 = []
runs_100 = []

for i in range(5):
    print(f"Iteration {i+1}/5...")
    r0 = run_once(v062_dir, f"062_run_{i}")
    r1 = run_once(v100_dir, f"100_run_{i}")
    runs_062.append(r0)
    runs_100.append(r1)

def avg(lst, key):
    return round(sum(item[key] for item in lst) / len(lst), 4)

report = {
    "iterations": 5,
    "v0.6.2": {
        "loaded_modules": runs_062[0]["loaded_modules"],
        "small_files_write_sec": avg(runs_062, "small_files_write_sec"),
        "small_files_write_kb_s": avg(runs_062, "small_files_write_kb_s"),
        "small_files_read_sec": avg(runs_062, "small_files_read_sec"),
        "small_files_read_kb_s": avg(runs_062, "small_files_read_kb_s"),
        "large_file_write_sec": avg(runs_062, "large_file_write_sec"),
        "large_file_write_mb_s": avg(runs_062, "large_file_write_mb_s"),
        "large_file_read_sec": avg(runs_062, "large_file_read_sec"),
        "large_file_read_mb_s": avg(runs_062, "large_file_read_mb_s"),
        "service_readonly_checks_sec": avg(runs_062, "service_readonly_checks_sec"),
        "integrity_verified": all(r["integrity_verified"] for r in runs_062)
    },
    "v1.0.0": {
        "loaded_modules": runs_100[0]["loaded_modules"],
        "small_files_write_sec": avg(runs_100, "small_files_write_sec"),
        "small_files_write_kb_s": avg(runs_100, "small_files_write_kb_s"),
        "small_files_read_sec": avg(runs_100, "small_files_read_sec"),
        "small_files_read_kb_s": avg(runs_100, "small_files_read_kb_s"),
        "large_file_write_sec": avg(runs_100, "large_file_write_sec"),
        "large_file_write_mb_s": avg(runs_100, "large_file_write_mb_s"),
        "large_file_read_sec": avg(runs_100, "large_file_read_sec"),
        "large_file_read_mb_s": avg(runs_100, "large_file_read_mb_s"),
        "service_readonly_checks_sec": avg(runs_100, "service_readonly_checks_sec"),
        "integrity_verified": all(r["integrity_verified"] for r in runs_100)
    }
}

# Calculate comparisons
report["comparisons"] = {
    "small_files_write": {
        "v0.6.2_kb_s": report["v0.6.2"]["small_files_write_kb_s"],
        "v1.0.0_kb_s": report["v1.0.0"]["small_files_write_kb_s"],
        "speedup_ratio": round(report["v1.0.0"]["small_files_write_kb_s"] / report["v0.6.2"]["small_files_write_kb_s"], 2)
    },
    "large_file_write": {
        "v0.6.2_mb_s": report["v0.6.2"]["large_file_write_mb_s"],
        "v1.0.0_mb_s": report["v1.0.0"]["large_file_write_mb_s"],
        "speedup_ratio": round(report["v1.0.0"]["large_file_write_mb_s"] / report["v0.6.2"]["large_file_write_mb_s"], 2)
    },
    "service_readonly_checks": {
        "v0.6.2_sec": report["v0.6.2"]["service_readonly_checks_sec"],
        "v1.0.0_sec": report["v1.0.0"]["service_readonly_checks_sec"],
        "speedup_ratio": round(report["v0.6.2"]["service_readonly_checks_sec"] / max(report["v1.0.0"]["service_readonly_checks_sec"], 0.0001), 2)
    }
}

output_file = root / "verified_benchmark_report.json"
output_file.write_text(json.dumps(report, indent=2, ensure_ascii=False))
print(f"Report saved to {output_file}")
print(json.dumps(report, indent=2, ensure_ascii=False))
