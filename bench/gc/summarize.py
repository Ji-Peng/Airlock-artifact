"""Render the measured CSV without copying benchmark values by hand."""
import csv
import sys

print("| Workload | Batch | Backend | Mode | Bytes/AND | Garble ns/AND | Eval ns/AND | Garble TSC/AND | Eval TSC/AND | Setup ns/AND |")
print("|---|---:|---|---|---:|---:|---:|---:|---:|---:|")
with open(sys.argv[1], newline="") as stream:
    for r in csv.DictReader(stream):
        print("| " + " | ".join(r[k] for k in [
            "workload", "batch", "backend", "mode", "payload_bytes_per_and", "garble_ns_per_and",
            "evaluate_ns_per_and", "garble_tsc_per_and",
            "evaluate_tsc_per_and", "public_setup_ns_per_and",
        ]) + " |")
