"""Compare two versions of the shared table with the local table benchmark.

Run on Linux or WSL. Each run creates its own table in the retained work
directory. The source directories must contain table.c and table.h.
"""

import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile


METRICS = ("hit_per_sec", "miss_per_sec", "hit_p99_ns", "miss_p99_ns",
           "insert_ns_per_op", "eviction_ns_per_op")


def summarize(rows):
    result = {}
    for metric in METRICS:
        values = [row[metric] for row in rows]
        median = statistics.median(values)
        mad = statistics.median(abs(value - median) for value in values)
        result[metric] = {"median": median, "mad_percent": 100 * mad / median,
                          "min": min(values), "max": max(values)}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--cpu", type=int, help="Pin both versions to this CPU")
    parser.add_argument("--work-dir", type=Path, help="Parent directory for retained files")
    args = parser.parse_args()
    if not hasattr(os, "nice") or args.rounds < 1:
        parser.error("Linux or WSL and at least one round are required")
    if args.cpu is not None and args.cpu not in os.sched_getaffinity(0):
        parser.error("requested CPU is unavailable")
    os.nice(19)
    if args.cpu is not None:
        os.sched_setaffinity(0, {args.cpu})
    sources = {"before": args.before.resolve(strict=True), "after": args.after.resolve(strict=True)}
    root = Path(tempfile.mkdtemp(prefix="honeypot-table-benchmark-", dir=args.work_dir))
    print(f"Artifacts: {root}", flush=True)
    bench = Path(__file__).resolve().with_name("bench.c")
    for name, source in sources.items():
        subprocess.run(["cc", "-std=gnu17", "-O3", "-Wall", "-Wextra", "-Werror",
                        "-pthread", "-I", str(source), str(bench), str(source / "table.c"),
                        "-o", str(root / name)], check=True)
    rows = []
    for round_index in range(args.rounds):
        order = ("before", "after") if round_index % 2 == 0 else ("after", "before")
        for name in order:
            output = subprocess.check_output(
                [str(root / name), str(root / f"{name}-{round_index + 1}.table"), "ipv4-mapped"],
                text=True,
            )
            values = dict(re.findall(r"([a-z_0-9]+)=([0-9]+(?:\.[0-9]+)?)", output))
            rows.append({"version": name, "round": round_index + 1,
                         **{metric: float(values[metric]) for metric in METRICS}})
        print(f"Round {round_index + 1}/{args.rounds} completed", flush=True)
    summary = {name: summarize([row for row in rows if row["version"] == name])
               for name in sources}
    report = {"sources": {name: str(path) for name, path in sources.items()},
              "cpu": args.cpu, "rounds": args.rounds, "runs": rows, "summary": summary}
    (root / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    for metric in METRICS:
        print(metric, *(f"{name}={summary[name][metric]['median']:.2f} "
                        f"(MAD {summary[name][metric]['mad_percent']:.1f}%)" for name in sources))


if __name__ == "__main__":
    main()
