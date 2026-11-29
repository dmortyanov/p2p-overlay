#!/usr/bin/env python3
"""
scripts/benchmark_serialization.py — Runs real C++ CBOR vs JSON serialization
benchmark inside Docker (E1-8) and prints results from results/serialization_benchmark.csv.
"""

import csv
import os
import subprocess
import sys


def main():
    cwd = os.getcwd().replace("\\", "/")
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{cwd}:/host_app",
        "p2p-test",
        "bash", "-c",
        (
            "g++ -std=c++23 -O2 -I/app/src "
            "-isystem /app/build_test/vcpkg_installed/x64-linux/include "
            "/host_app/scripts/measure_metrics.cpp /app/build_test/libp2p_core.a "
            "/app/build_test/vcpkg_installed/x64-linux/debug/lib/libsodium.a "
            "/app/build_test/vcpkg_installed/x64-linux/debug/lib/libspdlogd.a "
            "/app/build_test/vcpkg_installed/x64-linux/debug/lib/libfmtd.a "
            "/app/build_test/vcpkg_installed/x64-linux/debug/lib/libtomlplusplus.a "
            "-lpthread -o /tmp/measure_metrics && cd /host_app && /tmp/measure_metrics"
        ),
    ]
    res = subprocess.run(cmd)
    if res.returncode != 0:
        return res.returncode

    csv_path = os.path.join("results", "serialization_benchmark.csv")
    if os.path.exists(csv_path):
        with open(csv_path, encoding="utf-8") as f:
            for row in csv.reader(f):
                print(" | ".join(row))
    return 0


if __name__ == "__main__":
    sys.exit(main())
