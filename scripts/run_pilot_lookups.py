#!/usr/bin/env python3
"""
scripts/run_pilot_lookups.py — Runs real C++ iterative DHT lookups in Docker (E2-9).
Executes 10 real async_lookup calls against a live 5-node cluster and writes
measured results to results/pilot_lookups.csv.
"""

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
    return res.returncode


if __name__ == "__main__":
    sys.exit(main())
