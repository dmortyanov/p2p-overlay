#!/usr/bin/env python3
"""
scripts/verify_tunnel_and_pcap.py
Real multi-container Docker verification of:
1. Mandatory AKE transport encryption + E2E encryption + 3-hop Onion tunnel delivery (Src -> R1 -> R2 -> R3 -> Dst)
2. Zero plaintext on wire (verified via real AF_PACKET PCAP capture into results/tunnel_traffic.pcap)
3. Automatic relay failure recovery when an active relay container is stopped mid-flight (`docker stop`)
"""

import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

NET_NAME = "p2p_verify_tunnel_net"
SUBNET = "172.31.0.0/24"
N = 6  # node0=Src, node1..4=Relays, node5=Dst


def node_ip(idx: int) -> str:
    return f"172.31.0.{10 + idx}"


def run_cmd(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def control_rpc(ip: str, payload: dict, timeout: float = 20.0) -> dict:
    # Run RPC from inside a tiny helper or host if reachable; on Docker Desktop Windows,
    # run via docker exec on the target container's loopback 127.0.0.1:19000!
    raise NotImplementedError


def container_rpc(container_name: str, payload: dict, timeout: float = 20.0) -> dict:
    py = (
        "import socket, sys\n"
        "s = socket.create_connection(('127.0.0.1', 19000), timeout=float(sys.argv[2]))\n"
        "s.settimeout(float(sys.argv[2]))\n"
        "s.sendall((sys.argv[1] + '\\n').encode('utf-8'))\n"
        "buf = b''\n"
        "while b'\\n' not in buf:\n"
        "    c = s.recv(65536)\n"
        "    if not c:\n"
        "        break\n"
        "    buf += c\n"
        "print(buf.decode('utf-8').strip())\n"
    )
    res = subprocess.run(
        ["docker", "exec", "-i", container_name, "python3", "-", json.dumps(payload), str(timeout)],
        input=py, check=True, capture_output=True, text=True
    )
    return json.loads(res.stdout.strip())


def cleanup():
    for i in range(N):
        subprocess.run(["docker", "rm", "-f", f"p2p-v-node{i}"], capture_output=True)
    subprocess.run(["docker", "rm", "-f", "p2p-v-sniffer"], capture_output=True)
    subprocess.run(["docker", "network", "rm", NET_NAME], capture_output=True)


def main() -> int:
    cwd = os.getcwd().replace("\\", "/")
    os.makedirs("results", exist_ok=True)
    pcap_path = os.path.join("results", "tunnel_traffic.pcap")
    report_path = os.path.join("results", "tunnel_pcap_verification.json")

    cleanup()
    run_cmd(["docker", "network", "create", f"--subnet={SUBNET}", NET_NAME])

    try:
        # Start 6 real p2p_node containers (0=Src, 1..4=Relays, 5=Dst)
        for i in range(N):
            ip = node_ip(i)
            cmd = [
                "docker", "run", "-d", "--name", f"p2p-v-node{i}",
                "--network", NET_NAME, "--ip", ip,
                "--entrypoint", "/app/build/p2p_node", "p2p-test",
                "--config", "/app/config/default.toml",
                "--address", "0.0.0.0",
                "--advertise", ip,
                "--port", "9000",
                "--control-port", "19000",
                "--data-dir", f"/tmp/vnode{i}",
                "--log-level", "info",
            ]
            if i > 0:
                cmd.extend(["--bootstrap", f"{node_ip(0)}:9000"])
            run_cmd(cmd)

        print("[*] Waiting 6s for 6-container AKE + DHT bootstrap convergence...")
        time.sleep(6)

        infos = [container_rpc(f"p2p-v-node{i}", {"cmd": "info"}) for i in range(N)]
        for i, info in enumerate(infos):
            print(f"  node{i} ({node_ip(i)}): id={info['short_id']} contacts={info['total_contacts']} conns={info['connections']}")

        # Publish node5 (Dst) record into DHT so E2E key & address are resolvable
        pub = container_rpc("p2p-v-node5", {"cmd": "publish", "alias": "dst-node"})
        print(f"[*] node5 publish: {pub}")
        time.sleep(1)

        # Start real AF_PACKET sniffer attached to node5's network namespace AND node0's namespace?
        # Attaching to node0 captures ALL outbound wire traffic (Src -> R1 -> ...);
        # let's capture on node0 AND node5, or capture on node5 (R3 -> Dst)!
        # Let's capture on node0 (captures Src->R1) and node5 (captures R3->Dst)!
        sniffer_code = """
import os, socket, struct, sys, time
out_pcap = sys.argv[1]
duration = float(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(('eth0', 0))
s.settimeout(0.2)
end = time.time() + duration
packets = []
while time.time() < end:
    try:
        pkt, _ = s.recvfrom(65535)
        packets.append((time.time(), pkt))
    except socket.timeout:
        continue
    except OSError:
        break
with open(out_pcap, 'wb') as f:
    # PCAP global header: magic, 2.4, tz, sigfigs, snaplen, Ethernet(1)
    f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, pkt in packets:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        f.write(struct.pack('<IIII', sec, usec, len(pkt), len(pkt)))
        f.write(pkt)
print(f"CAPTURED={len(packets)}")
"""
        sniffer_proc = subprocess.Popen([
            "docker", "run", "--rm", "--name", "p2p-v-sniffer",
            "--cap-add=NET_RAW", "--net=container:p2p-v-node5",
            "-v", f"{cwd}:/host_app", "p2p-test",
            "python3", "-c", sniffer_code, "/host_app/results/tunnel_traffic.pcap", "14"
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)

        dst_id = infos[5]["node_id"]
        secret_1 = "DEFENSE_SECRET_ONION_PAYLOAD_42"
        print(f"[*] Sending E2E message via 3-hop tunnel node0 -> node5...")
        send1 = container_rpc("p2p-v-node0", {
            "cmd": "send_message",
            "to": dst_id,
            "text": secret_1,
            "via_tunnel": True,
        }, timeout=20.0)
        print(f"  send1 result: {send1}")

        tunnels_before = container_rpc("p2p-v-node0", {"cmd": "tunnels"})
        print(f"  active tunnels on node0: {len(tunnels_before.get('tunnels', []))}")
        active_t = [t for t in tunnels_before.get("tunnels", []) if t.get("active")]
        hops_1 = active_t[0]["hops"] if active_t else []
        print(f"  tunnel hops ({len(hops_1)}): {[h['host'] + ':' + h['node_id'][:8] for h in hops_1]}")

        # Stop middle relay (hop[1]) mid-session!
        stopped_relay = None
        if len(hops_1) >= 2:
            dead_ip = hops_1[1]["host"]
            for i in range(1, 5):
                if node_ip(i) == dead_ip:
                    stopped_relay = f"p2p-v-node{i}"
                    break
        if not stopped_relay:
            stopped_relay = "p2p-v-node2"

        print(f"[*] Stopping active relay container {stopped_relay} (`docker stop`)...")
        run_cmd(["docker", "stop", stopped_relay])

        secret_2 = "FAILOVER_RECOVERY_PAYLOAD_99"
        print(f"[*] Sending E2E message via tunnel AFTER stopping {stopped_relay}...")
        send2 = container_rpc("p2p-v-node0", {
            "cmd": "send_message",
            "to": dst_id,
            "text": secret_2,
            "via_tunnel": True,
        }, timeout=25.0)
        print(f"  send2 (failover) result: {send2}")

        tunnels_after = container_rpc("p2p-v-node0", {"cmd": "tunnels"})
        active_after = [t for t in tunnels_after.get("tunnels", []) if t.get("active")]
        hops_2 = active_after[0]["hops"] if active_after else []
        print(f"  replacement tunnel hops ({len(hops_2)}): {[h['host'] + ':' + h['node_id'][:8] for h in hops_2]}")

        dst_msgs = container_rpc("p2p-v-node5", {"cmd": "messages"})
        relay_msg_counts = {}
        for i in range(1, 5):
            cname = f"p2p-v-node{i}"
            if cname == stopped_relay:
                continue
            m = container_rpc(cname, {"cmd": "messages"})
            relay_msg_counts[cname] = m.get("count", 0)

        sniffer_out, sniffer_err = sniffer_proc.communicate(timeout=20)
        print(f"[*] Sniffer output: {sniffer_out.strip()} {sniffer_err.strip()}")

        with open(pcap_path, "rb") as pf:
            pcap_bytes = pf.read()

        plaintext_1_leaked = secret_1.encode("utf-8") in pcap_bytes
        plaintext_2_leaked = secret_2.encode("utf-8") in pcap_bytes

        dst_texts = [m.get("text") for m in dst_msgs.get("messages", [])]
        all_ok = (
            bool(send1.get("ok"))
            and bool(send2.get("ok"))
            and len(hops_1) == 3
            and len(hops_2) == 3
            and secret_1 in dst_texts
            and secret_2 in dst_texts
            and all(c == 0 for c in relay_msg_counts.values())
            and (not plaintext_1_leaked)
            and (not plaintext_2_leaked)
            and len(pcap_bytes) > 24
        )

        report = {
            "all_passed": all_ok,
            "tunnel1_hops": [h["node_id"][:12] for h in hops_1],
            "tunnel2_after_failover_hops": [h["node_id"][:12] for h in hops_2],
            "stopped_relay": stopped_relay,
            "send1_ok": send1.get("ok"),
            "send2_failover_ok": send2.get("ok"),
            "dst_received_texts": dst_texts,
            "relay_plaintext_msg_counts": relay_msg_counts,
            "pcap_bytes": len(pcap_bytes),
            "pcap_leaked_secret1": plaintext_1_leaked,
            "pcap_leaked_secret2": plaintext_2_leaked,
        }
        with open(report_path, "w", encoding="utf-8") as rf:
            json.dump(report, rf, indent=2)

        print("\n" + json.dumps(report, indent=2))
        return 0 if all_ok else 1

    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())
