#!/usr/bin/env python3
"""
scripts/demo_cli.py — Parameterized live defense CLI & Perturbation Menu tool.
Supports all live demo steps and all 16 Perturbation Menu items without editing source code.
"""

import argparse
import json
import os
import subprocess
import sys
import time

NET_NAME = "p2p_demo_live_net"
SUBNET = "172.31.10.0/24"
PREFIX = "p2p-demo-"


def node_ip(idx: int) -> str:
    return f"172.31.10.{10 + idx}"


def cname(node_arg: str) -> str:
    return node_arg if node_arg.startswith(PREFIX) else f"{PREFIX}{node_arg}"


def run_cmd(cmd: list[str], check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, check=check, input=input_text, capture_output=True,
        text=True, encoding="utf-8", errors="replace"
    )


def rpc(node_arg: str, payload: dict, timeout: float = 25.0) -> dict:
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
    res = run_cmd(
        ["docker", "exec", "-i", cname(node_arg), "python3", "-", json.dumps(payload), str(timeout)],
        input_text=py,
    )
    return json.loads(res.stdout.strip())


def resolve_node_id(target: str) -> str:
    if len(target) == 64 and all(c in "0123456789abcdefABCDEF" for c in target):
        return target.lower()
    return rpc(target, {"cmd": "info"})["node_id"]


def write_runtime_toml(path: str, args) -> None:
    content = f"""[node]
listen_address = "0.0.0.0"
listen_port = 9000
data_dir = "/tmp/p2p_state"

[identity]
algorithm = "ed25519"

[dht]
node_id_bits = 256
k_bucket_size = {args.k}
alpha = {args.alpha}
replication = {args.r}
record_ttl_sec = {args.ttl}
republish_interval_sec = {max(10, args.ttl // 2)}
refresh_interval_sec = 60
max_record_size = 4096

[transport]
protocol_version = 1
max_frame_payload = {args.max_payload}
connect_timeout_ms = {args.connect_timeout}
io_timeout_ms = {args.io_timeout}
keepalive_interval_ms = 30000
max_write_queue_size = 1024

[tunnel]
min_relay_hops = {args.hops}
max_relay_hops = 5
tunnel_ttl_sec = 300
pool_size = 3
heartbeat_interval_ms = 10000
max_consecutive_failures = 3

[tunnel.profiling]
ema_alpha_success = 0.3
ema_alpha_latency = 0.2

[logging]
level = "info"
"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def cmd_down(_args) -> int:
    ps = run_cmd(["docker", "ps", "-aq", "--filter", f"name={PREFIX}"], check=False)
    ids = [x.strip() for x in ps.stdout.splitlines() if x.strip()]
    if ids:
        run_cmd(["docker", "rm", "-f", *ids], check=False)
    run_cmd(["docker", "network", "rm", NET_NAME], check=False)
    print("[+] Demo cluster cleaned up.")
    return 0


def cmd_up(args) -> int:
    cmd_down(args)
    cwd = os.getcwd().replace("\\", "/")
    cfg_host = os.path.join("results", "demo_runtime.toml")
    write_runtime_toml(cfg_host, args)

    run_cmd(["docker", "network", "create", f"--subnet={SUBNET}", NET_NAME])
    for i in range(args.nodes):
        ip = node_ip(i)
        cmd = [
            "docker", "run", "-d", "--name", f"{PREFIX}node{i}",
            "--network", NET_NAME, "--ip", ip,
            "-v", f"{cwd}/results/demo_runtime.toml:/tmp/demo.toml:ro",
            "--entrypoint", "/app/build/p2p_node", "p2p-test",
            "--config", "/tmp/demo.toml",
            "--address", "0.0.0.0",
            "--advertise", ip,
            "--port", "9000",
            "--control-port", "19000",
            "--data-dir", f"/tmp/dnode{i}",
            "--log-level", "info",
        ]
        if i > 0:
            bs_ip = node_ip(0) if args.scheme == "star" else node_ip((i - 1) // 2 if args.scheme == "tree" else i - 1)
            cmd.extend(["--bootstrap", f"{bs_ip}:9000"])
        run_cmd(cmd)

    print(f"[*] Started {args.nodes} containers (k={args.k}, alpha={args.alpha}, R={args.r}, hops={args.hops}, ttl={args.ttl}s, io_timeout={args.io_timeout}ms). Waiting 6s...")
    time.sleep(6)
    return cmd_status(args)


def cmd_status(_args) -> int:
    ps = run_cmd(["docker", "ps", "--format", "{{.Names}}", "--filter", f"name={PREFIX}"])
    names = sorted([x.strip() for x in ps.stdout.splitlines() if x.strip()])
    for n in names:
        try:
            info = rpc(n, {"cmd": "info"}, timeout=5.0)
            ip = run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", n]).stdout.strip()
            print(f"  {n:16s} ip={ip:13s} id={info['node_id'][:12]}... contacts={info['total_contacts']} conns={info['connections']} records={info['records']}")
        except Exception as e:
            print(f"  {n:16s} ERROR: {e}")
    return 0


def cmd_buckets(args) -> int:
    rt = rpc(args.node, {"cmd": "routing_table"})
    print(json.dumps(rt, indent=2))
    return 0


def cmd_lookup(args) -> int:
    tid = resolve_node_id(args.target)
    res = rpc(args.node, {"cmd": "lookup", "target": tid})
    print(json.dumps(res, indent=2))
    return 0


def cmd_publish(args) -> int:
    res = rpc(args.node, {"cmd": "publish", "alias": args.alias})
    print(json.dumps(res, indent=2))
    return 0


def cmd_resolve(args) -> int:
    if args.key:
        res = rpc(args.node, {"cmd": "find_value", "key": args.key})
    else:
        res = rpc(args.node, {"cmd": "resolve_alias", "alias": args.alias})
    print(json.dumps(res, indent=2))
    return 0


def cmd_send(args) -> int:
    tid = resolve_node_id(args.to)
    text = ("X" * args.size) if args.size > 0 else args.phrase
    payload = {"cmd": "send_message", "to": tid, "text": text, "via_tunnel": not args.direct}
    if args.hops > 0:
        payload["hops"] = args.hops
    t0 = time.monotonic()
    res = rpc(args.node, payload, timeout=30.0)
    res["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    res["payload_bytes"] = len(text.encode("utf-8"))
    print(json.dumps(res, indent=2))
    return 0


def cmd_tunnels(args) -> int:
    print(json.dumps(rpc(args.node, {"cmd": "tunnels"}), indent=2))
    return 0


def cmd_messages(args) -> int:
    print(json.dumps(rpc(args.node, {"cmd": "messages"}), indent=2, ensure_ascii=False))
    return 0


def cmd_stop_node(args) -> int:
    run_cmd(["docker", "stop", cname(args.node)])
    print(f"[+] Stopped {cname(args.node)}")
    return 0


def cmd_start_node(args) -> int:
    run_cmd(["docker", "start", cname(args.node)])
    print(f"[+] Started {cname(args.node)}")
    return 0


def cmd_join(args) -> int:
    cwd = os.getcwd().replace("\\", "/")
    ip = node_ip(args.index)
    bs_ip = run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cname(args.bootstrap)]).stdout.strip()
    name = f"{PREFIX}node{args.index}"
    run_cmd(["docker", "rm", "-f", name], check=False)
    run_cmd([
        "docker", "run", "-d", "--name", name,
        "--network", NET_NAME, "--ip", ip,
        "-v", f"{cwd}/results/demo_runtime.toml:/tmp/demo.toml:ro",
        "--entrypoint", "/app/build/p2p_node", "p2p-test",
        "--config", "/tmp/demo.toml",
        "--address", "0.0.0.0", "--advertise", ip,
        "--port", "9000", "--control-port", "19000",
        "--bootstrap", f"{bs_ip}:9000",
        "--data-dir", f"/tmp/dnode{args.index}", "--log-level", "info",
    ])
    time.sleep(3)
    print(json.dumps(rpc(name, {"cmd": "info"}), indent=2))
    return 0


def cmd_sniff(args) -> int:
    cwd = os.getcwd().replace("\\", "/")
    sniffer_code = """
import socket, struct, sys, time
out_pcap, dur = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.bind(('eth0', 0))
s.settimeout(0.2)
end = time.time() + dur
pkts = []
while time.time() < end:
    try:
        p, _ = s.recvfrom(65535)
        pkts.append((time.time(), p))
    except socket.timeout:
        continue
with open(out_pcap, 'wb') as f:
    f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, p in pkts:
        sec = int(ts); usec = int((ts - sec) * 1_000_000)
        f.write(struct.pack('<IIII', sec, usec, len(p), len(p)))
        f.write(p)
print(f"CAPTURED={len(pkts)}")
"""
    res = run_cmd([
        "docker", "run", "--rm", "--cap-add=NET_RAW", f"--net=container:{cname(args.node)}",
        "-v", f"{cwd}:/host_app", "p2p-test",
        "python3", "-c", sniffer_code, "/host_app/results/demo_capture.pcap", str(args.duration),
    ])
    print(res.stdout.strip())
    if args.phrase:
        with open(os.path.join("results", "demo_capture.pcap"), "rb") as f:
            raw = f.read()
        found = args.phrase.encode("utf-8") in raw
        print(f"pcap_bytes={len(raw)}, phrase_found_in_plaintext={found}")
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description="Parameterized P2P Defense Demo CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    u = sub.add_parser("up")
    u.add_argument("--nodes", type=int, default=6)
    u.add_argument("--scheme", choices=["star", "tree", "ring"], default="star")
    u.add_argument("--k", type=int, default=4)
    u.add_argument("--alpha", type=int, default=3)
    u.add_argument("--r", type=int, default=3)
    u.add_argument("--hops", type=int, default=3)
    u.add_argument("--ttl", type=int, default=180)
    u.add_argument("--connect-timeout", type=int, default=5000)
    u.add_argument("--io-timeout", type=int, default=10000)
    u.add_argument("--max-payload", type=int, default=65536)
    u.set_defaults(func=cmd_up)

    d = sub.add_parser("down"); d.set_defaults(func=cmd_down)
    st = sub.add_parser("status"); st.set_defaults(func=cmd_status)

    b = sub.add_parser("buckets"); b.add_argument("--node", required=True); b.set_defaults(func=cmd_buckets)
    l = sub.add_parser("lookup"); l.add_argument("--node", required=True); l.add_argument("--target", required=True); l.set_defaults(func=cmd_lookup)
    pub = sub.add_parser("publish"); pub.add_argument("--node", required=True); pub.add_argument("--alias", required=True); pub.set_defaults(func=cmd_publish)
    res = sub.add_parser("resolve"); res.add_argument("--node", required=True); res.add_argument("--alias", default=""); res.add_argument("--key", default=""); res.set_defaults(func=cmd_resolve)

    s = sub.add_parser("send")
    s.add_argument("--node", required=True)
    s.add_argument("--to", required=True)
    s.add_argument("--phrase", default="Hello from defense demo")
    s.add_argument("--size", type=int, default=0)
    s.add_argument("--hops", type=int, default=0)
    s.add_argument("--direct", action="store_true")
    s.set_defaults(func=cmd_send)

    t = sub.add_parser("tunnels"); t.add_argument("--node", required=True); t.set_defaults(func=cmd_tunnels)
    m = sub.add_parser("messages"); m.add_argument("--node", required=True); m.set_defaults(func=cmd_messages)
    sn = sub.add_parser("stop-node"); sn.add_argument("--node", required=True); sn.set_defaults(func=cmd_stop_node)
    stn = sub.add_parser("start-node"); stn.add_argument("--node", required=True); stn.set_defaults(func=cmd_start_node)

    j = sub.add_parser("join")
    j.add_argument("--index", type=int, required=True)
    j.add_argument("--bootstrap", default="node0")
    j.set_defaults(func=cmd_join)

    snf = sub.add_parser("sniff")
    snf.add_argument("--node", required=True)
    snf.add_argument("--duration", type=float, default=10.0)
    snf.add_argument("--phrase", default="")
    snf.set_defaults(func=cmd_sniff)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
