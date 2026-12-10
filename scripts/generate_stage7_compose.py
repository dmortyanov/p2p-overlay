#!/usr/bin/env python3
"""
scripts/generate_stage7_compose.py — Generates Docker Compose manifests for N=21 nodes
across 4 bootstrap topologies (star, ring, tree, multi-seed) and 3 distinct /24 IPv4 subnets.
"""

import os

N = 21


def node_ip(idx: int) -> str:
    # Spread 21 nodes across 3 distinct /24 subnets: 172.29.1.x, 172.29.2.x, 172.29.3.x
    subnet = 1 + (idx // 7)
    host = 10 + (idx % 7)
    return f"172.29.{subnet}.{host}"


def bootstrap_peers_for(topology: str, idx: int) -> list[str]:
    if topology == "star":
        return [] if idx == 0 else [f"{node_ip(0)}:9000"]
    elif topology == "ring":
        prev_idx = (idx - 1) % N
        return [f"{node_ip(prev_idx)}:9000"]
    elif topology == "tree":
        if idx == 0:
            return []
        parent = (idx - 1) // 2
        return [f"{node_ip(parent)}:9000"]
    elif topology == "multi-seed":
        seeds = [0, 1, 2]
        if idx == 0:
            return []
        if idx in seeds:
            return [f"{node_ip(0)}:9000"]
        seed_idx = seeds[idx % len(seeds)]
        return [f"{node_ip(seed_idx)}:9000"]
    else:
        raise ValueError(f"Unknown topology: {topology}")


def generate_compose(topology: str, out_path: str):
    net_name = f"p2p_n21_{topology.replace('-', '_')}_net"
    lines = [
        f"# Stage 7: N=21 {topology} bootstrap topology across 3 /24 subnets",
        "services:",
    ]

    for i in range(N):
        ip = node_ip(i)
        peers = bootstrap_peers_for(topology, i)
        cmd_parts = [
            '"--config"', '"/app/config/n21.toml"',
            '"--address"', '"0.0.0.0"',
            '"--advertise"', f'"{ip}"',
            '"--port"', '"9000"',
            '"--control-port"', '"19000"',
            '"--data-dir"', f'"/tmp/n21_{topology}_node{i}"',
            '"--log-level"', '"warn"',
        ]
        if peers:
            cmd_parts.extend(['"--bootstrap"', f'"{",".join(peers)}"'])

        lines.append(f"  node{i}:")
        lines.append("    image: p2p-test")
        lines.append(f"    container_name: p2p-n21-{topology}-node{i}")
        lines.append('    entrypoint: ["/app/build/p2p_node"]')
        lines.append(f"    command: [{', '.join(cmd_parts)}]")
        lines.append("    networks:")
        lines.append(f"      {net_name}:")
        lines.append(f"        ipv4_address: {ip}")

    lines.extend([
        "",
        "networks:",
        f"  {net_name}:",
        "    driver: bridge",
        "    ipam:",
        "      config:",
        "        - subnet: 172.29.0.0/16",
    ])

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[+] Generated {out_path} ({N} nodes, topology={topology})")


def main():
    for topo in ["star", "ring", "tree", "multi-seed"]:
        generate_compose(topo, os.path.join("deploy", f"docker-compose.n21.{topo}.yml"))


if __name__ == "__main__":
    main()
