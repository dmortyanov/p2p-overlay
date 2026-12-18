#!/usr/bin/env python3
"""
scripts/analyze_stage8.py — Stage 8 (E8-4, E8-5, E8-7) statistical analyzer & chart generator.
Reads ONLY immutable raw CSVs in results/stage8/ and generates:
  - results/stage8/summary_stats.json
  - results/stage8/summary_table.md
  - results/stage8/charts/fig1_convergence_and_contacts.png
  - results/stage8/charts/fig2_lookup_distribution.png
  - results/stage8/charts/fig3_tunnel_messages_and_failover.png
  - results/stage8/charts/fig4_netem_comparison.png
"""

import csv
import json
import math
import os
import statistics
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def read_csv(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def percentile_linear(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def summarize(vals: list[float], unit: str) -> dict:
    s = sorted(vals)
    n = len(s)
    res = {
        "n": n,
        "unit": unit,
        "min": round(s[0], 2),
        "max": round(s[-1], 2),
        "median": round(statistics.median(s), 2),
        "mean": round(statistics.mean(s), 2),
    }
    # E8-7: p95 only when sample size >= 20; p99 never reported on small samples
    if n >= 20:
        res["p95"] = round(percentile_linear(s, 0.95), 2)
    else:
        res["p95"] = None
    return res


def main():
    s8_dir = os.path.join("results", "stage8")
    charts_dir = os.path.join(s8_dir, "charts")
    os.makedirs(charts_dir, exist_ok=True)

    conv = read_csv(os.path.join(s8_dir, "convergence_runs.csv"))
    lookups = read_csv(os.path.join(s8_dir, "lookups_30.csv"))
    keepers = read_csv(os.path.join(s8_dir, "keeper_failures.csv"))
    relays = read_csv(os.path.join(s8_dir, "relay_failures.csv"))
    msgs = read_csv(os.path.join(s8_dir, "messages_30.csv"))
    netem = read_csv(os.path.join(s8_dir, "netem_comparison.csv"))

    stats = {
        "convergence_ms": summarize([float(r["convergence_ms"]) for r in conv], "ms"),
        "lookup_duration_ms": summarize([float(r["duration_ms"]) for r in lookups], "ms"),
        "lookup_rpcs": summarize([float(r["total_rpcs"]) for r in lookups], "RPCs"),
        "keeper_recovery_ms": summarize([float(r["duration_ms"]) for r in keepers], "ms"),
        "relay_failover_ms": summarize([float(r["duration_ms"]) for r in relays], "ms"),
        "tunnel_e2e_msg_ms": summarize([float(r["duration_ms"]) for r in msgs], "ms"),
        "netem_baseline_lookup_ms": summarize(
            [float(r["duration_ms"]) for r in netem if r["condition"] == "baseline" and r["op_type"] == "lookup"], "ms"
        ),
        "netem_degraded_lookup_ms": summarize(
            [float(r["duration_ms"]) for r in netem if r["condition"] == "netem_40ms_5pct" and r["op_type"] == "lookup"], "ms"
        ),
        "netem_baseline_tunnel_ms": summarize(
            [float(r["duration_ms"]) for r in netem if r["condition"] == "baseline" and r["op_type"] == "tunnel_msg"], "ms"
        ),
        "netem_degraded_tunnel_ms": summarize(
            [float(r["duration_ms"]) for r in netem if r["condition"] == "netem_40ms_5pct" and r["op_type"] == "tunnel_msg"], "ms"
        ),
        "success_rates": {
            "lookups_exact": f"{sum(1 for r in lookups if r['found_exact'] == 'True')}/{len(lookups)}",
            "keeper_failures": f"{sum(1 for r in keepers if r['resolve_ok'] == 'True')}/{len(keepers)}",
            "relay_failures": f"{sum(1 for r in relays if r['failover_ok'] == 'True')}/{len(relays)}",
            "tunnel_messages": f"{sum(1 for r in msgs if r['ok'] == 'True')}/{len(msgs)}",
            "netem_baseline_lookup": f"{sum(1 for r in netem if r['condition']=='baseline' and r['op_type']=='lookup' and r['ok']=='True')}/15",
            "netem_degraded_lookup": f"{sum(1 for r in netem if r['condition']=='netem_40ms_5pct' and r['op_type']=='lookup' and r['ok']=='True')}/15",
            "netem_baseline_tunnel": f"{sum(1 for r in netem if r['condition']=='baseline' and r['op_type']=='tunnel_msg' and r['ok']=='True')}/15",
            "netem_degraded_tunnel": f"{sum(1 for r in netem if r['condition']=='netem_40ms_5pct' and r['op_type']=='tunnel_msg' and r['ok']=='True')}/15",
        },
    }

    with open(os.path.join(s8_dir, "summary_stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)

    # Markdown summary table (E8-5, E8-7)
    lines = [
        "# Сводная статистика Этапа 8 (E8-5, E8-7)\n",
        "| Серия / метрика | n | Ед. | Min | Median | Mean | Max | p95 (при n≥20) |",
        "|---|---:|---|---:|---:|---:|---:|---:|",
    ]
    labels = {
        "convergence_ms": "Холодная сходимость (N=10, tree)",
        "lookup_duration_ms": "Длительность DHT lookup",
        "lookup_rpcs": "Число RPC на lookup",
        "keeper_recovery_ms": "Поиск после отказа хранителя (FIND_VALUE)",
        "relay_failover_ms": "Автопереключение туннеля (отказ релея)",
        "tunnel_e2e_msg_ms": "Доставка E2E-сообщения (3 хопа)",
        "netem_baseline_lookup_ms": "Lookup: baseline (0 мс, 0%)",
        "netem_degraded_lookup_ms": "Lookup: tc netem (40 мс, 5% потерь)",
        "netem_baseline_tunnel_ms": "Туннель 3-хоп: baseline (0 мс, 0%)",
        "netem_degraded_tunnel_ms": "Туннель 3-хоп: tc netem (40 мс, 5% потерь)",
    }
    for key, label in labels.items():
        d = stats[key]
        p95_str = str(d["p95"]) if d["p95"] is not None else "—"
        lines.append(f"| {label} | {d['n']} | {d['unit']} | {d['min']} | {d['median']} | {d['mean']} | {d['max']} | {p95_str} |")

    with open(os.path.join(s8_dir, "summary_table.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    plt.rcParams.update({"font.size": 10, "figure.dpi": 150})

    # Fig 1: Convergence runs
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    runs = [int(r["run_id"]) for r in conv]
    conv_ms = [float(r["convergence_ms"]) for r in conv]
    avg_c = [float(r["avg_contacts"]) for r in conv]
    avg_conn = [float(r["avg_connections"]) for r in conv]

    ax1.bar(runs, conv_ms, color="#4C72B0")
    ax1.set_title("Время холодной сходимости (N=10, tree)")
    ax1.set_xlabel("Прогон #")
    ax1.set_ylabel("Время, мс")
    ax1.grid(axis="y", alpha=0.3)

    x = range(len(runs))
    ax2.bar([i - 0.18 for i in x], avg_c, width=0.36, label="Контакты в RoutingTable", color="#55A868")
    ax2.bar([i + 0.18 for i in x], avg_conn, width=0.36, label="TCP-соединения", color="#C44E52")
    ax2.set_xticks(list(x))
    ax2.set_xticklabels([f"Run {r}" for r in runs])
    ax2.set_title("Среднее число контактов и TCP-соединений")
    ax2.set_ylabel("Количество")
    ax2.legend()
    ax2.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "fig1_convergence_and_contacts.png"))
    plt.close(fig)

    # Fig 2: 30 lookups
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    l_ms = [float(r["duration_ms"]) for r in lookups]
    l_rpcs = [int(r["total_rpcs"]) for r in lookups]
    ax1.hist(l_ms, bins=10, color="#4C72B0", edgecolor="white")
    ax1.axvline(statistics.median(l_ms), color="red", linestyle="--", label=f"Медиана={statistics.median(l_ms):.1f} мс")
    ax1.set_title("Распределение времени DHT lookup (n=30)")
    ax1.set_xlabel("Длительность, мс")
    ax1.set_ylabel("Частота")
    ax1.legend()
    ax1.grid(alpha=0.3)

    ax2.hist(l_rpcs, bins=range(min(l_rpcs), max(l_rpcs) + 2), align="left", color="#DD8452", edgecolor="white")
    ax2.set_title("Число RPC на один lookup (n=30)")
    ax2.set_xlabel("Число RPC")
    ax2.set_ylabel("Частота")
    ax2.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "fig2_lookup_distribution.png"))
    plt.close(fig)

    # Fig 3: 30 E2E tunnel messages + 5 failover trials
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    m_ms = [float(r["duration_ms"]) for r in msgs]
    ax1.plot(range(1, len(m_ms) + 1), m_ms, marker="o", markersize=4, color="#4C72B0")
    ax1.axhline(statistics.median(m_ms), color="green", linestyle="--", label=f"Медиана={statistics.median(m_ms):.1f} мс")
    ax1.set_title("Доставка 30 E2E-сообщений через 3-хоп туннель")
    ax1.set_xlabel("Сообщение #")
    ax1.set_ylabel("Время доставки + ACK, мс")
    ax1.legend()
    ax1.grid(alpha=0.3)

    k_ms = [float(r["duration_ms"]) for r in keepers]
    r_ms = [float(r["duration_ms"]) for r in relays]
    ax2.boxplot([k_ms, r_ms], tick_labels=["Отказ хранителя\n(n=5)", "Отказ ретранслятора\n(n=5)"])
    ax2.set_title("Время восстановления при отказах узлов")
    ax2.set_ylabel("Длительность восстановления, мс")
    ax2.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "fig3_tunnel_messages_and_failover.png"))
    plt.close(fig)

    # Fig 4: Baseline vs tc netem (40ms, 5% loss)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    groups = ["DHT Lookup", "3-хоповый туннель E2E"]
    base_med = [stats["netem_baseline_lookup_ms"]["median"], stats["netem_baseline_tunnel_ms"]["median"]]
    deg_med = [stats["netem_degraded_lookup_ms"]["median"], stats["netem_degraded_tunnel_ms"]["median"]]
    base_err = [
        [base_med[0] - stats["netem_baseline_lookup_ms"]["min"], base_med[1] - stats["netem_baseline_tunnel_ms"]["min"]],
        [stats["netem_baseline_lookup_ms"]["max"] - base_med[0], stats["netem_baseline_tunnel_ms"]["max"] - base_med[1]],
    ]
    deg_err = [
        [deg_med[0] - stats["netem_degraded_lookup_ms"]["min"], deg_med[1] - stats["netem_degraded_tunnel_ms"]["min"]],
        [stats["netem_degraded_lookup_ms"]["max"] - deg_med[0], stats["netem_degraded_tunnel_ms"]["max"] - deg_med[1]],
    ]
    xpos = [0, 1]
    ax.bar([p - 0.18 for p in xpos], base_med, yerr=base_err, capsize=5, width=0.36, label="Baseline (0 мс, 0% потерь)", color="#55A868")
    ax.bar([p + 0.18 for p in xpos], deg_med, yerr=deg_err, capsize=5, width=0.36, label="tc netem (40 мс, 5% потерь)", color="#C44E52")
    ax.set_xticks(xpos)
    ax.set_xticklabels(groups)
    ax.set_ylabel("Медиана (с разбросом min–max), мс")
    ax.set_title("Влияние управляемой деградации tc/netem на задержку (n=15 в группе)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(charts_dir, "fig4_netem_comparison.png"))
    plt.close(fig)

    print("Stage 8 analysis complete. Summary table:\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
