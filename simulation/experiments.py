"""
New file: simulation experiments for the report.

Runs the simulation (simulation/engine.py) for every combination of
  - overlay size:      10, 20 and 50 peers
  - attacker share:    10%, 20%, 30% and 40%
  - security monitor:  on and off
several times each, and saves:
  runs.csv       one row per run
  summary.csv    the average of the repeats for each combination
  four plots     detection rate, false-positive rate, detection time,
                 and delivery during the attack with the monitor on vs off

The monitor-on and monitor-off runs of one combination use the same
seed, so they have the same links and the same attackers.

Run:   python -m simulation.experiments                  full set (about 35 min)
       python -m simulation.experiments --quick          small set (about 2 min)
       python -m simulation.experiments --plot-only DIR  redraw plots from DIR/runs.csv

Plots need matplotlib:  pip install matplotlib
"""

import argparse
import csv
import os
import statistics
import time

from simulation.engine import Simulation

DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")

FIELDS = ["peers", "attacker_pct", "monitor", "repeat", "seed", "attackers", "honest",
          "detected", "detection_rate", "mean_detection_s", "false_positives",
          "false_positive_rate", "sent", "delivery_rate", "attack_delivery_rate",
          "avg_rtt_ms", "avg_hops"]
SUMMARY_FIELDS = ["peers", "attacker_pct", "monitor", "runs", "detection_rate",
                  "mean_detection_s", "false_positive_rate", "delivery_rate",
                  "attack_delivery_rate", "attack_delivery_std", "avg_rtt_ms", "avg_hops"]


# Share of messages delivered after the warm-up, from the timeline.
def attack_phase_delivery(timeline, warmup):
    after = [row for row in timeline if row["t"] >= warmup]
    if len(after) < 2:
        return None
    sent = after[-1]["sent"] - after[0]["sent"]
    delivered = after[-1]["delivered"] - after[0]["delivered"]
    return round(delivered / sent, 3) if sent else None


# Run one simulation and return one result row.
def run_once(peers, attacker_pct, monitor_on, seed, duration, repeat=0, **settings):
    simulation = Simulation(peers=peers, attacker_ratio=attacker_pct / 100,
                            monitor_on=monitor_on, seed=seed, **settings).start()
    try:
        time.sleep(duration)
        summary = simulation.summary()
        timeline = list(simulation.timeline)
        warmup = simulation.settings["warmup"]
    finally:
        simulation.stop()

    honest = peers - summary["attackers"]
    return {
        "peers": peers,
        "attacker_pct": attacker_pct,
        "monitor": "on" if monitor_on else "off",
        "repeat": repeat,
        "seed": seed,
        "attackers": summary["attackers"],
        "honest": honest,
        "detected": summary["detected"],
        "detection_rate": summary["detection_rate"],
        "mean_detection_s": summary["mean_detection_s"],
        "false_positives": summary["false_positives"],
        "false_positive_rate": round(summary["false_positives"] / honest, 3) if honest else None,
        "sent": summary["sent"],
        "delivery_rate": summary["delivery_rate"],
        "attack_delivery_rate": attack_phase_delivery(timeline, warmup),
        "avg_rtt_ms": summary["avg_rtt_ms"],
        "avg_hops": summary["avg_hops"],
    }


# Run every combination; rows are written to runs.csv as they finish.
def run_all(sizes, percents, repeats, duration, out_dir, base_seed=579, **settings):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "runs.csv")
    plan = [(r, n, p, m) for r in range(repeats) for n in sizes for p in percents for m in (True, False)]
    rows = []
    started = time.time()
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        for index, (repeat, peers, pct, monitor_on) in enumerate(plan, 1):
            seed = base_seed + repeat * 1000 + peers * 10 + pct
            row = run_once(peers, pct, monitor_on, seed, duration, repeat, **settings)
            writer.writerow(row)
            file.flush()
            rows.append(row)
            left = (time.time() - started) / index * (len(plan) - index)
            print(f"[{index}/{len(plan)}] {peers} peers, {pct}% attackers, monitor {row['monitor']}: "
                  f"detected {row['detected']}/{row['attackers']}, "
                  f"false positives {row['false_positives']}, "
                  f"delivery in attack {row['attack_delivery_rate']}  (about {left / 60:.0f} min left)",
                  flush=True)
    return rows


def _mean(values):
    values = [v for v in values if v is not None]
    return round(statistics.mean(values), 3) if values else None


def _std(values):
    values = [v for v in values if v is not None]
    return round(statistics.pstdev(values), 3) if len(values) > 1 else 0.0


# Average the repeats of each combination.
def summarise(rows):
    groups = {}
    for row in rows:
        key = (int(row["peers"]), int(row["attacker_pct"]), row["monitor"])
        groups.setdefault(key, []).append(row)
    result = []
    for (peers, pct, monitor), group in sorted(groups.items()):
        column = lambda name: [_float(r[name]) for r in group]
        result.append({
            "peers": peers, "attacker_pct": pct, "monitor": monitor, "runs": len(group),
            "detection_rate": _mean(column("detection_rate")),
            "mean_detection_s": _mean(column("mean_detection_s")),
            "false_positive_rate": _mean(column("false_positive_rate")),
            "delivery_rate": _mean(column("delivery_rate")),
            "attack_delivery_rate": _mean(column("attack_delivery_rate")),
            "attack_delivery_std": _std(column("attack_delivery_rate")),
            "avg_rtt_ms": _mean(column("avg_rtt_ms")),
            "avg_hops": _mean(column("avg_hops")),
        })
    return result


def _float(value):
    if value is None or value == "":
        return None
    return float(value)


def save_summary(summary, out_dir):
    path = os.path.join(out_dir, "summary.csv")
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        writer.writerows(summary)
    return path


def load_runs(out_dir):
    with open(os.path.join(out_dir, "runs.csv"), encoding="utf-8") as file:
        return list(csv.DictReader(file))


# Draw the four plots from the summary; returns the files written.
def plot(summary, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    sizes = sorted({row["peers"] for row in summary})
    markers = ["o", "s", "^", "D"]

    def series(peers, monitor, field):
        rows = sorted((r for r in summary if r["peers"] == peers and r["monitor"] == monitor),
                      key=lambda r: r["attacker_pct"])
        return [r["attacker_pct"] for r in rows], [r[field] for r in rows], rows

    def finish(ax, ylabel, title, name, percent=True):
        ax.set_xlabel("Attackers (% of peers)")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.grid(alpha=0.3)
        ax.legend()
        if percent:
            ax.set_ylim(-5, 105)
        path = os.path.join(out_dir, name)
        ax.figure.tight_layout()
        ax.figure.savefig(path, dpi=150)
        plt.close(ax.figure)
        return path

    files = []
    single = [("detection_rate", "Attackers quarantined (%)", "Detection rate (monitor on)",
               "detection_rate.png", True),
              ("false_positive_rate", "Honest peers quarantined (%)", "False-positive rate (monitor on)",
               "false_positive_rate.png", True),
              ("mean_detection_s", "Seconds after first attack", "Mean detection time (monitor on)",
               "detection_time.png", False)]
    for field, ylabel, title, name, percent in single:
        fig, ax = plt.subplots(figsize=(6.4, 4))
        for i, peers in enumerate(sizes):
            x, y, _ = series(peers, "on", field)
            y = [None if v is None else (v * 100 if percent else v) for v in y]
            ax.plot(x, y, marker=markers[i % 4], label=f"{peers} peers")
        if field == "false_positive_rate":
            ax.set_ylim(-5, 105)
        files.append(finish(ax, ylabel, title, name, percent))

    fig, axes = plt.subplots(1, len(sizes), figsize=(4.2 * len(sizes), 4), sharey=True, squeeze=False)
    for ax, peers in zip(axes[0], sizes):
        for monitor, colour in (("on", "#1f9d55"), ("off", "#d43f3f")):
            x, y, rows = series(peers, monitor, "attack_delivery_rate")
            err = [r["attack_delivery_std"] * 100 for r in rows]
            ax.errorbar(x, [v * 100 if v is not None else None for v in y], yerr=err,
                        marker="o", capsize=3, color=colour, label=f"monitor {monitor}")
        ax.set_title(f"{peers} peers")
        ax.set_xlabel("Attackers (% of peers)")
        ax.grid(alpha=0.3)
        ax.set_ylim(0, 105)
        ax.legend()
    axes[0][0].set_ylabel("Messages delivered during attack (%)")
    fig.suptitle("Delivery during the attack: monitor on vs off")
    fig.tight_layout()
    path = os.path.join(out_dir, "delivery_on_vs_off.png")
    fig.savefig(path, dpi=150)
    plt.close(fig)
    files.append(path)
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the simulation experiments and draw the plots")
    parser.add_argument("--peers", type=int, nargs="+", default=[10, 20, 50])
    parser.add_argument("--attackers", type=int, nargs="+", default=[10, 20, 30, 40],
                        help="attacker shares in percent")
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--duration", type=float, default=40.0, help="seconds per run")
    parser.add_argument("--out", default=DEFAULT_OUT, help="folder for the CSV files and plots")
    parser.add_argument("--quick", action="store_true", help="small set: 10 peers, 20%% and 40%%, 20 s")
    parser.add_argument("--plot-only", metavar="DIR", help="only redraw the plots from DIR/runs.csv")
    args = parser.parse_args(argv)

    if args.plot_only:
        out_dir, rows = args.plot_only, load_runs(args.plot_only)
    else:
        if args.quick:
            args.peers, args.attackers, args.repeats, args.duration = [10], [20, 40], 1, 20.0
        out_dir = args.out
        rows = run_all(args.peers, args.attackers, args.repeats, args.duration, out_dir)

    summary = summarise(rows)
    print(f"Saved {save_summary(summary, out_dir)}")
    try:
        for path in plot(summary, out_dir):
            print(f"Saved {path}")
    except ImportError:
        print("matplotlib is not installed, so no plots were drawn (pip install matplotlib)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
