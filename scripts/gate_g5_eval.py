#!/usr/bin/env python3
import argparse
import json
import os
import sqlite3
import statistics
import sys


def load_jsonl(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Missing required JSONL dataset: {path}")
    return [json.loads(l) for l in open(path) if l.strip()]


def open_ro_db(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Missing required SQLite database: {path}")
    abs_p = os.path.abspath(path)
    conn = sqlite3.connect(f"file:{abs_p}?mode=ro", uri=True)
    chk = conn.execute("PRAGMA integrity_check;").fetchone()[0]
    if chk != "ok":
        raise RuntimeError(f"SQLite integrity_check failed on {path}: {chk}")
    return conn


def has_table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def main():
    ap = argparse.ArgumentParser(description="ContainerGuard Gate G5 Read-Only Evaluation")
    ap.add_argument("--dataset-dir", default="docs/evidence", help="Base directory containing gate_g2, gate_g3, gate_g4 runs")
    args = ap.parse_args()
    base = args.dataset_dir

    print("=== CONTAINERGUARD GATE G5 COMPREHENSIVE EVALUATION (READ-ONLY) ===")

    runs = [
        ("G2_closure", os.path.join(base, "gate_g2/runs/g2_run_20261217T_closure/containerguard_g2_run_20261217T_closure.db"), ("events", "resource_samples")),
        ("G3_closure", os.path.join(base, "gate_g3/runs/g3_run_20261217T_closure/containerguard_g3_run_20261217T_closure.db"), ("events", "resource_samples", "correlations")),
        ("G4_e2e_dryrun", os.path.join(base, "gate_g4/runs/g4_run_20261217T_e2e_dryrun/containerguard_g4_run_20261217T_e2e_dryrun.db"), ("events", "resource_samples", "correlations", "containment_actions")),
    ]

    tot_ev = tot_res = tot_corr = tot_act = 0
    for name, dbp, req_tables in runs:
        db = open_ro_db(dbp)
        for tbl in req_tables:
            if not has_table(db, tbl):
                raise RuntimeError(f"Missing required table {tbl} in {dbp}")
        ev = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        rs = db.execute("SELECT COUNT(*) FROM resource_samples").fetchone()[0]
        co = db.execute("SELECT COUNT(*) FROM correlations").fetchone()[0] if has_table(db, "correlations") else 0
        ac = db.execute("SELECT COUNT(*) FROM containment_actions").fetchone()[0] if has_table(db, "containment_actions") else 0
        db.close()
        tot_ev += ev
        tot_res += rs
        tot_corr += co
        tot_act += ac
        print(f"RUN {name}: events={ev}, resource_samples={rs}, correlations={co}, containment_actions={ac} (integrity=ok)")

    print(f"TOTAL_RECORDS_EVALUATED: events={tot_ev}, resource_samples={tot_res}, correlations={tot_corr}, containment_actions={tot_act}")

    # 2. Correlation Breakdown: Separate conclusive classifications, finalized insufficient_evidence, and incomplete shutdown
    corr_paths = [
        os.path.join(base, "gate_g3/runs/g3_run_20261217T_closure/correlations.jsonl"),
        os.path.join(base, "gate_g4/runs/g4_run_20261217T_e2e_dryrun/correlations.jsonl"),
    ]
    total_corr = 0
    incomplete_shutdown = 0
    finalized_insufficient = 0
    conclusive_pos = 0
    conclusive_neg = 0
    conclusive_agree = 0
    rev_contention = 0
    eval_lat_us = []

    for cp in corr_paths:
        for c in load_jsonl(cp):
            total_corr += 1
            if c.get("eval_duration_usec", 0) > 0:
                eval_lat_us.append(c["eval_duration_usec"])
            if c.get("window_state") != "finalized":
                incomplete_shutdown += 1
                continue
            cls = c.get("classification")
            if cls == "insufficient_evidence":
                finalized_insufficient += 1
                continue
            is_pos_gt = (c["source"].get("pod_name") == "g3-alpha-source" and c["affected"].get("pod_name") == "g3-beta-victim-w1")
            if cls == "potential_resource_contention":
                conclusive_pos += 1
                if is_pos_gt:
                    conclusive_agree += 1
                if c["source"].get("pod_name") == "g3-beta-victim-w1":
                    rev_contention += 1
            else:
                conclusive_neg += 1
                if not is_pos_gt:
                    conclusive_agree += 1

    finalized_n = total_corr - incomplete_shutdown
    conclusive_n = conclusive_pos + conclusive_neg
    cov_fin = (conclusive_n / finalized_n * 100.0) if finalized_n else 0.0
    cov_all = (conclusive_n / total_corr * 100.0) if total_corr else 0.0
    print(f"CORRELATION_DISTRIBUTION (total={total_corr}): potential_contention={conclusive_pos}, same_tenant_or_unrelated={conclusive_neg}, finalized_insufficient_evidence={finalized_insufficient}, incomplete_shutdown={incomplete_shutdown}")
    print(f"CONCLUSIVE_COVERAGE: finalized={conclusive_n}/{finalized_n} ({cov_fin:.2f}%), all_records={conclusive_n}/{total_corr} ({cov_all:.2f}%)")
    print(f"CONCLUSIVE_LAB_AGREEMENT: {conclusive_agree}/{conclusive_n} (positive_cases_identified={conclusive_pos}/2, reverse_victim_attributions={rev_contention})")
    print(f"CORRELATION_LATENCY_USEC (n={len(eval_lat_us)}): min={min(eval_lat_us)} avg={statistics.mean(eval_lat_us):.2f} stddev={statistics.stdev(eval_lat_us):.2f} max={max(eval_lat_us)}")

    # 3. Affected-workload latency distribution from G3_closure
    g3_dir = os.path.join(base, "gate_g3/runs/g3_run_20261217T_closure")
    markers = dict(l.strip().split("=", 1) for l in open(os.path.join(g3_dir, "scenario_timestamps.txt")))
    for label, fn in [("W1_victim", "victim_w1_app_latency.log"), ("W2_remote", "remote_w2_app_latency.log")]:
        phases = {"idle": [], "burst": [], "recovery": []}
        for line in open(os.path.join(g3_dir, fn)):
            p = line.strip().split()
            if len(p) != 2:
                continue
            ts, ms = p[0], int(p[1].split("=", 1)[1])
            if markers["PHASE_1_IDLE_START"] <= ts <= markers["PHASE_1_IDLE_END"]:
                phases["idle"].append(ms)
            elif markers["PHASE_3_BURST_START"] <= ts <= markers["PHASE_3_BURST_END"]:
                phases["burst"].append(ms)
            elif markers["PHASE_3_RECOVERY_START"] <= ts <= markers["PHASE_3_RECOVERY_END"]:
                phases["recovery"].append(ms)
        for ph, vals in phases.items():
            print(f"APP_LATENCY {label} {ph}: n={len(vals)} mean={statistics.mean(vals):.2f}ms stddev={statistics.stdev(vals):.2f}ms max={max(vals)}ms")


if __name__ == "__main__":
    main()
