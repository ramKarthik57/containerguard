#!/usr/bin/env python3
import json, math, os, sqlite3, statistics

def load_jsonl(path):
    return [json.loads(l) for l in open(path) if l.strip()]

print("=== CONTAINERGUARD GATE G5 COMPREHENSIVE EVALUATION ===")

# 1. Event Ingestion & Persistence Reliability across G2, G3, G4 runs
runs = [
    ("G2_closure", "docs/evidence/gate_g2/runs/g2_run_20261217T_closure/containerguard_g2_run_20261217T_closure.db"),
    ("G3_closure", "docs/evidence/gate_g3/runs/g3_run_20261217T_closure/containerguard_g3_run_20261217T_closure.db"),
    ("G4_e2e_dryrun", "docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/containerguard_g4_run_20261217T_e2e_dryrun.db"),
]
tot_ev = tot_res = tot_corr = tot_act = 0
for name, dbp in runs:
    db = sqlite3.connect(dbp)
    ev = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    rs = db.execute("SELECT COUNT(*) FROM resource_samples").fetchone()[0]
    co = db.execute("SELECT COUNT(*) FROM correlations").fetchone()[0] if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='correlations'").fetchone() else 0
    ac = db.execute("SELECT COUNT(*) FROM containment_actions").fetchone()[0] if db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='containment_actions'").fetchone() else 0
    tot_ev += ev; tot_res += rs; tot_corr += co; tot_act += ac
    print(f"RUN {name}: events={ev}, resource_samples={rs}, correlations={co}, containment_actions={ac}")
print(f"TOTAL_RECORDS_EVALUATED: events={tot_ev}, resource_samples={tot_res}, correlations={tot_corr}, containment_actions={tot_act}")

# 2. Correlation Precision, Recall, F1, FPR on labelled G3_closure + G4_e2e_dryrun
# Ground truth: (source_pod, affected_pod) == ("g3-alpha-source", "g3-beta-victim-w1") is POSITIVE contention;
# all other finalized cross-tenant/same-tenant/reverse pairs are NEGATIVE for cross-tenant contention.
tp = fp = tn = fn = 0
eval_lat_us = []
for path in [
    "docs/evidence/gate_g3/runs/g3_run_20261217T_closure/correlations.jsonl",
    "docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/correlations.jsonl",
]:
    for c in load_jsonl(path):
        if c.get("eval_duration_usec", 0) > 0:
            eval_lat_us.append(c["eval_duration_usec"])
        if c.get("window_state") != "finalized":
            continue
        is_pos_gt = (c["source"].get("pod_name") == "g3-alpha-source" and c["affected"].get("pod_name") == "g3-beta-victim-w1")
        pred_pos = (c["classification"] == "potential_resource_contention")
        if is_pos_gt and pred_pos: tp += 1
        elif not is_pos_gt and pred_pos: fp += 1
        elif not is_pos_gt and not pred_pos: tn += 1
        else: fn += 1

prec = tp / (tp + fp) if (tp + fp) else 0.0
rec = tp / (tp + fn) if (tp + fn) else 0.0
f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
fpr = fp / (fp + tn) if (fp + tn) else 0.0
print(f"CORRELATION_METRICS (finalized_n={tp+fp+tn+fn}): TP={tp} FP={fp} TN={tn} FN={fn} | Precision={prec:.4f} Recall={rec:.4f} F1={f1:.4f} FPR={fpr:.4f}")
print(f"CORRELATION_LATENCY_USEC (n={len(eval_lat_us)}): min={min(eval_lat_us)} avg={statistics.mean(eval_lat_us):.2f} stddev={statistics.stdev(eval_lat_us):.2f} max={max(eval_lat_us)}")

# 3. Affected-workload latency distribution from G3_closure
markers = dict(l.strip().split("=", 1) for l in open("docs/evidence/gate_g3/runs/g3_run_20261217T_closure/scenario_timestamps.txt"))
for label, fn in [("W1_victim", "victim_w1_app_latency.log"), ("W2_remote", "remote_w2_app_latency.log")]:
    phases = {"idle": [], "burst": [], "recovery": []}
    for line in open(f"docs/evidence/gate_g3/runs/g3_run_20261217T_closure/{fn}"):
        p = line.strip().split()
        if len(p) != 2: continue
        ts, ms = p[0], int(p[1].split("=", 1)[1])
        if markers["PHASE_1_IDLE_START"] <= ts <= markers["PHASE_1_IDLE_END"]: phases["idle"].append(ms)
        elif markers["PHASE_3_BURST_START"] <= ts <= markers["PHASE_3_BURST_END"]: phases["burst"].append(ms)
        elif markers["PHASE_3_RECOVERY_START"] <= ts <= markers["PHASE_3_RECOVERY_END"]: phases["recovery"].append(ms)
    for ph, vals in phases.items():
        print(f"APP_LATENCY {label} {ph}: n={len(vals)} mean={statistics.mean(vals):.2f}ms stddev={statistics.stdev(vals):.2f}ms max={max(vals)}ms")
