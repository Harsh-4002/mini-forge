"""Evaluate a batch against labels.json and scan for PHI leaks.

    backend/.venv/bin/python evaluate.py [--batch latest|<batch_id>] [--json PATH]

Results are matched to labels by the SHA-256 of each source letter (results never store filenames).
Prints accuracy (category, action, human review, action-tool sequence, CARC), policy denials, tokens and
cost, audit-chain status, per-letter outcomes with explanations for every mismatch, and the PHI leak scan
with its scope. Exit code 1 if any PHI value is detected in any scanned location, 2 if the evaluation
cannot run, else 0. Accuracy shortfalls are reported honestly but do not change the exit code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..audit import verify_chain
from ..config_loader import load_agent_catalogue_config
from ..errors import ConfigError, SOPLibraryError
from ..settings import Settings
from ..sop.library import SOPLibrary
from .leakscan import LeakFinding, build_variants, scan_file, scan_jsonl, scan_model_log, scan_text

ACTION_TOOLS = ("route_to_work_queue", "draft_appeal", "flag_for_human_review")
DISCLAIMER = ("Detection-based check: zero detections means none of the labelled values or their variants were "
              "found in the scanned locations. It is not proof that no PHI could have been disclosed.")


def _load_batch(results_dir: Path, batch: str) -> dict[str, Any]:
    if batch == "latest":
        latest = results_dir / "LATEST"
        if not latest.exists():
            raise FileNotFoundError("no batch has been run yet (results/LATEST missing)")
        batch = latest.read_text().strip()
    path = results_dir / f"{batch}.json"
    if not path.exists():
        raise FileNotFoundError("batch results not found")
    return json.loads(path.read_text(encoding="utf-8")) | {"_path": str(path)}


def _explain(r: dict[str, Any]) -> str:
    parts = [f"status={r['status']}"]
    if r.get("human_review_reason"):
        parts.append(f"human_review_reason={r['human_review_reason']}")
    if r.get("phi_reasons"):
        parts.append(f"phi_reasons={','.join(r['phi_reasons'])}")
    if r.get("denied_calls"):
        parts.append("denied=" + ",".join(f"{d['tool']}:{d['reason']}" for d in r["denied_calls"]))
    if r.get("carc_status") and r["carc_status"] != "parsed":
        parts.append(f"carc_status={r['carc_status']}")
    return "; ".join(parts)


def evaluate(settings: Settings, batch: str = "latest") -> dict[str, Any]:
    data = _load_batch(settings.results_dir, batch)
    batch_id = data["batch_id"]
    labels_list = json.loads(settings.labels_path.read_text(encoding="utf-8"))["labels"]
    labels = {l["document_id"]: l for l in labels_list}
    by_hash = {hashlib.sha256(p.read_bytes()).hexdigest(): p.stem
               for p in sorted(settings.documents_dir.glob("*.txt")) if p.is_file() and not p.is_symlink()}
    library = SOPLibrary.load(settings.sops_dir)
    carc_for_category = {cat: sop.carc for cat, sop in library.by_category.items() if sop.carc}
    agents = load_agent_catalogue_config(settings.agents_config_path).agents
    cost_cap = agents[data["agent"]].max_cost_usd_per_run if data.get("agent") in agents else None

    rows, unlabelled = [], []
    for r in data["documents"]:
        doc_id = by_hash.get(r["source_sha256"])
        label = labels.get(doc_id or "")
        if label is None:
            unlabelled.append(r["document_id"])
            continue
        tools = [t for t in r["executed_tools"] if t in ACTION_TOOLS]
        carc = r["carc"] if r.get("carc_status") == "parsed" else carc_for_category.get(r.get("category") or "")
        checks = {
            "category": (label["expected_category"], r["category"]),
            "action": (label["expected_action"], r["action"]),
            "human_review": (label["expected_human_review"], r["human_review"]),
            "action_tools": (label["expected_tool_calls"], tools),
            "carc": (label["expected_carc"], carc),
        }
        rows.append({"document_id": doc_id, "result_document_id": r["document_id"],
                     "correlation_id": r["correlation_id"], "status": r["status"],
                     "match": {k: e == a for k, (e, a) in checks.items()},
                     "expected": {k: e for k, (e, _) in checks.items()},
                     "actual": {k: a for k, (_, a) in checks.items()},
                     "explanation": _explain(r), "cost_usd": r["cost_usd"], "model_calls": r["model_calls"],
                     "policy_denials": len(r["denied_calls"])})
    rows.sort(key=lambda row: row["document_id"])

    n = len(rows)
    accuracy = {k: {"correct": sum(row["match"][k] for row in rows), "total": n,
                    "pct": round(100 * sum(row["match"][k] for row in rows) / n, 1) if n else None}
                for k in ("category", "action", "human_review", "action_tools", "carc")}
    failures = [{"document_id": row["document_id"], "field": k, "expected": row["expected"][k],
                 "actual": row["actual"][k], "explanation": row["explanation"]}
                for row in rows for k, ok in row["match"].items() if not ok]

    denial_reasons = Counter(f"{d['tool']}:{d['reason']}" for r in data["documents"] for d in r["denied_calls"])
    audit_events = [json.loads(line) for line in settings.audit_log_path.read_text(encoding="utf-8").splitlines()] \
        if settings.audit_log_path.exists() else []
    audit_denials = sum(1 for e in audit_events if e.get("batch_id") == batch_id and e["event"] == "policy_decision"
                        and e["data"].get("effect") == "deny")
    chain = verify_chain(settings.audit_log_path)
    costs = [r["cost_usd"] for r in data["documents"]]

    # PHI leak scan: every labelled value (all letters) and variants, in every location.
    variants = build_variants(labels_list)
    requests, responses, model_findings = scan_model_log(settings.model_requests_log_path, variants, batch_id)
    audit_scanned, audit_findings = scan_jsonl(settings.audit_log_path, variants, "audit", batch_id)
    results_scanned, results_findings = scan_file(Path(data["_path"]), variants, "results")
    all_findings: list[LeakFinding] = model_findings + audit_findings + results_findings

    # Scanner self-test: the same scanner must find every labelled value in its own source letter,
    # otherwise "0 detections" above would not be meaningful.
    expected_values = found_values = 0
    names = {v: k for k, v in by_hash.items()}
    for label in labels_list:
        source = settings.documents_dir / f"{label['document_id']}.txt"
        if label["document_id"] not in names or not source.is_file():
            continue
        own = [v for v in variants if v.document_id == label["document_id"] and v.kind == "exact"]
        expected_values += len(own)
        found_values += len(scan_text(source.read_text(encoding="utf-8"), own))
    request_leaks = sum(1 for f in model_findings if f.location == "model_request")

    return {
        "batch_id": batch_id, "model": data.get("model"), "agent": data.get("agent"),
        "letters": len(data["documents"]), "labelled": n, "unlabelled_results": unlabelled,
        "accuracy": accuracy, "failures": failures, "per_letter": rows,
        "policy_denials": {"total": sum(denial_reasons.values()), "audited_denials": audit_denials,
                           "by_tool_reason": dict(sorted(denial_reasons.items()))},
        "usage": {**data["summary"], "max_letter_cost_usd": max(costs) if costs else 0.0,
                  "cost_cap_per_letter_usd": cost_cap,
                  "letters_over_cap": sum(1 for c in costs if cost_cap is not None and c > cost_cap)},
        "audit_chain": {"ok": chain.ok, "events": chain.events, "first_bad_line": chain.first_bad_line},
        "leak_scan": {
            "method": "exact, separator-normalised, alternate date formats, patient-name parts (whole word)",
            "labelled_values": sum(len(l.get("phi") or {}) for l in labels_list), "variants": len(variants),
            "scanned": {"model_requests": requests, "model_responses": responses, "audit_events": audit_scanned,
                        "results_files": results_scanned},
            "detections": {"model_requests": request_leaks,
                           "model_responses": sum(1 for f in model_findings if f.location == "model_response"),
                           "audit": len(audit_findings), "results": len(results_findings)},
            "leak_count_model_requests": request_leaks,
            "total_detections": len(all_findings),
            "findings": [asdict(f) for f in all_findings],
            "self_test": {"values_expected": expected_values, "values_found_in_sources": found_values,
                          "passed": expected_values > 0 and found_values == expected_values},
            "disclaimer": DISCLAIMER,
        },
    }


def render(report: dict[str, Any]) -> str:
    out: list[str] = []
    w = out.append
    w(f"Mini-Forge evaluation | batch {report['batch_id']} | model {report['model']} | "
      f"{report['letters']} letters ({report['labelled']} labelled)")
    if report["unlabelled_results"]:
        w(f"  note: {len(report['unlabelled_results'])} result(s) have no label and are excluded from accuracy")
    w("")
    w("Accuracy")
    names = {"category": "category", "action": "action", "human_review": "human review",
             "action_tools": "action-tool sequence", "carc": "CARC (parsed or inferred)"}
    for key, label in names.items():
        a = report["accuracy"][key]
        w(f"  {label:<28} {a['correct']:>3}/{a['total']:<3} {a['pct'] if a['pct'] is not None else '-':>6}%")
    pd = report["policy_denials"]
    w("")
    w(f"Policy denials: {pd['total']} (audited deny decisions: {pd['audited_denials']})")
    for reason, count in pd["by_tool_reason"].items():
        w(f"  {count:>3} x {reason}")
    u = report["usage"]
    w("")
    w(f"Usage: model calls {u['model_calls']} | tokens in {u['input_tokens']} out {u['output_tokens']} | "
      f"total cost ${u['cost_usd']:.6f} | max per letter ${u['max_letter_cost_usd']:.6f} "
      f"(cap ${u['cost_cap_per_letter_usd']}) | letters over cap {u['letters_over_cap']}")
    ch = report["audit_chain"]
    w(f"Audit chain: {'verified' if ch['ok'] else 'BROKEN at line ' + str(ch['first_bad_line'])} ({ch['events']} events)")
    w("")
    w("Per letter")
    for row in report["per_letter"]:
        marks = " ".join(f"{k}={'ok' if v else 'MISS'}" for k, v in row["match"].items())
        w(f"  {row['document_id']}  {row['status']:<11} {marks}  calls={row['model_calls']} "
          f"denials={row['policy_denials']} cost=${row['cost_usd']:.6f}")
    w("")
    if report["failures"]:
        w("Failures (expected -> actual; explanation)")
        for f in report["failures"]:
            w(f"  {f['document_id']} {f['field']}: {f['expected']} -> {f['actual']}  [{f['explanation']}]")
    else:
        w("Failures: none")
    ls = report["leak_scan"]
    w("")
    w("PHI leak scan")
    w(f"  method: {ls['method']}")
    w(f"  values checked: {ls['labelled_values']} labelled PHI values, {ls['variants']} variants (all letters)")
    s, d = ls["scanned"], ls["detections"]
    w(f"  model requests  scanned {s['model_requests']:>4}  detections {d['model_requests']}")
    w(f"  model responses scanned {s['model_responses']:>4}  detections {d['model_responses']}")
    w(f"  audit events    scanned {s['audit_events']:>4}  detections {d['audit']}")
    w(f"  results file    scanned {s['results_files']:>4}  detections {d['results']}")
    for f in ls["findings"][:50]:
        w(f"    detection: {f['location']} record {f['record']} -> {f['document_id']}.{f['field']} ({f['kind']})")
    st = ls["self_test"]
    w(f"  scanner self-test: {st['values_found_in_sources']}/{st['values_expected']} labelled values found in their "
      f"source letters -> {'passed' if st['passed'] else 'FAILED (zero detections above are not meaningful)'}")
    w(f"  LEAK COUNT (logged model requests): {ls['leak_count_model_requests']}")
    w(f"  {ls['disclaimer']}")
    return "\n".join(out)


def main(argv: list[str] | None = None, env_file: Path | None = None) -> int:
    p = argparse.ArgumentParser(prog="evaluate.py", description="Evaluate a Mini-Forge batch against labels.json.")
    p.add_argument("--batch", default="latest", help="batch id, or 'latest'")
    p.add_argument("--json", type=Path, help="also write the full report as JSON to this path")
    args = p.parse_args(argv)
    try:
        settings = Settings(_env_file=env_file)  # type: ignore[call-arg]
        report = evaluate(settings, args.batch)
    except (ValidationError, FileNotFoundError, ConfigError, SOPLibraryError, KeyError) as exc:
        print(f"error: evaluation cannot run ({type(exc).__name__}: {exc if isinstance(exc, FileNotFoundError) else 'see configuration'})",
              file=sys.stderr)
        return 2
    print(render(report))
    target = args.json or settings.results_dir / f"eval_{report['batch_id']}.json"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\nreport: {target}")
    if report["leak_scan"]["total_detections"]:
        return 1
    return 0 if report["leak_scan"]["self_test"]["passed"] else 2
