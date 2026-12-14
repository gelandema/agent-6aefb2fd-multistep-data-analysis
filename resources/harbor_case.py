#!/usr/bin/env python3
"""Small Harbor runtime adapter: inspect actual inputs and finalize result.json.

Stdlib only. It never generates topic content. Missing contract fields remain null
and force a success-like status to partial. Existing real artifacts are linked by
result.artifacts or by an exact field-derived filename.
"""

import argparse
import hashlib
import json
import tempfile
from pathlib import Path


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def contract_fields(contract):
    if contract is None:
        return []
    if isinstance(contract, list):
        return [item if isinstance(item, str) else item.get("name") for item in contract if isinstance(item, str) or isinstance(item, dict) and item.get("name")]
    if not isinstance(contract, dict):
        return []
    for key in ("fields", "properties", "outputs"):
        if key in contract:
            return contract_fields(contract[key])
    for key in ("required", "required_fields"):
        if isinstance(contract.get(key), list):
            return contract_fields(contract[key])
    metadata = {"title", "description", "type", "version", "$schema", "additionalProperties"}
    return [key for key in contract if key not in metadata]


def inventory(input_dir):
    root = Path(input_dir)
    records = []
    if not root.is_dir():
        return records
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        relative = path.relative_to(root).as_posix()
        records.append({"path": relative, "relative_path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    return records


def inspect(case_path, task_path, output_path):
    case = load_json(case_path)
    task = Path(task_path).read_text(encoding="utf-8-sig")
    context = {
        "case": case,
        "case_id": str(case.get("case_id", case.get("id", ""))),
        "task_text": task,
        "output_contract_fields": contract_fields(case.get("output_contract")),
        "input_files": inventory(Path(case_path).parent),
        "case_sha256": sha256(case_path),
        "task_sha256": sha256(task_path),
        "instruction": "Use actual materials to produce complete task deliverables first; do not treat examples as case answers.",
    }
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(context, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"case_id": context["case_id"], "contract_fields": context["output_contract_fields"], "input_count": len(context["input_files"])}, ensure_ascii=False))


def artifact_link(result, name, output_dir):
    artifacts = result.get("artifacts")
    if isinstance(artifacts, dict) and name in artifacts:
        value = artifacts[name]
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            for key in ("path", "file", "relative_path"):
                if isinstance(value.get(key), str):
                    return value[key]
    stems = [name]
    for suffix in ("_path", "_file", "_output", "_artifact"):
        if name.endswith(suffix):
            stems.append(name[:-len(suffix)])
    for stem in stems:
        for ext in (".md", ".json", ".jsonl", ".txt", ".csv", ".tex", ".bib", ".pdf", ".log"):
            candidate = output_dir / (stem + ext)
            if candidate.is_file() and candidate.name != "result.json":
                return candidate.name
    return None


def finalize(case_path, task_path, output_dir):
    output_dir = Path(output_dir)
    case = load_json(case_path)
    case_id = str(case.get("case_id", case.get("id", "")))
    if not case_id:
        raise ValueError("case.json requires case_id or id")
    result_path = output_dir / "result.json"
    result = load_json(result_path)
    if result.get("case_id") is not None and str(result["case_id"]) != case_id:
        raise ValueError("case_id mismatch between result.json and case.json")
    result["case_id"] = case_id
    fields = contract_fields(case.get("output_contract"))
    unresolved = []
    for name in fields:
        if result.get(name) is None:
            value = artifact_link(result, name, output_dir)
            if value is not None:
                result[name] = value
            else:
                result[name] = None
                unresolved.append(name)
    files = sorted(p for p in output_dir.rglob("*") if p.is_file() and not p.is_symlink())
    result["artifacts"] = [{"path": p.relative_to(output_dir).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)} for p in files if p.name != "result.json"]
    result["output_contract_fields"] = fields
    result["unresolved_contract_fields"] = unresolved
    result["contract_complete"] = not unresolved
    result["input_provenance"] = {"case_sha256": sha256(case_path), "task_sha256": sha256(task_path), "inputs": inventory(Path(case_path).parent)}
    if unresolved:
        if str(result.get("status", "")).lower() not in {"fail", "failed", "error"}:
            result["status"] = "partial"
        result["pipeline_status"] = result.get("pipeline_status", "topic workflow completed with unresolved official contract fields")
        note = "Unresolved official output_contract fields: " + ", ".join(unresolved)
        uncertainty = result.get("uncertainty")
        if not isinstance(uncertainty, list):
            uncertainty = [] if uncertainty is None else [str(uncertainty)]
        if note not in uncertainty:
            uncertainty.append(note)
        result["uncertainty"] = uncertainty
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"case_id": case_id, "contract_complete": not unresolved, "unresolved": unresolved, "artifact_count": len(result["artifacts"])}, ensure_ascii=False))
    return 0 if not unresolved else 1


def selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        case = root / "case.json"
        task = root / "task.md"
        case.write_text(json.dumps({"case_id": "synthetic", "output_contract": ["report_path", "missing_field"]}), encoding="utf-8")
        task.write_text("synthetic task", encoding="utf-8")
        inspect(case, task, root / "context.json")
        assert (root / "context.json").is_file()
        (root / "report.md").write_text("synthetic report", encoding="utf-8")
        (root / "result.json").write_text(json.dumps({"case_id": "synthetic", "status": "passed"}), encoding="utf-8")
        assert finalize(case, task, root) == 1
        result = load_json(root / "result.json")
        assert result["report_path"] == "report.md"
        assert result["missing_field"] is None and result["status"] == "partial"
        (root / "result.json").write_text(json.dumps({"case_id": "wrong"}), encoding="utf-8")
        try:
            finalize(case, task, root)
        except ValueError:
            pass
        else:
            raise AssertionError("case_id mismatch was accepted")
    print("HARBOR CASE SELFTEST PASS: inspect, artifact binding, null/partial, mismatch rejection")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect",):
        p = sub.add_parser(name); p.add_argument("--case", required=True); p.add_argument("--task", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("finalize"); p.add_argument("--case", required=True); p.add_argument("--task", required=True); p.add_argument("--output-dir", required=True)
    sub.add_parser("selftest")
    args = parser.parse_args()
    if args.command == "inspect":
        inspect(args.case, args.task, args.out)
    elif args.command == "finalize":
        raise SystemExit(finalize(args.case, args.task, args.output_dir))
    else:
        selftest()


if __name__ == "__main__":
    main()
