#!/usr/bin/env python3
"""Measured multistep-Agent ablation: public v1.0 commit vs current work tree.

The baseline is extracted from the public git history; all probes are local and
synthetic. This is engineering evidence, not an official platform score.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GIT = "git"


def git(repo, *args):
    return subprocess.run([GIT, "-C", str(repo), *args], check=True, capture_output=True)


def extract(repo, commit, dest):
    names = git(repo, "ls-tree", "-r", "--name-only", commit).stdout.decode("utf-8").splitlines()
    for name in names:
        if name.startswith(("resources/", "examples/", "tests/")) or name in {"README.md", "TEST-RESULTS.json", "SKILL.md", "SUBMISSION.md", "GITHUB_URL.txt"}:
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git(repo, "show", f"{commit}:{name}").stdout)


def call(args, timeout=120):
    started = time.time()
    p = subprocess.run([sys.executable, *map(str, args)], text=True, capture_output=True, timeout=timeout)
    return {"return_code": p.returncode, "stdout": p.stdout.strip(), "stderr": p.stderr.strip(),
            "seconds": round(time.time() - started, 3)}


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def pipeline(resources, spec, case, task, outdir, extra=None):
    cmd = [resources / "run_pipeline.py", "--spec", spec, "--case", case, "--task", task, "--outdir", outdir]
    if extra:
        cmd += extra
    outcome = call(cmd)
    state = {}
    if (outdir / "state.json").is_file():
        state = json.loads((outdir / "state.json").read_text(encoding="utf-8"))
    methods = []
    if (outdir / "analysis-results.json").is_file():
        analysis = json.loads((outdir / "analysis-results.json").read_text(encoding="utf-8"))
        methods = sorted({r.get("method") for r in analysis.get("tests", {}).values()})
    return {"run": outcome, "state_status": state.get("status"), "analysis_methods": methods}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-repo", default=str(ROOT.parent.parent / "publish"))
    parser.add_argument("--baseline-commit", default="b9f9024")
    parser.add_argument("--output", default=str(ROOT / "benchmark" / "results" / "ablation_v1_0_vs_v1_1.json"))
    args = parser.parse_args()
    repo = Path(args.baseline_repo).resolve()
    with tempfile.TemporaryDirectory(prefix="agent-ablation-") as td:
        temp = Path(td); baseline = temp / "baseline"; extract(repo, args.baseline_commit, baseline)
        versions = {"baseline_v1_0": baseline / "resources", "optimized": ROOT / "resources"}
        # Copy the same synthetic input for both versions.
        fixture = temp / "fixture"
        shutil.copytree(ROOT / "examples/synthetic_input", fixture)
        spec = json.loads((fixture / "pipeline_spec.json").read_text(encoding="utf-8"))
        extended = json.loads(json.dumps(spec))
        extended["analysis"]["tests"].extend([
            {"id": "student_response", "method": "student_t", "group": "ab_group", "value": "response", "groups": ["A", "B"]},
            {"id": "mw_response", "method": "mann_whitney", "group": "ab_group", "value": "response", "groups": ["A", "B"]},
            {"id": "chi_group_category", "method": "chi_square", "row": "group", "column": "category"},
            {"id": "ols_baseline_measure", "method": "ols_simple", "x": "baseline", "y": "measure"}])
        extended_path = fixture / "pipeline_spec_extended.json"; write_json(extended_path, extended)
        case, task = fixture / "case.json", fixture / "task.md"
        probes = {}

        # Probe 1: extended statistical methods in one predeclared pipeline run.
        probes["extended_methods"] = {}
        for name, resources in versions.items():
            probes["extended_methods"][name] = pipeline(resources, extended_path, case, task, temp / ("extended-" + name))

        # Probe 2: integrated --verify flag vs the baseline's unrecognized option.
        probes["integrated_verify_flag"] = {}
        for name, resources in versions.items():
            outcome = pipeline(resources, fixture / "pipeline_spec.json", case, task, temp / ("flag-" + name), ["--verify"])
            outcome["verify_pass_in_stdout"] = "VERIFY PASS" in outcome["run"]["stdout"]
            probes["integrated_verify_flag"][name] = outcome

        # Probe 3: total normal workflow command count, executed end-to-end.
        commands = {"baseline_v1_0": [
                        [baseline / "resources" / "harbor_case.py", "inspect", "--case", case, "--task", task, "--out", temp / "context-b.json"],
                        [baseline / "resources" / "run_pipeline.py", "--spec", fixture / "pipeline_spec.json", "--case", case, "--task", task, "--outdir", temp / "workflow-b"],
                        [baseline / "resources" / "harbor_case.py", "finalize", "--case", case, "--task", task, "--output-dir", temp / "workflow-b"],
                        [baseline / "resources" / "verify_pipeline.py", "--outdir", temp / "workflow-b", "--case", case, "--task", task]],
                    "optimized": [
                        [ROOT / "resources" / "harbor_case.py", "inspect", "--case", case, "--task", task, "--out", temp / "context-o.json"],
                        [ROOT / "resources" / "run_pipeline.py", "--spec", fixture / "pipeline_spec.json", "--case", case, "--task", task, "--outdir", temp / "workflow-o", "--verify"]]}
        probes["workflow_commands"] = {}
        for name, command_list in commands.items():
            calls = [call(command) for command in command_list]
            probes["workflow_commands"][name] = {"commands": len(command_list), "return_codes": [c["return_code"] for c in calls],
                                                   "all_passed": all(c["return_code"] == 0 for c in calls),
                                                   "seconds": round(sum(c["seconds"] for c in calls), 3)}

        # Probe 4: documented example path and recorded synthetic test coverage.
        probes["documented_example"] = {}
        probes["recorded_tests"] = {}
        for name, root in (("baseline_v1_0", baseline), ("optimized", ROOT)):
            example = root / "examples" / "synthetic_render" / "README.md"
            probes["documented_example"][name] = {"path_exists": example.is_file(),
                                                  "readme_mentions_path": "examples/synthetic_render" in (root / "README.md").read_text(encoding="utf-8")}
            test = json.loads((root / "TEST-RESULTS.json").read_text(encoding="utf-8"))
            probes["recorded_tests"][name] = {"tests_run": test.get("tests_run"), "failures": test.get("failures"), "errors": test.get("errors")}

        report = {"ablation": "multistep agent v1.0 public commit vs current work tree", "baseline_commit": args.baseline_commit,
                  "probe_type": "local synthetic engineering ablation; not an official score or base-Agent comparison",
                  "probes": probes,
                  "summary": {"extended_methods_baseline_run": probes["extended_methods"]["baseline_v1_0"]["run"]["return_code"],
                              "extended_methods_optimized_run": probes["extended_methods"]["optimized"]["run"]["return_code"],
                              "integrated_verify_baseline": probes["integrated_verify_flag"]["baseline_v1_0"]["run"]["return_code"],
                              "integrated_verify_optimized": probes["integrated_verify_flag"]["optimized"]["run"]["return_code"],
                              "workflow_commands": str(probes["workflow_commands"]["baseline_v1_0"]["commands"]) + "->" + str(probes["workflow_commands"]["optimized"]["commands"]),
                              "documented_example_exists": probes["documented_example"]["baseline_v1_0"]["path_exists"] + "->" + str(probes["documented_example"]["optimized"]["path_exists"]).lower() if False else {"baseline": probes["documented_example"]["baseline_v1_0"]["path_exists"], "optimized": probes["documented_example"]["optimized"]["path_exists"]},
                              "recorded_tests": {"baseline": probes["recorded_tests"]["baseline_v1_0"]["tests_run"], "optimized": probes["recorded_tests"]["optimized"]["tests_run"]}}}
        out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True); write_json(out, report)
        print(json.dumps({"output": str(out), "summary": report["summary"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
