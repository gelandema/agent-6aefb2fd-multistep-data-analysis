#!/usr/bin/env python3
"""End-to-end tests using synthetic data only; never downloads official datasets."""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
RESOURCES = ROOT / "resources"
FIXTURE = ROOT / "examples" / "synthetic_input"
STEPS = ("import", "clean", "analyze", "visualize", "report")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="multistep-synthetic-")
        self.root = Path(self.temp.name)
        self.input = self.root / "input"
        self.output = self.root / "output"
        self.input.mkdir()
        for path in FIXTURE.iterdir():
            if path.is_file():
                (self.input / path.name).write_bytes(path.read_bytes())
        self.spec_path = self.input / "pipeline_spec.json"
        self.case = self.input / "case.json"
        self.task = self.input / "task.md"

    def tearDown(self):
        self.temp.cleanup()

    def spec(self):
        return read_json(self.spec_path)

    def save_spec(self, value):
        self.spec_path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def run_pipeline(self, resume=False, timeout=90):
        cmd = [sys.executable, str(RESOURCES / "run_pipeline.py"), "--spec", str(self.spec_path),
               "--case", str(self.case), "--task", str(self.task), "--outdir", str(self.output)]
        if resume:
            cmd.append("--resume")
        env = dict(os.environ)
        env["MPLCONFIGDIR"] = str(self.root / "mpl")
        return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=env)

    def verify(self):
        return subprocess.run([sys.executable, str(RESOURCES / "verify_pipeline.py"), "--outdir", str(self.output),
                               "--case", str(self.case), "--task", str(self.task)], text=True, capture_output=True, timeout=90)

    def success(self, resume=False):
        completed = self.run_pipeline(resume=resume)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        verified = self.verify()
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        self.assertIn("VERIFY PASS", verified.stdout)
        return read_json(self.output / "state.json")

    def test_01_complete_chain_all_methods_and_plots(self):
        state = self.success()
        self.assertEqual([state["steps"][s]["order"] for s in STEPS], [1, 2, 3, 4, 5])
        analysis = read_json(self.output / "analysis-results.json")
        self.assertEqual({r["method"] for r in analysis["tests"].values()},
                         {"welch_t", "paired_t", "anova", "kruskal", "pearson", "spearman"})
        self.assertEqual({p.suffix for p in (self.output / "figures").iterdir()}, {".json", ".svg", ".png"})
        self.assertEqual(len(list((self.output / "figures").glob("*.png"))), 4)
        self.assertTrue(read_json(self.output / "result.json")["contract_complete"])
        self.assertTrue((self.output / "lineage.json").is_file())

    def test_02_resume_does_not_recompute_completed_steps(self):
        first = self.success()
        counts = {s: first["steps"][s]["execution_count"] for s in STEPS}
        report_hash = sha(self.output / "report.md")
        second = self.success(resume=True)
        self.assertEqual({s: second["steps"][s]["execution_count"] for s in STEPS}, counts)
        run = read_json(self.output / "run.json")
        self.assertEqual(run["reused_steps"], list(STEPS))
        self.assertEqual(run["executed_steps"], [])
        self.assertTrue(all(e["action"] == "skipped_verified" for e in run["history"][-1]["events"]))
        self.assertEqual(sha(self.output / "report.md"), report_hash)

    def test_03_analysis_failure_repair_resume_preserves_upstream(self):
        broken = self.spec()
        broken["analysis"]["tests"][0]["groups"] = ["A", "B", "C"]
        self.save_spec(broken)
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0)
        state = read_json(self.output / "state.json")
        self.assertEqual(state["steps"]["analyze"]["status"], "failed")
        self.assertTrue((self.output / "analysis-results.json").is_file(), "descriptive early artifacts must survive")
        repaired = self.spec()
        repaired["analysis"]["tests"][0]["groups"] = ["A", "B"]
        self.save_spec(repaired)
        resumed = self.success(resume=True)
        self.assertEqual(resumed["steps"]["import"]["execution_count"], 1)
        self.assertEqual(resumed["steps"]["clean"]["execution_count"], 1)
        self.assertEqual(resumed["steps"]["analyze"]["execution_count"], 2)
        self.assertEqual(read_json(self.output / "run.json")["reused_steps"], ["import", "clean"])
        self.assertEqual(resumed["status"], "success")

    def test_04_changed_upstream_input_invalidates_every_downstream_step(self):
        first = self.success()
        counts = {s: first["steps"][s]["execution_count"] for s in STEPS}
        data = pd.read_csv(self.input / "synthetic.csv")
        data.loc[0, "mass_g"] = 1000.25
        data.to_csv(self.input / "synthetic.csv", index=False)
        second = self.success(resume=True)
        self.assertEqual({s: second["steps"][s]["execution_count"] for s in STEPS}, {s: counts[s]+1 for s in STEPS})
        self.assertNotEqual(first["input_fingerprint"], second["input_fingerprint"])
        self.assertEqual(read_json(self.output / "run.json")["reused_steps"], [])

    def test_05_changed_cleaning_spec_preserves_import_invalidates_downstream(self):
        first = self.success()
        changed = self.spec()
        changed["cleaning"].insert(1, {"action": "sentinel_to_missing", "column": "baseline", "sentinels": ["4.0"]})
        self.save_spec(changed)
        second = self.success(resume=True)
        self.assertEqual(second["steps"]["import"]["execution_count"], first["steps"]["import"]["execution_count"])
        for step in STEPS[1:]:
            self.assertEqual(second["steps"][step]["execution_count"], first["steps"][step]["execution_count"]+1)
        self.assertEqual(read_json(self.output / "run.json")["reused_steps"], ["import"])

    def test_06_multitable_duplicate_primary_key_is_rejected(self):
        left = pd.DataFrame({"sample": ["x", "x"], "value": [1, 2]})
        right = pd.DataFrame({"sample": ["x"], "group": ["A"]})
        left.to_csv(self.input / "left.csv", index=False)
        right.to_csv(self.input / "right.csv", index=False)
        spec = self.spec()
        spec.update({"sources": [{"id": "left", "type": "csv", "path": "left.csv"}, {"id": "right", "type": "csv", "path": "right.csv"}],
                     "field_mapping": {"left": {"id": "sample", "value": "value"}, "right": {"right_id": "sample", "group": "group"}},
                     "joins": [{"left": "left", "right": "right", "left_key": "id", "right_key": "right_id"}], "output_table": "joined"})
        self.save_spec(spec)
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0)
        state = read_json(self.output / "state.json")
        self.assertIn("duplicate keys", state["steps"]["import"]["errors"][0]["message"])

    def test_07_sentinel_missing_is_never_zero_and_welch_excludes_it(self):
        self.success()
        cleaned = pd.read_csv(self.output / "cleaned.csv")
        self.assertTrue(pd.isna(cleaned.loc[cleaned.id == "r02", "response"].iloc[0]))
        self.assertFalse((cleaned.loc[cleaned.id == "r02", "response"] == 0).any())
        analysis = read_json(self.output / "analysis-results.json")
        self.assertEqual(sum(analysis["tests"]["welch_response"]["n"]), 16)
        quality = read_json(self.output / "quality.json")
        self.assertIn("never", quality["policy"]["missing"])
        self.assertEqual(quality["missing_by_column"]["response"], 1)

    def test_08_welch_plot_and_report_are_consistent_with_cleaned_data(self):
        self.success()
        cleaned = pd.read_csv(self.output / "cleaned.csv")
        groups = [cleaned.loc[cleaned.ab_group == label, "response"].dropna().to_numpy() for label in ("A", "B")]
        expected = stats.ttest_ind(*groups, equal_var=False)
        analysis = read_json(self.output / "analysis-results.json")
        actual = analysis["tests"]["welch_response"]
        self.assertAlmostEqual(actual["statistic"], expected.statistic, places=12)
        self.assertAlmostEqual(actual["p_value"], expected.pvalue, places=12)
        report = (self.output / "report.md").read_text(encoding="utf-8")
        self.assertIn("bind:welch_response|p_value|" + analysis["input_sha256"], report)
        scatter = read_json(self.output / "figures" / "scatter_measure.data.json")
        expected_points = cleaned[["baseline", "measure", "group"]].dropna()
        self.assertEqual(sum(len(s["x"]) for s in scatter["series"]), len(expected_points))
        self.assertEqual(scatter["input_sha256"], analysis["input_sha256"])
        self.assertTrue((self.output / "figures" / "scatter_measure.svg").read_text(encoding="utf-8").lstrip().startswith("<?xml"))

    def test_09_sqlite_write_statement_is_rejected_and_database_unchanged(self):
        db = self.input / "data.sqlite"
        con = sqlite3.connect(db)
        pd.read_csv(self.input / "synthetic.csv").to_sql("observations", con, index=False)
        con.close()
        before = sha(db)
        spec = self.spec()
        spec["sources"] = [{"id": "observations", "type": "sqlite", "path": "data.sqlite", "query": "DELETE FROM observations"}]
        self.save_spec(spec)
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0, failed.stdout + failed.stderr)
        self.assertIn("readonly SELECT", read_json(self.output / "state.json")["steps"]["import"]["errors"][0]["message"])
        self.assertEqual(sha(db), before)

    def test_10_sqlite_readonly_select_runs_complete_verified_chain(self):
        db = self.input / "data.sqlite"
        con = sqlite3.connect(db)
        pd.read_csv(self.input / "synthetic.csv").to_sql("observations", con, index=False)
        con.close()
        before = sha(db)
        spec = self.spec()
        spec["sources"] = [{"id": "observations", "type": "sqlite", "path": "data.sqlite", "query": "SELECT * FROM observations ORDER BY id"}]
        self.save_spec(spec)
        self.success()
        self.assertEqual(sha(db), before)
        imported = pd.read_csv(self.output / "imported.csv")
        self.assertEqual(len(imported), 19)

    def test_11_empty_table_fails_at_import(self):
        (self.input / "synthetic.csv").write_text((self.input / "synthetic.csv").read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0)
        state = read_json(self.output / "state.json")
        self.assertEqual(state["steps"]["import"]["status"], "failed")
        self.assertIn("empty", state["steps"]["import"]["errors"][0]["message"])
        self.assertEqual(read_json(self.output / "result.json")["status"], "failed")

    def test_12_missing_declared_column_fails_explicitly(self):
        data = pd.read_csv(self.input / "synthetic.csv").drop(columns=["baseline"])
        data.to_csv(self.input / "synthetic.csv", index=False)
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("missing column", read_json(self.output / "state.json")["steps"]["import"]["errors"][0]["message"])

    def test_13_report_number_tampering_is_rejected(self):
        self.success()
        path = self.output / "report.md"
        original = read_json(self.output / "analysis-results.json")["tests"]["welch_response"]["p_value"]
        shown = format(original, ".12g")
        text = path.read_text(encoding="utf-8")
        self.assertIn(shown + " <!-- bind:welch_response|p_value|", text)
        path.write_text(text.replace(shown + " <!-- bind:welch_response|p_value|", format(original+0.01, ".12g") + " <!-- bind:welch_response|p_value|", 1), encoding="utf-8")
        rejected = self.verify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("VERIFY FAIL", rejected.stderr)

    def test_14_state_tampering_is_rejected(self):
        self.success()
        path = self.output / "state.json"
        state = read_json(path)
        state["steps"]["analyze"]["execution_count"] += 20
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        rejected = self.verify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("VERIFY FAIL", rejected.stderr)

    def test_15_stale_checkpoint_refused_by_resume_and_verifier(self):
        first = self.success()
        checkpoint = self.output / "checkpoints" / "03-analyze.json"
        changed = read_json(checkpoint)
        changed["step"]["upstream_execution_id"] = "stale-upstream-execution"
        checkpoint.write_text(json.dumps(changed, indent=2), encoding="utf-8")
        self.assertNotEqual(self.verify().returncode, 0)
        second = self.success(resume=True)
        self.assertEqual(second["steps"]["analyze"]["execution_count"], first["steps"]["analyze"]["execution_count"]+1)
        self.assertEqual(read_json(self.output / "run.json")["reused_steps"], ["import", "clean"])
        self.assertEqual(self.verify().returncode, 0)

    def test_16_decimal_conversion_duplicate_and_exclusion_ledgers(self):
        self.success()
        cleaned = pd.read_csv(self.output / "cleaned.csv", dtype=str)
        self.assertEqual(cleaned.loc[cleaned.id == "r01", "mass_g"].iloc[0], "1.0005")
        quality = read_json(self.output / "quality.json")
        sentinel = next(a for a in quality["actions"] if a["details"]["action"] == "sentinel_to_missing")
        self.assertEqual(sentinel["details"]["newly_missing"], 1, "sentinel must be converted by the explicit action, not pandas defaults")
        duplicate = next(a for a in quality["actions"] if a["details"]["action"] == "drop_exact_duplicates")
        self.assertEqual(duplicate["rows_excluded"], 1)
        self.assertIn("exact duplicate", duplicate["details"]["reason"])
        self.assertTrue((self.output / duplicate["excluded_evidence"]["path"]).is_file())
        filter_action = next(a for a in quality["actions"] if a["details"]["action"] == "filter")
        self.assertEqual(filter_action["rows_excluded"], 1)
        self.assertEqual(quality["input_rows"]-quality["output_rows"], 2)

    def test_17_tsv_multitable_primary_key_join_runs(self):
        data = pd.read_csv(self.input / "synthetic.csv").drop_duplicates(keep="first")
        metadata = data[["id", "category"]].copy().rename(columns={"id": "sample_id"})
        left = data.drop(columns=["category"])
        left.to_csv(self.input / "left.tsv", sep="\t", index=False)
        metadata.to_csv(self.input / "metadata.csv", index=False)
        spec = self.spec()
        left_mapping = {k: v for k, v in spec["field_mapping"]["observations"].items() if k != "category"}
        spec.update({"sources": [{"id": "left", "type": "tsv", "path": "left.tsv"}, {"id": "metadata", "type": "csv", "path": "metadata.csv"}],
                     "field_mapping": {"left": left_mapping, "metadata": {"source_id": "sample_id", "category": "category"}},
                     "joins": [{"left": "left", "right": "metadata", "left_key": "id", "right_key": "source_id", "output": "joined"}], "output_table": "joined"})
        self.save_spec(spec)
        self.success()
        mapping = read_json(self.output / "field-mapping.json")
        self.assertEqual(mapping["output_table"], "joined")
        self.assertEqual(mapping["rows"], 18)
        self.assertIn("category", pd.read_csv(self.output / "cleaned.csv").columns)

    def test_18_paired_design_duplicate_condition_fails(self):
        data = pd.read_csv(self.input / "synthetic.csv").drop_duplicates(keep="first")
        extra = data.iloc[[0]].copy()
        extra["id"] = "duplicate_condition"
        data = pd.concat([data, extra], ignore_index=True)
        data.to_csv(self.input / "synthetic.csv", index=False)
        failed = self.run_pipeline()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("duplicate pair-condition", read_json(self.output / "state.json")["steps"]["analyze"]["errors"][0]["message"])

    def test_19_student_mannwhitney_chi_square_and_ols(self):
        spec = self.spec()
        spec["analysis"]["tests"].extend([
            {"id": "student_response", "method": "student_t", "group": "ab_group", "value": "response", "groups": ["A", "B"]},
            {"id": "mw_response", "method": "mann_whitney", "group": "ab_group", "value": "response", "groups": ["A", "B"]},
            {"id": "chi_group_category", "method": "chi_square", "row": "group", "column": "category"},
            {"id": "ols_baseline_measure", "method": "ols_simple", "x": "baseline", "y": "measure"}])
        self.save_spec(spec)
        self.success()
        analysis = read_json(self.output / "analysis-results.json")
        self.assertEqual({r["method"] for r in analysis["tests"].values()}, {"welch_t", "paired_t", "anova", "kruskal", "pearson", "spearman", "student_t", "mann_whitney", "chi_square", "ols_simple"})
        self.assertEqual(analysis["status"], "success")
        self.assertIn("bind:ols_baseline_measure|statistic|" + analysis["input_sha256"], (self.output / "report.md").read_text(encoding="utf-8"))

    def test_20_auto_case_adapter_and_compat_outputs(self):
        auto_input = self.root / "auto_input"
        auto_input.mkdir()
        auto_input.joinpath("data.csv").write_text(
            "id,group ,value,score\n1,A,10,1.0\n2,A,12,2.0\n3,B,20,3.0\n4,B,NA,4.0\n5,A,11,2.5\n6,B,22,4.5\n7,A,13,2.0\n",
            encoding="utf-8")
        case = {
            "case_id": "synthetic-auto-case",
            "modes": ["clean", "stats", "visualize", "dbquery", "code", "multistep"],
            "inputs": ["data.csv"],
            "metrics": ["value", "score"],
            "group_by": "group",
            "dictionary": {"value": {"type": "numeric"}, "score": {"type": "numeric"}},
            "rules": {"normalize_columns": True, "key_columns": ["id"]},
            "chart": {"kind": "bar", "x": "group", "y": "value"},
            "query": 'SELECT "group", AVG(value) AS mean_value FROM data GROUP BY "group" ORDER BY "group"',
            "workorder": ["compute group mean"],
            "output_contract": ["cleaned_data", "quality_report", "stats", "chart", "query_result", "code_run", "report_path"],
        }
        auto_input.joinpath("case.json").write_text(json.dumps(case), encoding="utf-8")
        auto_input.joinpath("task.md").write_text("Synthetic multistep task for the auto case adapter.", encoding="utf-8")
        auto_output = self.root / "auto_output"
        env = dict(os.environ)
        env["MPLCONFIGDIR"] = str(self.root / "mpl")
        completed = subprocess.run([sys.executable, str(RESOURCES / "run_pipeline.py"),
                                    "--case", str(auto_input / "case.json"), "--task", str(auto_input / "task.md"),
                                    "--outdir", str(auto_output), "--verify"],
                                   text=True, capture_output=True, timeout=90, env=env)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("VERIFY PASS", completed.stdout)
        result = read_json(auto_output / "result.json")
        self.assertTrue(result["contract_complete"])
        self.assertEqual(result["modes"], case["modes"])
        self.assertTrue(all(result.get(name) is not None for name in case["output_contract"]))
        self.assertEqual(result["stats"], "stats.json")
        self.assertEqual(result["chart"], "chart.json")
        self.assertEqual(result["query_result"], "query_result.json")
        self.assertEqual(result["code_run"], "code_run.json")
        stats_doc = read_json(auto_output / "stats.json")["stats"]
        self.assertEqual(stats_doc["value"]["n"], 6)
        self.assertEqual(stats_doc["value"]["missing"], 1)
        self.assertEqual(stats_doc["_grouped_by"]["group"]["A"]["value"]["mean"], 11.5)
        self.assertEqual(read_json(auto_output / "query_result.json")["rows"], 2)
        self.assertEqual(read_json(auto_output / "code_run.json")["returncode"], 0)
        self.assertEqual(read_json(auto_output / "quality.json")["output_rows"], 7)

    def test_21_auto_case_sqlite_source_and_query(self):
        auto_input = self.root / "sqlite_input"
        auto_input.mkdir()
        con = sqlite3.connect(auto_input / "data.sqlite")
        pd.DataFrame({"id": [1, 2, 3, 4], "group": ["A", "A", "B", "B"],
                      "value": [10, 12, 20, 22]}).to_sql("data", con, index=False)
        con.close()
        case = {"case_id": "synthetic-sqlite-auto", "modes": ["stats", "dbquery"],
                "inputs": ["data.sqlite"], "metrics": ["value"], "group_by": "group",
                "dictionary": {"value": {"type": "numeric"}},
                "query": 'SELECT "group", AVG(value) AS mean_value FROM data GROUP BY "group" ORDER BY "group"',
                "output_contract": ["stats", "query_result", "report_path"]}
        auto_input.joinpath("case.json").write_text(json.dumps(case), encoding="utf-8")
        auto_input.joinpath("task.md").write_text("Synthetic SQLite auto case.", encoding="utf-8")
        auto_output = self.root / "sqlite_output"
        env = dict(os.environ)
        env["MPLCONFIGDIR"] = str(self.root / "mpl")
        completed = subprocess.run([sys.executable, str(RESOURCES / "run_pipeline.py"),
                                    "--case", str(auto_input / "case.json"), "--task", str(auto_input / "task.md"),
                                    "--outdir", str(auto_output), "--verify"],
                                   text=True, capture_output=True, timeout=90, env=env)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("VERIFY PASS", completed.stdout)
        result = read_json(auto_output / "result.json")
        self.assertTrue(result["contract_complete"])
        self.assertEqual(result["query_result"], "query_result.json")
        query = read_json(auto_output / "query_result.json")
        self.assertEqual(query["rows"], 2)
        self.assertEqual(query["preview"][0], {"group": "A", "mean_value": "11.0"})
        self.assertEqual(read_json(auto_output / "stats.json")["stats"]["value"]["n"], 4)

    def test_22_soft_join_records_unmatched_rows(self):
        soft_input = self.root / "soft_input"
        soft_input.mkdir()
        soft_input.joinpath("left.csv").write_text("id,value\n1,10\n2,20\n3,30\n", encoding="utf-8")
        soft_input.joinpath("right.csv").write_text("id,label\n2,b\n3,c\n4,d\n", encoding="utf-8")
        spec = {
            "version": 1, "sources": [
                {"id": "left", "type": "csv", "path": "left.csv"},
                {"id": "right", "type": "csv", "path": "right.csv"}],
            "field_mapping": {"left": {"id": "id", "value": "value"}, "right": {"id": "id", "label": "label"}},
            "joins": [{"left": "left", "right": "right", "left_key": "id", "right_key": "id",
                       "output": "joined", "how": "inner_drop", "drop_unmatched": True}],
            "output_table": "joined", "cleaning": [],
            "analysis": {"alpha": 0.05, "descriptive": {"columns": ["value"]}, "tests": []},
            "plots": [{"id": "hist_value", "type": "hist", "value": "value"}],
            "report": {"title": "soft join synthetic"},
        }
        soft_input.joinpath("pipeline_spec.json").write_text(json.dumps(spec), encoding="utf-8")
        soft_input.joinpath("case.json").write_text(json.dumps({"case_id": "soft-join-synthetic"}), encoding="utf-8")
        soft_input.joinpath("task.md").write_text("Synthetic soft-join reconciliation task.", encoding="utf-8")
        soft_output = self.root / "soft_output"
        env = dict(os.environ)
        env["MPLCONFIGDIR"] = str(self.root / "mpl")
        completed = subprocess.run([sys.executable, str(RESOURCES / "run_pipeline.py"),
                                    "--spec", str(soft_input / "pipeline_spec.json"),
                                    "--case", str(soft_input / "case.json"), "--task", str(soft_input / "task.md"),
                                    "--outdir", str(soft_output), "--verify"],
                                   text=True, capture_output=True, timeout=90, env=env)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("VERIFY PASS", completed.stdout)
        mapping = read_json(soft_output / "field-mapping.json")
        self.assertEqual(mapping["join_outcomes"][0]["matched_rows"], 2)
        self.assertEqual(mapping["join_outcomes"][0]["unmatched_left"], 1)
        self.assertEqual(mapping["join_outcomes"][0]["unmatched_right"], 1)
        self.assertEqual(read_json(soft_output / "quality.json")["output_rows"], 2)

    def test_23_recursive_multifile_auto_case_discovery(self):
        nested = self.root / "recursive_case"
        (nested / "materials" / "nested").mkdir(parents=True)
        (nested / "db").mkdir()
        (nested / "materials" / "nested" / "wine.csv").write_text(
            "class,alcohol,color intensity\n1,12.1,1.2\n1,12.8,1.4\n2,11.7,2.1\n2,12.0,2.4\n3,13.2,3.1\n3,13.6,3.4\n",
            encoding="utf-8")
        (nested / "materials" / "metadata.csv").write_text("id,note\n1,small\n", encoding="utf-8")
        con = sqlite3.connect(nested / "db" / "wine.sqlite")
        try:
            con.execute("CREATE TABLE wine (class INTEGER, alcohol REAL)")
            con.executemany("INSERT INTO wine VALUES (?, ?)", [(1, 12.0), (2, 13.0)])
            con.commit()
        finally:
            con.close()
        case = {"case_id": "recursive-auto", "output_contract": ["stats", "chart", "report_path"]}
        nested.joinpath("case.json").write_text(json.dumps(case), encoding="utf-8")
        nested.joinpath("task.md").write_text("Recursive material discovery and grouped analysis task.", encoding="utf-8")
        output = self.root / "recursive_output"
        env = dict(os.environ)
        env["MPLCONFIGDIR"] = str(self.root / "mpl")
        completed = subprocess.run([sys.executable, str(RESOURCES / "run_pipeline.py"),
                                    "--case", str(nested / "case.json"), "--task", str(nested / "task.md"),
                                    "--outdir", str(output), "--verify"],
                                   text=True, capture_output=True, timeout=90, env=env)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("VERIFY PASS", completed.stdout)
        spec = read_json(output / "pipeline_spec.json")
        self.assertEqual(spec["auto_source"]["input_selection"]["selected"], "materials/nested/wine.csv")
        self.assertEqual(spec["auto_source"]["primary_input"], "wine")
        self.assertEqual(spec["analysis"]["descriptive"]["group_by"], "class")
        self.assertNotIn("class", spec["analysis"]["descriptive"]["columns"])
        self.assertEqual(read_json(output / "result.json")["status"], "success")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", help="optional UTF-8 JSON test evidence path")
    args, unittest_args = parser.parse_known_args()
    start = time.time()
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(PipelineTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    evidence = {"suite": "synthetic multistep pipeline incl. recursive auto case adapter and soft join", "tests_run": result.testsRun,
                "failures": len(result.failures), "errors": len(result.errors), "seconds": time.time()-start,
                "limitations": ["Only synthetic inputs are executed; fixed UCI Concrete/Iris/Wine cases remain for the official runtime.",
                                "Joins default to exact one-to-one primary keys; explicit soft reconciliation records unmatched rows; fuzzy/many-to-many joins are refused.",
                                "Verification is not a digital signature against an attacker who consistently rewrites every artifact and code file."]}
    if args.report:
        report = Path(args.report)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SYNTHETIC PIPELINE TESTS " + ("PASS " if result.wasSuccessful() else "FAIL ") + json.dumps(evidence, ensure_ascii=False))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
