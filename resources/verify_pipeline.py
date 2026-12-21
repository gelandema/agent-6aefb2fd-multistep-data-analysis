#!/usr/bin/env python3
"""Independent verifier for the auditable analysis chain (no pipeline imports)."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import re
import struct
import sys
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

import numpy as np
import pandas as pd
from scipy import stats

STEPS = ("import", "clean", "analyze", "visualize", "report")


class VerificationError(AssertionError):
    pass


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def close(actual, expected, label, tolerance=2e-9):
    if expected is None:
        require(actual is None, label + ": expected null")
        return
    require(actual is not None and math.isfinite(float(actual)), label + ": missing/nonfinite value")
    require(math.isclose(float(actual), float(expected), rel_tol=tolerance, abs_tol=tolerance), f"{label}: {actual} != {expected}")


def step_spec(spec, step):
    keys = {"import": ("sources", "field_mapping", "joins", "output_table"), "clean": ("cleaning",),
            "analyze": ("analysis",), "visualize": ("plots",),
            "report": ("report", "contract_mapping", "query", "code", "case_id", "modes")}[step]
    return {key: spec.get(key) for key in keys}


def numeric(series, label):
    try:
        return pd.to_numeric(series, errors="raise").astype(float)
    except Exception as exc:
        raise VerificationError(label + ": nonnumeric cleaned data") from exc


def ci(values, alpha=0.05):
    values = np.asarray(values, dtype=float)
    if len(values) < 2:
        return [None, None]
    se = np.std(values, ddof=1) / math.sqrt(len(values))
    margin = stats.t.ppf(1-alpha/2, len(values)-1) * se
    return [float(np.mean(values)-margin), float(np.mean(values)+margin)]


def samples_for_test(df, test):
    group, value = test["group"], test["value"]
    observed = df[group].dropna().astype(str).unique().tolist()
    order = [str(x) for x in test["groups"]] if test.get("groups") is not None else sorted(observed)
    require(set(order) == set(observed) and len(order) == len(observed), "test group mismatch")
    answer = []
    for label in order:
        part = df.loc[df[group].astype("string") == label, value]
        answer.append(numeric(part, value).dropna().to_numpy(float))
    return order, answer


def verify_analysis(spec, outdir, cleaned_hash, df, analysis):
    require(analysis["input_sha256"] == cleaned_hash, "analysis cleaned-input hash mismatch")
    require(analysis["status"] == "success" and analysis["declared_before_analysis"] is True, "analysis incomplete/not predeclared")
    require(analysis.get("methods") == {t["id"]: t for t in spec["analysis"].get("tests", [])}, "predeclared method registry mismatch")
    require(analysis["rows"] == len(df), "analysis row count mismatch")
    alpha = analysis["alpha"]
    cfg = spec["analysis"]
    group_by = cfg["descriptive"].get("group_by")
    expected_desc = set()
    for column in cfg["descriptive"]["columns"]:
        values = numeric(df[column], column)
        groups = sorted(df[group_by].dropna().astype(str).unique()) if group_by else [None]
        for group in groups:
            rid = f"desc_{column}_{group}" if group is not None else f"desc_{column}"
            expected_desc.add(rid)
            require(rid in analysis["descriptive"], "missing descriptive result " + rid)
            selected = values if group is None else values.loc[df[group_by].astype("string") == group]
            observed = selected.dropna().to_numpy(float)
            record = analysis["descriptive"][rid]
            require(record["n"] == len(observed) and record["missing"] == int(selected.isna().sum()), rid + " descriptive n/missing mismatch")
            for label, expected in (("mean", np.mean(observed)), ("median", np.median(observed)),
                                    ("min", np.min(observed)), ("max", np.max(observed)),
                                    ("sd", np.std(observed, ddof=1) if len(observed)>1 else None)):
                close(record[label], expected, rid + "." + label)
            interval = ci(observed, alpha)
            close(record["ci95"][0], interval[0], rid + " CI low")
            close(record["ci95"][1], interval[1], rid + " CI high")
    require(set(analysis["descriptive"]) == expected_desc, "unexpected/missing descriptive IDs")
    expected_tests = {test["id"] for test in cfg.get("tests", [])}
    require(set(analysis["tests"]) == expected_tests, "test result IDs differ from predeclared methods")
    for test in cfg.get("tests", []):
        rid, method = test["id"], test["method"]
        record = analysis["tests"][rid]
        require(record["method"] == method and record["declared_spec"] == test, rid + ": method/spec changed")
        require(record["input_sha256"] == cleaned_hash, rid + ": stale result input hash")
        if method == "welch_t":
            order, groups = samples_for_test(df, test)
            require(record["groups"] == order and record["n"] == [len(x) for x in groups], rid + " group accounting")
            a, b = groups
            expected = stats.ttest_ind(a, b, equal_var=False)
            n1, n2 = len(a), len(b)
            v1, v2 = np.var(a, ddof=1), np.var(b, ddof=1)
            vv = v1/n1+v2/n2
            dof = vv**2/((v1/n1)**2/(n1-1)+(v2/n2)**2/(n2-1))
            diff = np.mean(a)-np.mean(b)
            margin = stats.t.ppf(1-alpha/2, dof)*math.sqrt(vv)
            pooled = math.sqrt(((n1-1)*v1+(n2-1)*v2)/(n1+n2-2))
            d = diff/pooled
            correction = 1-3/(4*(n1+n2)-9)
            close(record["statistic"], expected.statistic, rid+" statistic")
            close(record["p_value"], expected.pvalue, rid+" p-value")
            close(record["df"], dof, rid+" Welch df")
            close(record["mean_difference"], diff, rid+" mean difference")
            close(record["confidence_interval"]["low"], diff-margin, rid+" CI low")
            close(record["confidence_interval"]["high"], diff+margin, rid+" CI high")
            close(record["effect_size"]["cohens_d"], d, rid+" Cohen d")
            close(record["effect_size"]["value"], d*correction, rid+" Hedges g")
        elif method in ("student_t", "mann_whitney"):
            order, groups = samples_for_test(df, test)
            require(record["groups"] == order and record["n"] == [len(x) for x in groups], rid + " group accounting")
            a, b = groups
            n1, n2 = len(a), len(b)
            if method == "student_t":
                expected = stats.ttest_ind(a, b, equal_var=True)
                v1, v2 = np.var(a, ddof=1), np.var(b, ddof=1)
                dfree = n1 + n2 - 2
                pooled = math.sqrt(((n1 - 1) * v1 + (n2 - 1) * v2) / dfree)
                diff = np.mean(a) - np.mean(b)
                margin = stats.t.ppf(1 - alpha / 2, dfree) * pooled * math.sqrt(1 / n1 + 1 / n2)
                close(record["statistic"], expected.statistic, rid + " statistic")
                close(record["p_value"], expected.pvalue, rid + " p-value")
                close(record["df"], dfree, rid + " df")
                close(record["mean_difference"], diff, rid + " mean difference")
                close(record["confidence_interval"]["low"], diff - margin, rid + " CI low")
                close(record["confidence_interval"]["high"], diff + margin, rid + " CI high")
                close(record["effect_size"]["value"], diff / pooled * (1 - 3 / (4 * (n1 + n2) - 9)), rid + " Hedges g")
            else:
                expected = stats.mannwhitneyu(a, b, alternative="two-sided", method="auto")
                close(record["statistic"], expected.statistic, rid + " U")
                close(record["p_value"], expected.pvalue, rid + " p-value")
                close(record["effect_size"]["value"], 2 * expected.statistic / (n1 * n2) - 1, rid + " rank-biserial")
        elif method == "paired_t":
            pair, group, value = test["pair"], test["group"], test["value"]
            order, _ = samples_for_test(df, test)
            complete = df.loc[df[group].notna() & df[value].notna()]
            require(not complete.duplicated([pair, group]).any(), rid+" pair-condition duplicates")
            wide = complete.pivot(index=pair, columns=group, values=value)[order].dropna()
            a, b = numeric(wide[order[0]], order[0]).to_numpy(), numeric(wide[order[1]], order[1]).to_numpy()
            diff = a-b
            expected = stats.ttest_rel(a, b)
            close(record["statistic"], expected.statistic, rid+" statistic")
            close(record["p_value"], expected.pvalue, rid+" p-value")
            require(record["n"] == len(diff), rid+" pair count")
            close(record["mean_difference"], np.mean(diff), rid+" mean difference")
            close(record["effect_size"]["value"], np.mean(diff)/np.std(diff, ddof=1), rid+" Cohen dz")
            interval = ci(diff, alpha)
            close(record["confidence_interval"]["low"], interval[0], rid+" CI low")
            close(record["confidence_interval"]["high"], interval[1], rid+" CI high")
        elif method in ("anova", "kruskal"):
            order, groups = samples_for_test(df, test)
            expected = stats.f_oneway(*groups) if method == "anova" else stats.kruskal(*groups)
            close(record["statistic"], expected.statistic, rid+" statistic")
            close(record["p_value"], expected.pvalue, rid+" p-value")
            if method == "anova":
                combined = np.concatenate(groups); grand = np.mean(combined)
                between = sum(len(x)*(np.mean(x)-grand)**2 for x in groups)
                eta = between/np.sum((combined-grand)**2)
                close(record["effect_size"]["value"], eta, rid+" eta squared")
            else:
                n, k = sum(len(x) for x in groups), len(groups)
                close(record["effect_size"]["value"], (expected.statistic-k+1)/(n-k), rid+" epsilon squared")
        elif method in ("pearson", "spearman"):
            both = df[[test["x"], test["y"]]].copy()
            both[test["x"]] = numeric(both[test["x"]], test["x"])
            both[test["y"]] = numeric(both[test["y"]], test["y"])
            both = both.dropna()
            expected = stats.pearsonr(both.iloc[:, 0], both.iloc[:, 1]) if method == "pearson" else stats.spearmanr(both.iloc[:, 0], both.iloc[:, 1])
            close(record["statistic"], expected.statistic, rid+" correlation")
            close(record["p_value"], expected.pvalue, rid+" p-value")
            close(record["effect_size"]["value"], expected.statistic, rid+" effect")
            require(record["n"] == len(both), rid+" complete pair count")
        elif method == "chi_square":
            pair = df[[test["row"], test["column"]]].dropna()
            table = pd.crosstab(pair[test["row"]], pair[test["column"]])
            require(table.shape[0] >= 2 and table.shape[1] >= 2, rid + ": observed table is smaller than 2x2")
            expected = stats.chi2_contingency(table.to_numpy(), correction=False)
            n = int(table.to_numpy().sum())
            k = min(table.shape[0] - 1, table.shape[1] - 1)
            close(record["statistic"], expected.statistic, rid + " chi-square")
            close(record["p_value"], expected.pvalue, rid + " p-value")
            require(record["df"] == int(expected.dof), rid + " df")
            close(record["effect_size"]["value"], math.sqrt(float(expected.statistic) / (n * k)), rid + " Cramer's V")
            require(record["n"] == n and record["table"] == table.to_numpy(int).tolist(), rid + " table/count accounting")
        elif method == "ols_simple":
            pair = df[[test["x"], test["y"]]].copy()
            pair[test["x"]] = numeric(pair[test["x"]], test["x"])
            pair[test["y"]] = numeric(pair[test["y"]], test["y"])
            pair = pair.replace([np.inf, -np.inf], np.nan).dropna()
            x, y = pair.iloc[:, 0].to_numpy(float), pair.iloc[:, 1].to_numpy(float)
            expected = stats.linregress(x, y)
            n = len(x)
            df_res = n - 2
            fitted = expected.intercept + expected.slope * x
            r2 = 1 - float(np.sum((y - fitted) ** 2)) / float(np.sum((y - np.mean(y)) ** 2))
            se = float(expected.stderr)
            t_value = float(expected.slope / se) if se > 0 else None
            p_value = float(2 * stats.t.sf(abs(t_value), df_res)) if t_value is not None else 0.0
            crit = float(stats.t.ppf(1 - alpha / 2, df_res))
            close(record["statistic"], expected.slope, rid + " slope")
            close(record["slope"], expected.slope, rid + " slope field")
            close(record["intercept"], expected.intercept, rid + " intercept")
            close(record["p_value"], p_value, rid + " p-value")
            close(record["r_squared"], r2, rid + " R2")
            close(record["slope_standard_error"], se, rid + " slope SE")
            if se > 0:
                close(record["confidence_interval"]["low"], expected.slope - crit * se, rid + " CI low")
                close(record["confidence_interval"]["high"], expected.slope + crit * se, rid + " CI high")
                close(record["slope_t"], t_value, rid + " slope t")
            require(record["n"] == n, rid + " complete pair count")
        else:
            raise VerificationError(rid+": unsupported verifier method")


def verify_png(path):
    raw = Path(path).read_bytes()
    require(raw[:8] == b"\x89PNG\r\n\x1a\n", str(path) + ": invalid PNG signature")
    pos, dpi = 8, None
    while pos+12 <= len(raw):
        length = struct.unpack(">I", raw[pos:pos+4])[0]
        kind = raw[pos+4:pos+8]
        data = raw[pos+8:pos+8+length]
        if kind == b"pHYs" and len(data) == 9:
            x, y, unit = struct.unpack(">IIB", data)
            if unit == 1:
                dpi = x*0.0254
            break
        pos += 12+length
    require(dpi is not None and abs(dpi-300) < 0.02, str(path) + f": PNG is not 300 dpi (observed {dpi})")


def compare_list(actual, expected, label):
    require(len(actual) == len(expected), label+": length mismatch")
    for index, (a, b) in enumerate(zip(actual, expected)):
        close(a, b, f"{label}[{index}]")


def verify_plots(spec, outdir, cleaned_hash, df):
    expected_ids = {plot["id"] for plot in spec["plots"]}
    actual_ids = {p.name[:-10] for p in (outdir/"figures").glob("*.data.json")}
    require(actual_ids == expected_ids, "plot-data IDs differ from declaration")
    for plot in spec["plots"]:
        pid, kind, group_col = plot["id"], plot["type"], plot.get("group")
        payload = load(outdir/"figures"/f"{pid}.data.json")
        require(payload["input_sha256"] == cleaned_hash and payload["spec"] == plot, pid+": stale plot data/spec")
        require((outdir/"figures"/f"{pid}.svg").is_file() and (outdir/"figures"/f"{pid}.png").is_file(), pid+": missing rendered figure")
        root = ElementTree.parse(outdir/"figures"/f"{pid}.svg").getroot()
        require(root.tag.endswith("svg"), pid+": not a real SVG")
        verify_png(outdir/"figures"/f"{pid}.png")
        groups = sorted(df[group_col].dropna().astype(str).unique()) if group_col else [None]
        if kind in ("scatter", "line"):
            require(len(payload["series"]) == len(groups), pid+" scatter/line groups")
            for series, group in zip(payload["series"], groups):
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                both = pd.DataFrame({"x": numeric(part[plot["x"]], plot["x"]), "y": numeric(part[plot["y"]], plot["y"])}).dropna()
                if kind == "line":
                    both = both.iloc[both.x.argsort(kind="mergesort")]
                require(series["group"] == group, pid+" scatter group order")
                compare_list(series["x"], both.x.tolist(), pid+" scatter x")
                compare_list(series["y"], both.y.tolist(), pid+" scatter y")
        elif kind in ("hist", "box"):
            column = plot.get("value") or plot.get("x") if kind == "hist" else plot.get("value") or plot.get("y")
            key = "series" if kind == "hist" else "groups"
            for series, group in zip(payload[key], groups):
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                values = numeric(part[column], column).dropna().to_numpy(float)
                compare_list(series["values"], values.tolist(), pid+" values")
            if kind == "hist":
                all_values = numeric(df[column], column).dropna().to_numpy(float)
                edges = np.histogram_bin_edges(all_values, bins=int(plot.get("bins", 10)))
                compare_list(payload["bin_edges"], edges.tolist(), pid+" histogram edges")
        elif kind == "grouped_bar":
            require(payload["error_definition"] and "95%" in payload["error_definition"], pid+" undefined error bars")
            categories = sorted(df[plot["x"]].dropna().astype(str).unique())
            require(payload["categories"] == categories, pid+" bar categories")
            for series, group in zip(payload["series"], groups):
                means, lows, highs, ns = [], [], [], []
                for category in categories:
                    part = df.loc[df[plot["x"]].astype("string") == category]
                    if group is not None:
                        part = part.loc[part[group_col].astype("string") == group]
                    values = numeric(part[plot["y"]], plot["y"]).dropna().to_numpy(float)
                    ns.append(len(values))
                    if len(values):
                        means.append(float(np.mean(values)))
                        interval = ci(values, 0.05)
                        lows.append(interval[0]); highs.append(interval[1])
                    else:
                        means.append(None); lows.append(None); highs.append(None)
                require(series["n"] == ns, pid+" bar n mismatch")
                for label, actual, expected in (("mean", series["mean"], means), ("CI low", series["ci95_low"], lows), ("CI high", series["ci95_high"], highs)):
                    require(len(actual) == len(expected), pid+" bar length")
                    for index, (a, b) in enumerate(zip(actual, expected)):
                        if b is None:
                            require(a is None or (isinstance(a, float) and math.isnan(a)), pid+f" empty {label}")
                        else:
                            close(a, b, pid+f" {label}[{index}]")
        else:
            raise VerificationError(pid+": unsupported plot")


def get_path(value, path):
    for part in path.split("."):
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def verify_report(outdir, analysis, cleaned_hash):
    text = (outdir/"report.md").read_text(encoding="utf-8")
    pattern = re.compile(r"(?P<value>NA|-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?) <!-- bind:(?P<rid>[^|>]+)\|(?P<path>[^|>]+)\|(?P<hash>[0-9a-f]{64}) -->")
    bindings = {}
    for match in pattern.finditer(text):
        rid, path, h = match.group("rid", "path", "hash")
        require(h == cleaned_hash, "report binding uses stale input hash")
        pool = analysis["descriptive"] if rid in analysis["descriptive"] else analysis["tests"]
        require(rid in pool, "report binding has unknown result ID " + rid)
        expected = get_path(pool[rid], path)
        shown = match.group("value")
        if expected is None:
            require(shown == "NA", rid+":"+path+" null shown as number")
        else:
            require(shown != "NA", rid+":"+path+" number hidden")
            close(float(shown), expected, "report binding "+rid+":"+path, tolerance=5e-11)
        bindings[(rid, path)] = shown
    required = set()
    for rid, record in analysis["descriptive"].items():
        required |= {(rid, "n"), (rid, "missing"), (rid, "mean"), (rid, "sd"), (rid, "ci95.0"), (rid, "ci95.1")}
    for rid, record in analysis["tests"].items():
        required |= {(rid, "statistic"), (rid, "p_value")}
        if "mean_difference" in record:
            required.add((rid, "mean_difference"))
        if record.get("confidence_interval", {}).get("low") is not None:
            required |= {(rid, "confidence_interval.low"), (rid, "confidence_interval.high")}
        for group, info in record.get("group_mean_confidence_intervals", {}).items():
            required |= {(rid, f"group_mean_confidence_intervals.{group}.mean"),
                         (rid, f"group_mean_confidence_intervals.{group}.ci95.0"),
                         (rid, f"group_mean_confidence_intervals.{group}.ci95.1")}
        if record.get("effect_size", {}).get("value") is not None:
            required.add((rid, "effect_size.value"))
    require(required <= set(bindings), "report omits required result bindings: " + repr(sorted(required-set(bindings))))
    figure_marks = dict(re.findall(r"<!-- figure:([^|>]+)\|([0-9a-f]{64}) -->", text))
    data_ids = {p.name[:-10] for p in (outdir/"figures").glob("*.data.json")}
    require(set(figure_marks) == data_ids and all(h == cleaned_hash for h in figure_marks.values()), "figure caption/hash bindings incomplete")
    for pid in data_ids:
        require(f"figures/{pid}.png" in text and f"figures/{pid}.svg" in text and f"figures/{pid}.data.json" in text, pid+" caption artifacts missing")


def verify(outdir, case_path, task_path):
    outdir = Path(outdir).resolve()
    spec = load(outdir/"pipeline_spec.json")
    state, run = load(outdir/"state.json"), load(outdir/"run.json")
    analysis, quality, result = load(outdir/"analysis-results.json"), load(outdir/"quality.json"), load(outdir/"result.json")
    case = load(case_path)
    task_hash = hashlib.sha256(Path(task_path).read_bytes()).hexdigest()
    require(state["task_sha256"] == task_hash and state["case_sha256"] == sha(case_path), "case/task provenance mismatch")
    require((outdir/"case.snapshot.json").read_bytes() == Path(case_path).read_bytes() and (outdir/"task.snapshot.md").read_bytes() == Path(task_path).read_bytes(), "case/task snapshots differ")
    code_hash = sha(Path(__file__).with_name("run_pipeline.py"))
    require(state["code_sha256"] == code_hash and run["code_sha256"] == code_hash, "code version/hash mismatch")
    spec_hash = hashlib.sha256((outdir/"pipeline_spec.json").read_bytes()).hexdigest()
    require(state["spec_sha256"] == spec_hash and run["spec_sha256"] == spec_hash, "spec hash mismatch")
    root = outdir if run.get("source_root") is None else (outdir/run["source_root"]).resolve()
    expected_inputs = []
    for source in spec["sources"]:
        declared = source["path"]
        path = Path(declared)
        resolved = (path if path.is_absolute() else root/path).resolve()
        require(resolved.is_file(), "missing declared input " + declared)
        expected_inputs.append({"id": source["id"], "type": source["type"], "declared_path": declared,
                                "query_sha256": hashlib.sha256(source.get("query", "").encode()).hexdigest(), "sha256": sha(resolved)})
    fingerprint = hashlib.sha256(canonical(expected_inputs).encode()).hexdigest()
    require(state["inputs"] == expected_inputs and state["input_fingerprint"] == fingerprint, "changed source/input fingerprint not recorded")
    require(state["status"] == "success" and run["status"] == "success", "partial/failed run cannot verify as complete")
    previous_id = None
    previous_outputs = None
    for order, step in enumerate(STEPS, 1):
        record = state["steps"][step]
        require(record["order"] == order and record["status"] == "completed", step+": invalid order/status")
        require(record["code_sha256"] == code_hash and record["input_fingerprint"] == fingerprint, step+": stale code/input")
        expected_step_hash = hashlib.sha256(canonical(step_spec(spec, step)).encode()).hexdigest()
        require(record["step_spec_sha256"] == expected_step_hash, step+": stale step specification")
        require(record["upstream_execution_id"] == previous_id, step+": upstream execution link invalid")
        require(record["input_artifacts"] == (expected_inputs if order == 1 else previous_outputs), step+": input artifact ledger mismatch")
        require(datetime.fromisoformat(record["started_at"]) <= datetime.fromisoformat(record["finished_at"]), step+": invalid timestamps")
        checkpoint_ref = state["checkpoint_files"][step]
        checkpoint_path = outdir/checkpoint_ref["path"]
        require(sha(checkpoint_path) == checkpoint_ref["sha256"], step+": checkpoint hash mismatch")
        checkpoint = load(checkpoint_path)
        require(checkpoint["code_sha256"] == code_hash and checkpoint["input_fingerprint"] == fingerprint, step+": stale checkpoint identity")
        require(checkpoint["step_spec_sha256"] == expected_step_hash and checkpoint["spec_sha256"] == record["spec_sha256"], step+": stale checkpoint spec")
        cpstep = checkpoint["step"]
        for key in ("order", "status", "execution_id", "started_at", "finished_at", "upstream_execution_id", "output_artifacts", "execution_count"):
            require(cpstep[key] == record[key], step+": checkpoint/state mismatch "+key)
        for artifact in record["output_artifacts"]:
            path = outdir/artifact["path"]
            require(path.is_file() and not path.is_symlink(), step+": missing output "+artifact["path"])
            require(path.stat().st_size == artifact["bytes"] and sha(path) == artifact["sha256"], step+": output hash mismatch "+artifact["path"])
        previous_id = record["execution_id"]
        previous_outputs = record["output_artifacts"]
    required_names = {"cleaned.csv", "field-mapping.json", "quality.json", "analysis-results.json", "report.md", "run.json", "state.json", "lineage.json", "reproduce.py", "result.json"}
    require(all((outdir/name).is_file() for name in required_names), "one or more required deliverables are absent")
    imported = pd.read_csv(outdir/"imported.csv", dtype=str)
    cleaned = pd.read_csv(outdir/"cleaned.csv", keep_default_na=False, na_filter=False).replace("", np.nan)
    require(len(imported) == quality["input_rows"] and len(cleaned) == quality["output_rows"], "quality/imported/cleaned row count mismatch")
    require(quality["input_sha256"] == sha(outdir/"imported.csv") and quality["cleaned_sha256"] == sha(outdir/"cleaned.csv"), "quality chain hash mismatch")
    expected_rows = len(imported)
    removed_total = 0
    for action in quality["actions"]:
        require(action["rows_before"] == expected_rows, action["id"]+": noncontiguous row ledger")
        removed = action["rows_excluded"]
        require(action["rows_after"] == expected_rows-removed, action["id"]+": row removal arithmetic")
        evidence = action["excluded_evidence"]
        if removed:
            require(evidence and evidence["rows"] == removed, action["id"]+": missing excluded-row evidence")
            path = outdir/evidence["path"]
            require(len(pd.read_csv(path)) == removed and sha(path) == evidence["sha256"], action["id"]+": exclusion evidence mismatch")
        else:
            require(evidence is None, action["id"]+": unexpected exclusion evidence")
        if action["details"]["action"] == "sentinel_to_missing":
            col = action["details"]["column"]
            require(action["missing_after"][col]-action["missing_before"][col] == action["details"]["newly_missing"], action["id"]+": sentinel missing ledger")
        if action["details"]["action"] == "convert_type":
            require(action["details"]["missing_preserved"], action["id"]+": missing conversion not explicit")
        expected_rows = action["rows_after"]; removed_total += removed
    require(expected_rows == len(cleaned) and len(imported)-len(cleaned) == removed_total, "final row/change accounting mismatch")
    require(quality["missing_total"] == int(cleaned.isna().sum().sum()), "missing total mismatch")
    require(quality["policy"]["missing"].find("never") >= 0, "missing policy not declared")
    cleaned_hash = sha(outdir/"cleaned.csv")
    verify_analysis(spec, outdir, cleaned_hash, cleaned, analysis)
    verify_plots(spec, outdir, cleaned_hash, cleaned)
    verify_report(outdir, analysis, cleaned_hash)
    lineage = load(outdir/"lineage.json")
    require(lineage["step_order"] == list(STEPS) and lineage["input_fingerprint"] == fingerprint and lineage["spec_sha256"] == spec_hash, "lineage identity/order mismatch")
    node_ids = {n["id"] for n in lineage["nodes"]}
    require(all({"from", "to"} <= set(e) and e["from"] in node_ids and e["to"] in node_ids for e in lineage["edges"]), "broken lineage edge")
    for step in STEPS:
        record = state["steps"][step]
        require("step:"+step in node_ids, "lineage missing step "+step)
        for artifact in record["output_artifacts"]:
            require("artifact:"+artifact["path"] in node_ids, "lineage missing artifact "+artifact["path"])
    reproduce = (outdir/"reproduce.py").read_text(encoding="utf-8")
    ast.parse(reproduce)
    require("--resume" not in reproduce, "reproduce.py must recompute rather than claim skip")
    require(str(result["case_id"]) == str(case.get("case_id", case.get("id", ""))), "result case_id mismatch")
    require(result["status"] == "success" and result.get("contract_complete") is True and not result.get("unresolved_contract_fields"), "official output contract incomplete")
    import harbor_case
    fields = harbor_case.contract_fields(case.get("output_contract"))
    require(result.get("output_contract_fields") == fields and all(result.get(f) is not None for f in fields), "dynamic official fields missing/null")
    for artifact in result["artifacts"]:
        path = outdir/artifact["path"]
        require(path.is_file() and path.name != "result.json", "bad result artifact link")
        require(path.stat().st_size == artifact["bytes"] and sha(path) == artifact["sha256"], "result artifact hash mismatch: "+artifact["path"])
    require(result.get("input_provenance", {}).get("case_sha256") == sha(case_path) and result["input_provenance"]["task_sha256"] == task_hash, "result input provenance mismatch")
    events = run["history"][-1]["events"]
    require(not (set(run["reused_steps"]) & set(run["executed_steps"])), "a skipped step was also claimed as executed")
    require(all(e["action"] in ("executed", "skipped_verified") for e in events), "invalid successful run event")
    return {"verified": True, "case_id": result["case_id"], "steps": len(STEPS), "descriptive_results": len(analysis["descriptive"]),
            "tests": len(analysis["tests"]), "figures": len(spec["plots"]), "bindings_checked": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--case", required=True)
    parser.add_argument("--task", required=True)
    args = parser.parse_args()
    try:
        summary = verify(args.outdir, args.case, args.task)
    except Exception as exc:
        print(f"VERIFY FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print("VERIFY PASS " + json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
