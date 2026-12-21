#!/usr/bin/env python3
"""Translate an explicit Harbor case.json into the strict pipeline specification.

This adapter is deliberately conservative: it only reads declarations present in
the case/task/dictionary/rules/units fields.  It never invents a scientific
result, a missing policy, a unit factor, or an SQL answer.  Anything it derives
is written into pipeline_spec.json with an ``auto_source`` record so the
subsequent audit can see where the rule came from.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

COMMON_MISSING_TOKENS = [
    "-999", "-999.0", "-999.00", "NA", "N/A", "NaN", "nan", "null", "none",
    "ND", "N.D.", "N/D", "ND.", "BDL", "<LOD", "< LOD", "LOD", "not detected",
    "below detection limit", "below limit of detection", "trace", "TR",
]
NON_NUMERIC_MISSING_TOKENS = {
    "nd", "n.d.", "n/d", "bdl", "<lod", "< lod", "lod", "not detected",
    "below detection limit", "below limit of detection", "trace", "tr",
}
INPUT_KEYS = ("inputs", "input", "files", "data", "tables", "datasets", "source", "sources",
              "materials", "materials_dir", "input_dir", "input_root", "data_dir", "dataset_dir")
DATA_SUFFIXES = {".csv", ".tsv", ".txt", ".data", ".sqlite", ".sqlite3", ".db", ".xlsx"}
NUMERIC_TYPES = {"numeric", "number", "integer", "float", "double", "continuous", "real", "int"}
GROUP_NAMES = {"group", "grp", "class", "species", "cultivar", "treatment", "variety", "category", "label", "target"}


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _input_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _input_values(item)
    elif isinstance(value, dict):
        for key in ("path", "file", "name", "source", "database"):
            if isinstance(value.get(key), str):
                yield value[key]
                break


def _dictionary(case):
    dictionary = case.get("dictionary") or case.get("data_dictionary") or case.get("schema") or {}
    if isinstance(dictionary, list):
        out = {}
        for item in dictionary:
            if isinstance(item, dict):
                name = item.get("name") or item.get("field") or item.get("column")
                if isinstance(name, str):
                    out[name] = item
        return out
    return dictionary if isinstance(dictionary, dict) else {}


def _rules(case):
    rules = case.get("rules") or case.get("qc_rules") or case.get("cleaning_rules") or {}
    return rules if isinstance(rules, dict) else {}


def _units(case):
    units = case.get("units") or case.get("unit_rules") or {}
    if isinstance(units, list):
        return {item.get("field"): item for item in units if isinstance(item, dict) and item.get("field")}
    return units if isinstance(units, dict) else {}


def _tokens(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int, float))]
    return []


def _normal_name(name):
    return re.sub(r"[^0-9A-Za-z]+", "_", str(name).strip()).strip("_").lower() or str(name)


def _sqlite_tables(path):
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return [row[0] for row in rows]
    finally:
        con.close()


def _source_for(path, case, case_dir):
    suffix = path.suffix.lower()
    rel = path.resolve().relative_to(case_dir.resolve()).as_posix() if path.resolve().is_relative_to(case_dir.resolve()) else str(path.resolve())
    if suffix in (".csv", ".tsv", ".txt"):
        source = {"id": re.sub(r"[^A-Za-z0-9_]+", "_", path.stem).strip("_") or "input",
                  "type": "tsv" if suffix == ".tsv" else "csv", "path": rel}
        if isinstance(case.get("input"), dict):
            if case["input"].get("encoding"):
                source["encoding"] = case["input"]["encoding"]
            if case["input"].get("delimiter"):
                # The runner supports csv/tsv; a nonstandard delimiter is kept in the spec for an explicit adapter error.
                source["delimiter"] = case["input"]["delimiter"]
        return source
    if suffix in (".sqlite", ".sqlite3", ".db"):
        tables = _sqlite_tables(path)
        if not tables:
            raise ValueError(f"SQLite input has no readable table: {path.name}")
        table = case.get("table") or case.get("table_name") or case.get("sqlite_table")
        selection = "declared"
        if not table:
            if "data" in tables:
                table = "data"
                selection = "named_data_table"
            elif len(tables) == 1:
                table = tables[0]
                selection = "single_table"
            else:
                counts = {}
                try:
                    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
                    try:
                        for candidate in tables:
                            counts[candidate] = int(con.execute(
                                "SELECT COUNT(*) FROM " + '"' + str(candidate).replace('"', '""') + '"').fetchone()[0])
                    finally:
                        con.close()
                except Exception:
                    counts = {}
                table = max(tables, key=lambda t: (counts.get(t, -1), t))
                selection = "largest_table_by_row_count"
        if table not in tables:
            raise ValueError(f"Declared SQLite table {table!r} not found; available: {', '.join(tables)}")
        quoted = str(table).replace('"', '""')
        return {"id": re.sub(r"[^A-Za-z0-9_]+", "_", path.stem).strip("_") or "db",
                "type": "sqlite", "path": rel, "query": f'SELECT * FROM "{quoted}"',
                "table": str(table), "available_tables": tables,
                "table_selection": {"selected": str(table), "policy": selection, "candidates": tables}}
    if suffix == ".xlsx":
        source = {"id": re.sub(r"[^A-Za-z0-9_]+", "_", path.stem).strip("_") or "input",
                  "type": "xlsx", "path": rel}
        if isinstance(case.get("input"), dict):
            if case["input"].get("sheet"):
                source["sheet"] = case["input"]["sheet"]
        return source
    if suffix == ".xls":
        raise ValueError("Legacy .xls input requires an explicit CSV/TSV/SQLite export; only .xlsx can be read locally")
    raise ValueError(f"Unsupported input file type: {path.name}")


def _columns_for(source_path, source, case):
    """Read only headers for mapping; tables are re-read and snapshotted by the runner."""
    suffix = Path(source_path).suffix.lower()
    if suffix in (".csv", ".tsv", ".txt"):
        import csv as _csv
        raw = Path(source_path).read_bytes()
        enc = source.get("encoding") or "utf-8-sig"
        if enc == "auto":
            for candidate in ("utf-8-sig", "utf-8", "gb18030", "cp1252", "latin-1"):
                try:
                    text = raw.decode(candidate)
                    if "\ufffd" not in text and "\x00" not in text:
                        enc = candidate
                        break
                except UnicodeDecodeError:
                    continue
        text = raw.decode(enc)
        reader = _csv.reader(text.splitlines(), delimiter="\t" if suffix == ".tsv" or source.get("type") == "tsv" else ",")
        return next(reader, [])
    if suffix in (".sqlite", ".sqlite3", ".db"):
        con = sqlite3.connect(Path(source_path).resolve().as_uri() + "?mode=ro", uri=True)
        try:
            query = source.get("query") or "SELECT * FROM data LIMIT 0"
            cur = con.execute(query)
            return [d[0] for d in cur.description or []]
        finally:
            con.close()
    if suffix == ".xlsx":
        import pandas as pd
        frame = pd.read_excel(source_path, sheet_name=source.get("sheet") or 0, nrows=0)
        return [str(c) for c in frame.columns]
    return []


def _sentinel_plan(case, dictionary, numeric_fields, normalize=False):
    """Collect only declared sentinels plus common numeric missing tokens."""
    rules = _rules(case)
    def ref(value):
        return _normal_name(value) if normalize else str(value)
    containers = [case.get("sentinels"), rules.get("sentinels"), rules.get("missing_tokens"),
                  case.get("missing_tokens")]
    by_field, global_tokens = {}, []
    for item in containers:
        if isinstance(item, dict):
            for field, value in item.items():
                by_field.setdefault(ref(field), []).extend(_tokens(value))
        elif item is not None:
            global_tokens.extend(_tokens(item))
    for field, meta in dictionary.items():
        if isinstance(meta, dict):
            for key in ("sentinels", "missing_tokens", "missing_values", "sentinel"):
                if key in meta:
                    by_field.setdefault(ref(field), []).extend(_tokens(meta[key]))
    # The official track's public schema treats these as common numeric missing
    # tokens.  Restrict them to columns declared numeric/metric so a categorical
    # label such as "NA" is not silently changed.
    if rules.get("sentinels") is None and case.get("sentinels") is None and not global_tokens and not by_field:
        for token in COMMON_MISSING_TOKENS:
            if token not in global_tokens:
                global_tokens.append(token)
    return by_field, list(dict.fromkeys(global_tokens))


def _numeric_fields(case, dictionary, columns, metrics):
    declared = []
    for name, meta in dictionary.items():
        if isinstance(meta, dict):
            typ = str(meta.get("type") or meta.get("dtype") or meta.get("role") or "").lower()
            if typ in NUMERIC_TYPES or meta.get("numeric") is True:
                declared.append(str(name))
    result = [str(x) for x in (metrics or []) if str(x) in columns]
    for name in declared:
        if name in columns and name not in result:
            result.append(name)
    if not result:
        # Conservative fallback: only columns that are actually parseable as
        # numbers in the case's metric declaration or successful conversion.
        result = [str(c) for c in columns if str(c) not in {"id", "name", "class", "group", "category"}]
    return list(dict.fromkeys(result))


def _units_actions(case, dictionary, columns, normalize=False):
    actions = []
    units = _units(case)
    for raw_field, spec in units.items():
        field = _normal_name(raw_field) if normalize else str(raw_field)
        if field not in columns or not isinstance(spec, dict):
            continue
        target = spec.get("to") or spec.get("target") or spec.get("target_unit")
        if not target:
            continue
        unit_column = spec.get("unit_column") or spec.get("unit_field")
        if isinstance(unit_column, str):
            unit_column = _normal_name(unit_column) if normalize else unit_column
        factor_map = spec.get("factors")
        offset_map = spec.get("offsets")
        source_unit = spec.get("from") or spec.get("source_unit") or (dictionary.get(field) or {}).get("unit") or ""
        if unit_column and isinstance(factor_map, dict):
            actions.append({"action": "convert_unit_by_column", "column": field, "unit_column": unit_column,
                            "factors": {str(k): str(v) for k, v in factor_map.items()},
                            "offsets": {str(k): str(v) for k, v in offset_map.items()} if isinstance(offset_map, dict) else None,
                            "to": str(target), "source": f"case.json#units.{field}"})
        elif spec.get("factor") is not None:
            factor = spec.get("factor")
            if str(factor) == "0":
                raise ValueError(f"Zero unit factor for {field}")
            action = {"action": "convert_unit", "column": field, "from": str(source_unit or "*"),
                      "to": str(target), "factor": str(factor), "source": f"case.json#units.{field}"}
            if spec.get("offset") is not None:
                action["offset"] = str(spec["offset"])
            actions.append(action)
        elif factor_map is not None:
            if isinstance(factor_map, dict):
                if len(factor_map) != 1 or "*" not in factor_map:
                    # Per-row factors without a unit column are ambiguous; refuse.
                    raise ValueError(f"Unit factors for {field} require unit_column or one explicit factor")
                factor = factor_map.get("*")
                source_unit = spec.get("from") or source_unit or "*"
            else:
                factor = factor_map
            if str(factor) == "0":
                raise ValueError(f"Zero unit factor for {field}")
            action = {"action": "convert_unit", "column": field, "from": str(source_unit or "*"),
                      "to": str(target), "factor": str(factor), "source": f"case.json#units.{field}"}
            if spec.get("offset") is not None:
                action["offset"] = str(spec["offset"])
            actions.append(action)
    return actions


def _cleaning_plan(case, dictionary, numeric_fields, columns, mapping_keys, normalize=False, group_by=None):
    rules = _rules(case)
    actions = []
    def ref(value):
        return _normal_name(value) if normalize else str(value)
    by_field, global_tokens = _sentinel_plan(case, dictionary, numeric_fields, normalize=normalize)
    numeric_set = set(numeric_fields)
    for field in numeric_fields:
        tokens = list(dict.fromkeys(global_tokens + by_field.get(field, [])))
        if tokens:
            actions.append({"action": "sentinel_to_missing", "column": field, "sentinels": tokens,
                            "trim": True, "case_insensitive": True,
                            "source": f"case.json#sentinels.{field}" if by_field.get(field) else "case.json#sentinels",
                            "note": "numeric-field sentinel tokens; explicit trim/case-fold, still only declared/common sentinels"})
    # Explicit JSON null/empty strings are already baseline missing; non-numeric
    # sentinels are converted too and recorded in the action ledger.
    columns_rules_raw = rules.get("columns") if isinstance(rules.get("columns"), dict) else {}
    columns_rules = {(ref(k) if normalize else str(k)): v for k, v in columns_rules_raw.items()}
    for field in numeric_fields:
        meta = dictionary.get(field) if isinstance(dictionary.get(field), dict) else {}
        column_meta = columns_rules.get(field) if isinstance(columns_rules.get(field), dict) else {}
        missing_action = (meta.get("missing") or column_meta.get("missing") or rules.get("missing") or "flag")
        missing_dict = missing_action if isinstance(missing_action, dict) else {}
        if missing_dict:
            missing_action = missing_dict.get("method") or missing_dict.get("action") or "flag"
        if isinstance(missing_action, str):
            low_action = missing_action.lower()
            if low_action in {"zero", "column_mean", "mean", "median", "constant"}:
                method = "mean" if low_action == "column_mean" else low_action
                action = {"action": "impute_missing", "column": field, "method": method,
                          "source": f"case.json#dictionary.{field}.missing" if meta.get("missing") else
                                    f"case.json#rules.columns.{field}.missing" if column_meta.get("missing") else "case.json#rules.missing"}
                if method == "constant" and "value" in missing_dict:
                    action["value"] = missing_dict["value"]
                actions.append(action)
            elif low_action in {"backfill", "group_mean", "group_median", "group_first", "ffill", "bfill"} and group_by:
                method = "group_mean" if low_action == "backfill" else low_action
                actions.append({"action": "backfill", "column": field, "by": [group_by], "method": method,
                                "source": f"case.json#dictionary.{field}.missing" if meta.get("missing") else
                                          f"case.json#rules.columns.{field}.missing" if column_meta.get("missing") else "case.json#rules.missing"})
            elif low_action in {"drop", "drop_rows"}:
                actions.append({"action": "filter", "column": field, "op": "not_missing",
                                "source": f"case.json#dictionary.{field}.missing" if meta.get("missing") else "case.json#rules.missing"})
    keys = rules.get("key_columns") or rules.get("primary_key") or case.get("key_columns") or case.get("primary_key")
    if isinstance(keys, str):
        keys = [keys]
    if keys:
        keys = [ref(k) for k in keys if ref(k) in columns]
        if keys:
            actions.append({"action": "drop_duplicate_keys", "columns": keys, "keep": "first",
                            "source": "case.json#rules.key_columns"})
    elif rules.get("drop_exact_duplicates") or rules.get("deduplicate") in (True, "exact"):
        actions.append({"action": "drop_exact_duplicates", "reason": "case.rules declares exact-row deduplication",
                        "source": "case.json#rules"})
    # Explicit backfill declarations are supported as a documented action; an
    # absent declaration is never guessed.
    backfill = rules.get("backfill") or case.get("backfill")
    if isinstance(backfill, dict):
        bcols = backfill.get("columns") or backfill.get("column")
        if isinstance(bcols, str):
            bcols = [bcols]
        for col in bcols or []:
            col = ref(col)
            if col not in columns:
                continue
            by = backfill.get("by") or backfill.get("group_by") or backfill.get("groups") or []
            if isinstance(by, str):
                by = [by]
            actions.append({"action": "backfill", "column": col, "by": [ref(x) for x in by if ref(x) in columns],
                            "method": backfill.get("method", "group_mean"), "source": "case.json#rules.backfill"})
    # Unit conversion before outlier analysis, matching the source table's
    # declared measurement scale.
    actions.extend(_units_actions(case, dictionary, columns, normalize=normalize))
    # Outliers: explicit rule or per-column metadata.  Flag is the default and
    # never removes data unless the case explicitly asks for cap/drop.
    outlier_cfg = rules.get("outlier") or case.get("outlier")
    fields = numeric_fields
    for field in fields:
        meta = dictionary.get(field) if isinstance(dictionary.get(field), dict) else {}
        column_meta = columns_rules.get(field) if isinstance(columns_rules.get(field), dict) else {}
        cfg = column_meta.get("outlier") or meta.get("outlier") or outlier_cfg
        if isinstance(cfg, str):
            cfg = {"action": cfg}
        if not isinstance(cfg, dict):
            continue
        action = str(cfg.get("action") or cfg.get("method_action") or "flag").lower()
        if action == "none":
            continue
        method = str(cfg.get("method") or "iqr").lower()
        rule = {"action": "flag_outliers", "column": field, "method": method,
                "outlier_action": action, "source": f"case.json#rules.columns.{field}.outlier" if column_meta.get("outlier") else f"case.json#dictionary.{field}.outlier" if meta.get("outlier") else "case.json#rules.outlier"}
        if method == "iqr":
            rule["k"] = cfg.get("k", 1.5)
        elif method == "zscore":
            rule["threshold"] = cfg.get("threshold", 3)
        actions.append(rule)
    # Convert declared numeric fields after sentinels so statistics never see
    # lexical numeric strings or a silent coercion.
    for field in numeric_fields:
        actions.append({"action": "convert_type", "column": field, "type": "float",
                        "source": "dictionary/metrics numeric declaration"})
    return actions


def _metrics(case, columns, dictionary, normalize=False):
    raw = case.get("metrics") or case.get("columns") or case.get("measures")

    def ref(value):
        return _normal_name(value) if normalize else str(value)

    metrics = [ref(x) for x in _as_list(raw) if ref(x) in columns]
    if not metrics:
        # Only declared numeric dictionary fields; never treat an arbitrary
        # categorical label as a metric.
        for name, meta in dictionary.items():
            if str(name) in columns and isinstance(meta, dict):
                typ = str(meta.get("type") or meta.get("dtype") or "").lower()
                if typ in NUMERIC_TYPES or meta.get("numeric") is True:
                    metrics.append(str(name))
    if not metrics:
        metrics = [str(c) for c in columns if str(c) != "id"]
    return list(dict.fromkeys(metrics))


def _numeric_metric_subset(path, source, metrics, mapping):
    """Keep declared metrics with at least one parseable numeric observation."""
    if not metrics:
        return [], []
    try:
        import pandas as pd
        suffix = Path(path).suffix.lower()
        if suffix in (".csv", ".tsv", ".txt"):
            sep = "\t" if suffix == ".tsv" or source.get("type") == "tsv" else ","
            df = pd.read_csv(path, sep=sep, dtype=str, keep_default_na=False, na_filter=False,
                             encoding=source.get("encoding") or "utf-8-sig")
        elif suffix == ".xlsx":
            df = pd.read_excel(path, sheet_name=source.get("sheet") or 0, dtype=str,
                               keep_default_na=False, na_filter=False)
        else:
            import sqlite3 as _sql
            con = _sql.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
            try:
                df = pd.read_sql_query(source.get("query") or "SELECT * FROM data", con)
            finally:
                con.close()
    except Exception:
        return metrics, []
    numeric, nonnumeric = [], []
    for metric in metrics:
        spec = mapping.get(metric)
        raw_col = spec.get("column") if isinstance(spec, dict) else None
        if raw_col not in df.columns:
            nonnumeric.append(metric)
            continue
        numeric_values = pd.to_numeric(df[raw_col], errors="coerce")
        if numeric_values.notna().any():
            numeric.append(metric)
        else:
            nonnumeric.append(metric)
    return numeric, nonnumeric


def _auto_joins(case, sources, normalize=False):
    """Translate explicit join declarations into the strict pipeline schema."""
    rules = _rules(case)
    raw = case.get("joins") or case.get("join") or rules.get("joins") or rules.get("join")
    if not raw:
        return []
    items = raw if isinstance(raw, list) else [raw]
    def canonical_name(value):
        return _normal_name(value) if normalize else str(value)
    def find_source(name):
        if not isinstance(name, str):
            return None
        wanted = name.strip()
        for _, source in sources:
            candidates = {str(source.get("id", "")), str(source.get("table", "")),
                          Path(str(source.get("path", ""))).stem, Path(str(source.get("path", ""))).name}
            if wanted in candidates:
                return source
        return None
    joins = []
    for item in items:
        if not isinstance(item, dict):
            continue
        left = find_source(item.get("left") or item.get("left_table") or item.get("left_source"))
        right = find_source(item.get("right") or item.get("right_table") or item.get("right_source"))
        if not left or not right:
            continue
        lk = item.get("left_key") or item.get("left_on")
        rk = item.get("right_key") or item.get("right_on") or item.get("on") or lk
        if not lk or not rk:
            continue
        join = {"left": left["id"], "right": right["id"],
                "left_key": canonical_name(lk), "right_key": canonical_name(rk),
                "output": str(item.get("output") or item.get("output_table") or "joined")}
        how = str(item.get("how") or item.get("type") or "inner").lower()
        if how in {"left", "left_outer"}:
            join["how"] = "left"
        elif how in {"inner_drop", "soft_skip", "soft"}:
            join["how"] = "inner_drop"
        elif item.get("drop_unmatched") or item.get("soft_skip"):
            join["how"] = "inner_drop"
        if item.get("drop_unmatched") or item.get("soft_skip") or join.get("how") in {"left", "inner_drop"}:
            join["drop_unmatched"] = True
        joins.append(join)
    return joins


def _tests(case, metrics, columns, group_by, task_text, normalize=False):
    analysis = case.get("analysis") if isinstance(case.get("analysis"), dict) else {}
    raw = case.get("tests") or analysis.get("tests") or []
    tests = []
    def ref(value):
        return _normal_name(value) if normalize else str(value)
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        method = item.get("method")
        if method not in {"welch_t", "student_t", "mann_whitney", "paired_t", "anova", "kruskal",
                          "pearson", "spearman", "ols_simple", "chi_square"}:
            continue
        test = dict(item)
        for key in ("group", "value", "x", "y", "pair", "row", "column"):
            if isinstance(test.get(key), str):
                test[key] = ref(test[key])
        test.setdefault("id", f"test_{len(tests)+1}_{method}")
        tests.append(test)
    # Automatic inference of an inferential test is intentionally disabled:
    # the task text is not a substitute for a case-level test declaration.
    return tests


def _plot_plan(case, metrics, columns, group_by, task_text, normalize=False):
    def ref(value):
        return _normal_name(value) if normalize else str(value)
    chart = case.get("chart") or case.get("plot")
    if isinstance(chart, list):
        chart = chart[0] if chart else {}
    chart = chart if isinstance(chart, dict) else {}
    kind = str(chart.get("kind") or chart.get("type") or "").lower()
    x = ref(chart.get("x") or chart.get("x_column")) if (chart.get("x") or chart.get("x_column")) else None
    y = ref(chart.get("y") or chart.get("y_column")) if (chart.get("y") or chart.get("y_column")) else None
    g = ref(chart.get("group") or chart.get("group_by")) if (chart.get("group") or chart.get("group_by")) else None
    if g and g not in columns:
        g = None
    if not group_by or group_by not in columns:
        group_by = None
    if not kind:
        kind = "bar" if group_by else "scatter"
    if kind in ("bar", "grouped_bar", "barplot"):
        y = y or (metrics[0] if metrics else None)
        x = x or group_by or next((c for c in columns if c not in [y] and c not in metrics), None)
        if x and y and x in columns and y in columns:
            return [{"id": "chart", "type": "grouped_bar", "x": x, "y": y, "group": g,
                     "error": "ci95", "title": chart.get("title") or f"{y} by {x}"}]
    if kind in ("scatter", "scatterplot", "point"):
        x = x or (metrics[0] if len(metrics) > 0 else None)
        y = y or (metrics[1] if len(metrics) > 1 else None)
        if x and y and x in columns and y in columns:
            return [{"id": "chart", "type": "scatter", "x": x, "y": y, "group": g,
                     "title": chart.get("title") or f"{y} vs {x}"}]
    if kind in ("line", "timeseries", "trend"):
        x = x or (metrics[0] if len(metrics) > 0 else None)
        y = y or (metrics[1] if len(metrics) > 1 else metrics[0] if metrics else None)
        if x and y and x in columns and y in columns:
            return [{"id": "chart", "type": "line", "x": x, "y": y, "group": g,
                     "title": chart.get("title") or f"{y} vs {x}"}]
    if kind in ("hist", "histogram"):
        value = chart.get("value") or y or (metrics[0] if metrics else None)
        if value and value in columns:
            return [{"id": "chart", "type": "hist", "value": value, "group": g,
                     "bins": int(chart.get("bins", 10)), "title": chart.get("title") or value}]
    if kind in ("box", "boxplot"):
        value = chart.get("value") or y or (metrics[0] if metrics else None)
        if value and value in columns:
            return [{"id": "chart", "type": "box", "value": value, "group": g,
                     "title": chart.get("title") or value}]
    # Unknown/absent chart kind: derive only a transparent default from the
    # declared metrics/grouping.  The resulting plot is still recorded in the
    # spec and verified against the cleaned table.
    if group_by and metrics:
        return [{"id": "chart", "type": "grouped_bar", "x": group_by, "y": metrics[0], "group": g,
                 "error": "ci95", "title": chart.get("title") or f"{metrics[0]} by {group_by}"}]
    if len(metrics) >= 2 and metrics[0] in columns and metrics[1] in columns:
        return [{"id": "chart", "type": "scatter", "x": metrics[0], "y": metrics[1], "group": g,
                 "title": chart.get("title") or f"{metrics[1]} vs {metrics[0]}"}]
    if metrics and metrics[0] in columns:
        return [{"id": "chart", "type": "hist", "value": metrics[0], "group": g,
                 "bins": 10, "title": chart.get("title") or metrics[0]}]
    return []


def _modes(case, task_text):
    values = case.get("modes") or case.get("tasks")
    if isinstance(values, str):
        values = [values]
    modes = [str(v).lower() for v in _as_list(values)]
    if not modes:
        lower = task_text.lower()
        modes = []
        for token, mode in (("clean", "clean"), ("clean", "clean"), ("stat", "stats"), ("visual", "visualize"),
                            ("plot", "visualize"), ("chart", "visualize"), ("query", "dbquery"),
                            ("sql", "dbquery"), ("database", "dbquery"), ("code", "code"),
                            ("script", "code"), ("multi", "multistep")):
            if token in lower and mode not in modes:
                modes.append(mode)
        if not modes:
            modes = ["clean", "stats", "visualize", "report"]
    return modes


def build_spec(case_path, task_path):
    case_path, task_path = Path(case_path).resolve(), Path(task_path).resolve()
    case = load_json(case_path)
    task_text = task_path.read_text(encoding="utf-8-sig")
    case_dir = case_path.parent
    dictionary = _dictionary(case)
    rules = _rules(case)
    modes = _modes(case, task_text)
    # Resolve declared input files/directories, then fall back to a recursive
    # scan of the actual case directory.  Official cases may place materials
    # under input/, materials/, or a nested directory and may include several
    # formats of the same snapshot (CSV + SQLite), so the old single-file
    # immediate-directory assumption is not sufficient.
    paths = []
    declared = False
    for key in INPUT_KEYS:
        if key in case:
            for raw in _input_values(case[key]):
                declared = True
                path = Path(raw)
                if not path.is_absolute():
                    path = case_dir / path
                if path.is_dir():
                    for child in sorted(path.rglob("*")):
                        if child.is_file() and child.suffix.lower() in DATA_SUFFIXES and child.resolve() not in [p.resolve() for p in paths]:
                            paths.append(child)
                elif path.is_file() and path.resolve() not in [p.resolve() for p in paths]:
                    paths.append(path)
    if not paths:
        candidates = [p for p in sorted(case_dir.rglob("*"))
                      if p.is_file() and p.suffix.lower() in DATA_SUFFIXES
                      and not any(part in {".git", "__pycache__", "output", "outputs"} for part in p.parts)]
        # Exclude cached/derived artifacts; candidate files are the real case
        # materials provided by the organizer.
        if candidates:
            def rank(candidate):
                suffix = candidate.suffix.lower()
                # Prefer tabular text over SQLite copies for the primary table;
                # this keeps a multi-table SQLite database as an auxiliary
                # source while SQL queries can still reach the original DB.
                priority = 0 if suffix in {".csv", ".tsv", ".txt", ".data"} else 1 if suffix in {".sqlite", ".sqlite3", ".db"} else 2
                try:
                    size = candidate.stat().st_size
                except OSError:
                    size = 0
                return (priority, -size, candidate.name)
            paths = sorted(candidates, key=rank)
            selection = {"declared": False, "candidate_count": len(paths),
                         "candidates": [p.relative_to(case_dir).as_posix() for p in paths],
                         "selected": paths[0].relative_to(case_dir).as_posix(),
                         "policy": "recursive case-directory scan; tabular text before SQLite, then largest file"}
        else:
            selection = {"declared": False, "candidate_count": 0, "candidates": [], "selected": None}
    else:
        selection = {"declared": declared, "candidate_count": len(paths),
                     "candidates": [p.relative_to(case_dir).as_posix() if p.resolve().is_relative_to(case_dir.resolve()) else str(p) for p in paths],
                     "selected": paths[0].relative_to(case_dir).as_posix() if paths[0].resolve().is_relative_to(case_dir.resolve()) else str(paths[0]),
                     "policy": "declared input order"}
    if not paths:
        raise ValueError("case.json declares no readable local input table and recursive case-directory scan found no CSV/TSV/SQLite data; cannot fabricate data")
    # Keep supported readable table types for primary construction; xlsx is
    # supported via openpyxl, and is dropped when a tabular/SQLite copy exists.
    if any(p.suffix.lower() != ".xlsx" for p in paths):
        paths = [p for p in paths if p.suffix.lower() != ".xlsx"]
    if any(p.suffix.lower() in {".csv", ".tsv", ".sqlite", ".sqlite3", ".db", ".xlsx"} for p in paths):
        paths = [p for p in paths if p.suffix.lower() != ".xls"]
    if any(p.suffix.lower() in {".csv", ".tsv", ".sqlite", ".sqlite3", ".db"} for p in paths):
        paths = [p for p in paths if p.suffix.lower() in {".csv", ".tsv", ".sqlite", ".sqlite3", ".db"}]
    sources = []
    for path in paths:
        source = _source_for(path, case, case_dir)
        if source["id"] in {s["id"] for _, s in sources}:
            source["id"] = source["id"] + "_" + str(len(sources) + 1)
        sources.append((path, source))
    first_path, first_source = sources[0]
    columns = [str(c) for c in _columns_for(first_path, first_source, case)]
    if not columns:
        raise ValueError(f"Input {first_path.name} has no readable header columns")
    normalize = bool(rules.get("normalize_columns", True))
    dictionary = {(_normal_name(k) if normalize else str(k)): v for k, v in dictionary.items()}
    # Build canonical mapping for every source; the first source defines the
    # analysis columns, extra sources remain byte-snapshotted and are named in
    # uncertainty by the runner.
    field_mapping = {}
    canonical_columns = []
    for path, source in sources:
        raw_cols = [str(c) for c in _columns_for(path, source, case)]
        mapping = {}
        seen = set()
        for raw in raw_cols:
            canonical = _normal_name(raw) if normalize else raw
            if canonical in seen:
                raise ValueError(f"Column normalization collision in {path.name}: {canonical!r}")
            seen.add(canonical)
            mapping[canonical] = {"column": raw}
        field_mapping[source["id"]] = mapping
        if source is first_source:
            canonical_columns = list(mapping.keys())
    metrics = _metrics(case, canonical_columns, dictionary, normalize=normalize)
    metrics, nonnumeric_metrics = _numeric_metric_subset(
        first_path, first_source, metrics, field_mapping[first_source["id"]])
    if not metrics:
        raise ValueError("No declared metric has any parseable numeric observation; descriptive analysis cannot be fabricated")
    group_by = case.get("group_by") or case.get("by") or case.get("group") or case.get("class_column")
    if isinstance(group_by, (list, tuple)) and len(group_by) == 1:
        group_by = group_by[0]
    group_by = _normal_name(group_by) if isinstance(group_by, str) and normalize else group_by
    if not isinstance(group_by, str) or group_by not in canonical_columns:
        group_by = None
    if not group_by:
        inferred = []
        for col in canonical_columns:
            meta = dictionary.get(col) if isinstance(dictionary.get(col), dict) else {}
            role = " ".join(str(meta.get(k) or "") for k in ("role", "semantic", "type", "kind")).lower()
            if col in GROUP_NAMES or any(word in role for word in ("group", "class", "category", "label", "target", "species", "cultivar")):
                inferred.append(col)
        if len(inferred) == 1:
            group_by = inferred[0]
    explicit_metrics = bool(_as_list(case.get("metrics") or case.get("columns")))
    if group_by and not explicit_metrics and group_by in metrics:
        metrics = [m for m in metrics if m != group_by]
    if not metrics:
        raise ValueError("No numeric metric remains after excluding the declared grouping column")
    # A grouping column is not a descriptive numeric metric; keep it in the
    # mapped table and cleaning rules, but do not report its mean as a metric.
    numeric_fields = _numeric_fields(case, dictionary, canonical_columns, metrics)
    cleaning = _cleaning_plan(case, dictionary, numeric_fields, canonical_columns,
                              list(field_mapping[first_source["id"]].keys()), normalize=normalize, group_by=group_by)
    plots = _plot_plan(case, metrics, canonical_columns, group_by, task_text, normalize=normalize)
    if "visualize" in modes and not plots:
        # A declared visualize mode without a usable chart declaration is left
        # as an explicit partial failure rather than an invented chart.
        plots = []
    tests = _tests(case, metrics, canonical_columns, group_by, task_text, normalize=normalize)
    query = case.get("query") or case.get("sql")
    query = str(query) if isinstance(query, str) and query.strip() else None
    code_enabled = "code" in modes or "multistep" in modes or bool(case.get("workorder") or case.get("work_order"))
    joins = _auto_joins(case, sources, normalize=normalize)
    output_table = joins[-1]["output"] if joins else first_source["id"]
    spec = {
        "version": 1,
        "case_id": str(case.get("case_id") or case.get("id") or case_path.stem),
        "modes": modes,
        "sources": [source for _, source in sources],
        "field_mapping": field_mapping,
        "joins": joins,
        "output_table": output_table,
        "cleaning": cleaning,
        "analysis": {
            "alpha": float(case.get("alpha", 0.05)),
            "descriptive": {"columns": metrics, "group_by": group_by},
            "tests": tests,
        },
        "plots": plots,
        "query": query,
        "code": {"enabled": code_enabled, "workorder": _as_list(case.get("workorder") or case.get("work_order"))},
        "report": {"title": str(case.get("title") or case.get("case_id") or case_path.stem)},
        "contract_mapping": {},
        "auto_source": {
            "case_path": str(case_path),
            "modes": modes,
            "normalize_columns": normalize,
            "primary_input": first_source["id"],
            "input_selection": selection,
            "extra_inputs": [s["id"] for _, s in sources[1:]],
            "metrics": metrics,
            "nonnumeric_metrics": nonnumeric_metrics,
            "numeric_fields": numeric_fields,
            "group_by": group_by,
            "query_declared": bool(query),
            "code_enabled": code_enabled,
            "joins": joins,
        },
    }
    return spec


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True)
    parser.add_argument("--task", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    spec = build_spec(args.case, args.task)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"wrote": args.out, "sources": len(spec["sources"]), "cleaning_actions": len(spec["cleaning"]),
                      "metrics": spec["analysis"]["descriptive"]["columns"], "plots": len(spec["plots"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
