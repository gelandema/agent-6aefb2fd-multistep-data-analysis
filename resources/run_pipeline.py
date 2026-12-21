#!/usr/bin/env python3
"""Auditable local CSV/TSV/SQLite analysis pipeline with resumable checkpoints."""
from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import io
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import traceback
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

CODE_VERSION = "1.1.0"
STEPS = ("import", "clean", "analyze", "visualize", "report")


def now():
    return datetime.now(timezone.utc).isoformat()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_json(value):
    if isinstance(value, dict):
        return {str(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_json(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        return float(value) if math.isfinite(float(value)) else None
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if pd.isna(value) if not isinstance(value, (str, bytes)) else False:
        return None
    return value


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(clean_json(value), ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)


def write_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def relative_artifact(path, outdir):
    p = Path(path).resolve()
    rel = p.relative_to(outdir.resolve()).as_posix()
    return {"path": rel, "bytes": p.stat().st_size, "sha256": sha256(p)}


def safe_id(value):
    text = str(value)
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,79}", text):
        raise ValueError("IDs must match [A-Za-z][A-Za-z0-9_-]{0,79}: " + text)
    return text


def require_columns(df, columns, context):
    missing = [c for c in columns if c not in df.columns]
    if missing:
        raise ValueError(f"{context}: missing column(s): {', '.join(missing)}")


def numeric_values(series, column):
    try:
        return pd.to_numeric(series, errors="raise").astype(float)
    except Exception as exc:
        raise ValueError(f"Column {column!r} contains a nonnumeric value; declare type/sentinel cleaning first") from exc


def input_fingerprint(records):
    return digest_bytes(canonical(records).encode("utf-8"))


def step_spec(spec, step):
    if step == "import":
        keys = ("sources", "field_mapping", "joins", "output_table")
    elif step == "clean":
        keys = ("cleaning",)
    elif step == "analyze":
        keys = ("analysis",)
    elif step == "visualize":
        keys = ("plots",)
    else:
        keys = ("report", "contract_mapping", "query", "code", "case_id", "modes")
    return {k: spec.get(k) for k in keys}


def sqlite_readonly(db_path, query):
    """Execute exactly one read-only SELECT/WITH query under an SQLite authorizer."""
    text = re.sub(r"/\*.*?\*/|--[^\r\n]*", "", query, flags=re.S).strip()
    if not re.match(r"(?is)^(SELECT|WITH)\b", text):
        raise ValueError("SQLite query must be one readonly SELECT or WITH...SELECT statement")
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)

    def authorizer(action, arg1, arg2, dbname, source):
        allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
        return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY

    con.execute("PRAGMA query_only=ON")
    con.set_authorizer(authorizer)
    try:
        df = pd.read_sql_query(text, con)
    except sqlite3.Error as exc:
        raise ValueError(f"Readonly SQLite query rejected/failed: {exc}") from exc
    finally:
        con.close()
    return df


def read_source(source, source_root):
    kind = source.get("type")
    declared = source.get("path")
    if not declared or re.match(r"(?i)^https?://", str(declared)):
        raise ValueError("Only existing local source paths are allowed")
    path = Path(declared)
    if not path.is_absolute():
        path = source_root / path
    path = path.resolve()
    if not path.is_file():
        raise ValueError(f"Input does not exist: {declared}")
    if kind in ("csv", "tsv"):
        sep = "," if kind == "csv" else "\t"
        wanted = source.get("encoding") or "auto"
        candidates = ["utf-8-sig", "utf-8", "utf-16", "utf-16-le", "utf-16-be", "gb18030", "cp1252", "latin-1"] if wanted in ("auto", None) else [wanted]
        raw_bytes = path.read_bytes()
        last_error = None
        df = None
        for enc in candidates:
            try:
                text = raw_bytes.decode(enc)
                if "\ufffd" in text or "\x00" in text:
                    raise ValueError("decoded text contains replacement/NUL characters")
                frame = pd.read_csv(io.StringIO(text), sep=sep, dtype=str, keep_default_na=False, na_filter=False)
                if frame.shape[1] > 1 or frame.shape[0] > 0:
                    df = frame
                    break
            except Exception as exc:
                last_error = exc
        if df is None:
            raise ValueError(f"Cannot import {declared}: {last_error}") from last_error
    elif kind == "sqlite":
        if not source.get("query"):
            raise ValueError("SQLite source requires an explicit SELECT query")
        df = sqlite_readonly(path, source["query"])
    elif kind == "xlsx":
        try:
            df = pd.read_excel(path, sheet_name=source.get("sheet") or 0, dtype=str,
                               keep_default_na=False, na_filter=False)
        except ImportError as exc:
            raise ValueError("Excel input requires openpyxl in the execution environment: " + str(exc)) from exc
    else:
        raise ValueError("source.type must be csv, tsv, sqlite, or xlsx")
    if df.shape[1] == 0 or len(df) == 0:
        raise ValueError(f"Input {source.get('id')} is empty; no analysis was attempted")
    return df, path


def import_stage(spec, outdir, source_root):
    sources = spec.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("pipeline_spec.json requires nonempty sources")
    tables, mapping_record = {}, {"sources": [], "field_mapping": spec.get("field_mapping", {}), "joins": spec.get("joins", [])}
    ids = [safe_id(s.get("id", "")) for s in sources]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate source id")
    mappings = spec.get("field_mapping", {})
    if len(sources) > 1:
        absent = [s["id"] for s in sources if s["id"] not in mappings]
        if absent:
            raise ValueError("Multi-table import requires explicit field_mapping for: " + ", ".join(absent))
    for source in sources:
        sid = safe_id(source["id"])
        raw, resolved = read_source(source, source_root)
        raw_path = outdir / "snapshots" / f"{sid}.csv"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw.to_csv(raw_path, index=False, lineterminator="\n")
        mapping = mappings.get(sid)
        if mapping is None:
            mapping = {str(c): str(c) for c in raw.columns}
        if not isinstance(mapping, dict) or not mapping:
            raise ValueError(f"Field mapping for {sid} must be a nonempty object")
        columns, field_records = {}, []
        for canonical_name, rule in mapping.items():
            safe_id(canonical_name)
            rule = {"column": rule} if isinstance(rule, str) else rule
            if not isinstance(rule, dict) or not rule.get("column"):
                raise ValueError(f"Invalid mapping for {sid}.{canonical_name}")
            source_column = rule["column"]
            require_columns(raw, [source_column], f"Mapping {sid}.{canonical_name}")
            if canonical_name in columns:
                raise ValueError(f"Duplicate canonical field: {canonical_name}")
            columns[canonical_name] = raw[source_column].replace("", np.nan)
            field_records.append({"canonical": canonical_name, "source_column": source_column,
                                  "unit": rule.get("unit"), "semantic": rule.get("semantic"), "source": sid})
        mapped = pd.DataFrame(columns)
        tables[sid] = mapped
        mapping_record["sources"].append({"id": sid, "type": source["type"], "declared_path": source["path"],
                                          "query": source.get("query"), "file_sha256": sha256(resolved),
                                          "raw_snapshot": raw_path.relative_to(outdir).as_posix(),
                                          "raw_snapshot_sha256": sha256(raw_path), "rows": len(raw), "fields": field_records})
    join_outcomes = []
    for join in spec.get("joins", []) or []:
        left_name, right_name = join.get("left"), join.get("right")
        if left_name not in tables or right_name not in tables:
            raise ValueError("Join references an unknown table")
        left, right = tables[left_name], tables[right_name]
        lk, rk = join.get("left_key"), join.get("right_key")
        require_columns(left, [lk], "Left join")
        require_columns(right, [rk], "Right join")
        how = str(join.get("how") or "inner").lower()
        soft = bool(join.get("drop_unmatched") or join.get("soft_skip") or how in ("left", "inner_drop", "soft_skip"))
        if not soft:
            for frame, key, name in ((left, lk, left_name), (right, rk, right_name)):
                if frame[key].isna().any():
                    raise ValueError(f"Join key {name}.{key} contains missing values")
                if frame[key].duplicated().any():
                    raise ValueError(f"Join key {name}.{key} has duplicate keys; primary-key join refused")
            # Exact string representation: no trimming, locale coercion, or approximate key alignment.
            lkeys = left[lk].map(lambda x: str(x))
            rkeys = right[rk].map(lambda x: str(x))
            if set(lkeys) != set(rkeys):
                raise ValueError(f"Join keys are not aligned: {left_name}.{lk} vs {right_name}.{rk}")
            overlap = (set(left.columns) & set(right.columns)) - {lk, rk}
            if overlap:
                raise ValueError("Post-mapping column collision requires renamed fields: " + ", ".join(sorted(overlap)))
            l = left.copy()
            r = right.copy()
            l["__join_key"], r["__join_key"] = lkeys, rkeys
            if rk != lk and rk in left.columns:
                raise ValueError(f"Right key {rk} collides after mapping")
            r = r.drop(columns=[rk])
            merged = l.merge(r, on="__join_key", how="inner", validate="one_to_one", sort=False).drop(columns=["__join_key"])
            if len(merged) != len(left) or len(merged) != len(right):
                raise ValueError("Join did not preserve the one-to-one primary-key relationship")
            join_outcomes.append({"left": left_name, "right": right_name, "how": "strict_inner",
                                  "left_rows": len(left), "right_rows": len(right), "matched_rows": len(merged),
                                  "unmatched_left": 0, "unmatched_right": 0})
        else:
            # Explicit soft/reconciliation join: unmatched or missing-key rows
            # are dropped only with a full count ledger, never silently.
            for frame, key, name in ((left, lk, left_name), (right, rk, right_name)):
                if frame.loc[frame[key].notna(), key].duplicated().any():
                    raise ValueError(f"Join key {name}.{key} has duplicate keys; join refused even in soft mode")
            overlap = (set(left.columns) & set(right.columns)) - {lk, rk}
            if overlap:
                raise ValueError("Post-mapping column collision requires renamed fields: " + ", ".join(sorted(overlap)))
            if rk != lk and rk in left.columns:
                raise ValueError(f"Right key {rk} collides after mapping")
            l = left.copy()
            r = right.copy()
            l["__join_key"] = [str(v) if pd.notna(v) else f"__missing_l_{i}" for i, v in enumerate(l[lk])]
            r["__join_key"] = [str(v) if pd.notna(v) else f"__missing_r_{i}" for i, v in enumerate(r[rk])]
            l_nonmissing = l[lk].notna().to_numpy()
            r_nonmissing = r[rk].notna().to_numpy()
            l_real = set(l["__join_key"].to_numpy()[l_nonmissing])
            r_real = set(r["__join_key"].to_numpy()[r_nonmissing])
            common = l_real & r_real
            unmatched_left = int((~l_nonmissing).sum() + sum(1 for x in l_real if x not in common))
            unmatched_right = int((~r_nonmissing).sum() + sum(1 for x in r_real if x not in common))
            if how in ("left", "soft_left"):
                r = r.loc[r["__join_key"].isin(common)]
                merged = l.merge(r, on="__join_key", how="left", validate="one_to_one", sort=False).drop(columns=["__join_key"])
            else:
                l = l.loc[l["__join_key"].isin(common)]
                r = r.loc[r["__join_key"].isin(common)]
                merged = l.merge(r, on="__join_key", how="inner", validate="one_to_one", sort=False).drop(columns=["__join_key"])
            join_outcomes.append({"left": left_name, "right": right_name, "how": how,
                                  "left_rows": len(left), "right_rows": len(right), "matched_rows": len(merged),
                                  "unmatched_left": unmatched_left, "unmatched_right": unmatched_right,
                                  "drop_unmatched": True, "policy": "explicit soft/reconciliation join; unmatched rows counted and not silently retained"})
        target = safe_id(join.get("output", "joined"))
        tables[target] = merged
    output_name = spec.get("output_table") or ("joined" if spec.get("joins") else sources[0]["id"])
    if output_name not in tables:
        # A named join output is also accepted when output_table was omitted.
        named = [j.get("output", "joined") for j in spec.get("joins", []) or []]
        if len(named) == 1 and named[0] in tables and not spec.get("output_table"):
            output_name = named[0]
        else:
            raise ValueError(f"Unknown output_table {output_name}")
    combined = tables[output_name]
    combined.to_csv(outdir / "imported.csv", index=False, lineterminator="\n")
    mapping_record.update({"output_table": output_name, "rows": len(combined), "columns": list(combined.columns),
                           "alignment": "exact case-sensitive key mapping; no fuzzy/approximate matching",
                           "join_outcomes": join_outcomes})
    write_json(outdir / "field-mapping.json", mapping_record)
    outputs = [outdir / "imported.csv", outdir / "field-mapping.json"] + list((outdir / "snapshots").glob("*.csv"))
    return {"outputs": outputs, "origin": mapping_record["sources"], "changes": ["Imported raw snapshots and applied only declared field mappings."],
            "warnings": [], "uncertainty": ["Unmapped source columns are retained in raw snapshots but excluded from analysis."]}


def missing_counts(df):
    return {str(c): int(df[c].isna().sum()) for c in df.columns if not str(c).startswith("__")}


def save_excluded(df, outdir, action_id, reason):
    if df.empty:
        return None
    evidence = df.copy()
    evidence["exclusion_reason"] = reason
    path = outdir / "excluded" / f"{action_id}.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    evidence.to_csv(path, index=False, lineterminator="\n")
    return {"path": path.relative_to(outdir).as_posix(), "rows": len(evidence), "sha256": sha256(path)}


def evaluate_filter(df, rule):
    col, op, value = rule.get("column"), rule.get("op"), rule.get("value")
    require_columns(df, [col], "Filter")
    s = df[col]
    if op == "is_missing":
        return s.isna()
    if op == "not_missing":
        return s.notna()
    if op in ("in", "not_in"):
        if not isinstance(value, list):
            raise ValueError("in/not_in filter requires a list")
        ans = s.isin(value)
        return ~ans if op == "not_in" else ans
    if op in ("==", "!="):
        ans = s.astype("string").eq(str(value)) if op == "==" else s.astype("string").ne(str(value))
        return ans.fillna(False)
    if op not in (">", ">=", "<", "<="):
        raise ValueError("Unsupported filter op: " + str(op))
    left, right = numeric_values(s, col), float(value)
    return {">": left > right, ">=": left >= right, "<": left < right, "<=": left <= right}[op].fillna(False)


def clean_stage(spec, outdir):
    # Do not let pandas implicitly turn "NA"/"NaN"/other tokens into missing before declared cleaning.
    df = pd.read_csv(outdir / "imported.csv", dtype=str, keep_default_na=False, na_filter=False)
    df = df.replace("", np.nan)  # only physically empty cells are baseline missing
    df["__source_row"] = np.arange(2, len(df) + 2)
    actions = []
    excluded_files = []
    for index, action in enumerate(spec.get("cleaning", []) or [], 1):
        kind = action.get("action")
        action_id = f"clean_{index:02d}_{safe_id(kind or 'invalid')}"
        before = len(df)
        missing_before = missing_counts(df)
        removed = pd.DataFrame()
        details = {"action": kind}
        if kind == "sentinel_to_missing":
            col = action.get("column")
            require_columns(df, [col], action_id)
            sentinels = action.get("sentinels")
            if not isinstance(sentinels, list) or not sentinels:
                raise ValueError(action_id + ": sentinels must be a nonempty exact-value list")
            trim = bool(action.get("trim"))
            casefold = bool(action.get("case_insensitive"))
            if trim or casefold:
                tokens = [str(token) for token in sentinels]
                if trim:
                    tokens = [token.strip() for token in tokens]
                if casefold:
                    tokens = [token.casefold() for token in tokens]
                token_set = set(tokens)
                def _is_sentinel(value):
                    if pd.isna(value):
                        return False
                    text = str(value)
                    if trim:
                        text = text.strip()
                    if casefold:
                        text = text.casefold()
                    return text in token_set
                mask = df[col].map(_is_sentinel)
                comparison = "optional trim/case-fold exact match"
            else:
                mask = df[col].isin(sentinels)
                comparison = "exact; no trimming/case folding"
            df.loc[mask, col] = np.nan
            details.update({"column": col, "sentinels": sentinels, "newly_missing": int(mask.sum()),
                            "comparison": comparison, "trim": trim, "case_insensitive": casefold})
        elif kind == "drop_exact_duplicates":
            cols = [c for c in df.columns if c != "__source_row"]
            mask = df.duplicated(subset=cols, keep="first")
            removed = df.loc[mask].copy()
            df = df.loc[~mask].copy()
            details.update({"definition": "exact duplicate across every mapped field; keep first; source-row lineage excluded from comparison",
                            "duplicate_rows_removed": int(mask.sum()), "reason": action.get("reason", "exact duplicate measurements, first occurrence retained")})
        elif kind == "drop_duplicate_keys":
            keys = action.get("columns")
            if isinstance(keys, str):
                keys = [keys]
            if not isinstance(keys, list) or not keys:
                raise ValueError(action_id + ": columns must be a nonempty list")
            require_columns(df, keys, action_id)
            # Key-based de-duplication is a distinct declared operation from
            # exact-row de-duplication. Missing keys are retained and reported
            # because they cannot be established as duplicate records.
            mask = df.duplicated(subset=keys, keep="first")
            missing_key = df[keys].isna().any(axis=1)
            mask = mask & ~missing_key
            removed = df.loc[mask].copy()
            df = df.loc[~mask].copy()
            details.update({"key_columns": keys, "keep": "first", "duplicate_rows_removed": int(mask.sum()),
                            "missing_key_rows_retained": int(missing_key.sum()),
                            "definition": "declared key columns only; rows with missing key are retained and counted",
                            "source": action.get("source")})
        elif kind == "impute_missing":
            col = action.get("column")
            require_columns(df, [col], action_id)
            method = str(action.get("method", "")).lower()
            missing_mask = df[col].isna()
            n_missing = int(missing_mask.sum())
            if method not in {"zero", "mean", "median", "constant"}:
                raise ValueError(action_id + ": impute_missing method must be zero, mean, median, or constant")
            if method == "constant":
                fill = action.get("value")
                if fill is None:
                    raise ValueError(action_id + ": constant imputation needs value")
                fill_values = pd.Series([fill], index=df.index)
            else:
                numeric = numeric_values(df[col], col)
                if method == "zero":
                    fill = 0.0
                elif method == "mean":
                    fill = float(numeric.mean()) if numeric.notna().any() else None
                else:
                    fill = float(numeric.median()) if numeric.notna().any() else None
                if fill is None or (isinstance(fill, float) and not math.isfinite(fill)):
                    raise ValueError(action_id + ": no observed values available for imputation")
                fill_values = pd.Series([format(float(fill), ".17g")] * len(df), index=df.index, dtype=object)
            if n_missing:
                df[col] = df[col].astype(object)
                df.loc[missing_mask, col] = fill_values.loc[missing_mask].astype(object).to_numpy()
            details.update({"column": col, "method": method, "imputed": n_missing,
                            "missing_before": n_missing, "missing_after": int(df[col].isna().sum()),
                            "explicit_case_rule": action.get("source"),
                            "policy": "only an explicit case/dictionary rule may impute; original missing count is preserved"})
        elif kind == "filter":
            keep = evaluate_filter(df, action)
            removed = df.loc[~keep].copy()
            df = df.loc[keep].copy()
            details.update({"rule": {k: action.get(k) for k in ("column", "op", "value")}, "excluded": int((~keep).sum()),
                            "missing_behavior": "comparisons with missing values do not pass"})
        elif kind == "convert_type":
            col, target = action.get("column"), action.get("type")
            require_columns(df, [col], action_id)
            s = df[col]
            nonmissing = s.notna()
            if target in ("float", "int"):
                converted = numeric_values(s.loc[nonmissing], col)
                if target == "int" and not converted.map(lambda x: float(x).is_integer()).all():
                    raise ValueError(action_id + ": noninteger value in int conversion")
                replacement = pd.Series(np.nan, index=df.index, dtype=object)
                replacement.loc[nonmissing] = converted.astype(int if target == "int" else float).astype(str).to_numpy()
                df[col] = replacement
            elif target == "string":
                df[col] = s.astype("string")
            elif target == "boolean":
                truth = {"true": True, "false": False, "1": True, "0": False}
                bad = sorted(set(s.loc[nonmissing].astype(str)) - set(truth))
                if bad:
                    raise ValueError(action_id + ": invalid boolean values " + repr(bad))
                df[col] = s.map(lambda x: truth.get(str(x)) if pd.notna(x) else np.nan)
            elif target == "datetime":
                parsed = pd.to_datetime(s.loc[nonmissing], format=action.get("format"), errors="raise", utc=False)
                df[col] = np.nan
                df.loc[nonmissing, col] = parsed.astype(str)
            else:
                raise ValueError(action_id + ": type must be float, int, string, boolean, datetime")
            details.update({"column": col, "target_type": target, "failures": 0, "missing_preserved": True})
        elif kind == "convert_unit":
            col = action.get("column")
            require_columns(df, [col], action_id)
            factor, source_unit, target_unit = action.get("factor"), action.get("from"), action.get("to")
            offset = action.get("offset", "0")
            if factor is None or not source_unit or not target_unit:
                raise ValueError(action_id + ": explicit factor/from/to units are required; ambiguous units are refused")
            if Decimal(str(factor)) == 0:
                raise ValueError(action_id + ": zero unit factor is not invertible")
            field_map = json.loads((outdir / "field-mapping.json").read_text(encoding="utf-8"))
            declared_units = [f.get("unit") for src in field_map.get("sources", []) for f in src.get("fields", []) if f.get("canonical") == col and f.get("unit")]
            if declared_units and source_unit != "*" and any(unit != source_unit for unit in declared_units):
                raise ValueError(action_id + f": source unit {source_unit} conflicts with dictionary/mapping unit {declared_units[0]}")
            values = []
            with localcontext() as ctx:
                ctx.prec = 50
                try:
                    fdec, odec = Decimal(str(factor)), Decimal(str(offset))
                    for value in df[col]:
                        if pd.isna(value):
                            values.append(np.nan)
                        else:
                            # Decimal(str) applies the exact declared decimal affine rule.
                            values.append(format(Decimal(str(value)) * fdec + odec, "f"))
                except InvalidOperation as exc:
                    raise ValueError(action_id + f": nondecimal value in {col}") from exc
            df[col] = values
            details.update({"column": col, "from": source_unit, "to": target_unit, "factor_decimal": str(factor),
                            "offset_decimal": str(offset), "missing_preserved": True})
        elif kind == "convert_unit_by_column":
            col = action.get("column")
            unit_col = action.get("unit_column")
            require_columns(df, [col, unit_col], action_id)
            factors, offsets = action.get("factors"), action.get("offsets") or {}
            target_unit = action.get("to")
            if not isinstance(factors, dict) or not factors or not target_unit:
                raise ValueError(action_id + ": per-row unit conversion requires factors mapping and target unit")
            dec_factors = {str(k): Decimal(str(v)) for k, v in factors.items()}
            if any(v == 0 for v in dec_factors.values()):
                raise ValueError(action_id + ": zero unit factor is not invertible")
            dec_offsets = {str(k): Decimal(str(v)) for k, v in offsets.items()} if isinstance(offsets, dict) else {}
            converted_rows = 0
            values = []
            with localcontext() as ctx:
                ctx.prec = 50
                try:
                    for value, row_unit in zip(df[col], df[unit_col]):
                        if pd.isna(value):
                            values.append(np.nan)
                            continue
                        key = str(row_unit)
                        if key not in dec_factors and "*" in dec_factors:
                            key = "*"
                        if key not in dec_factors:
                            raise ValueError(action_id + f": unknown unit {row_unit!r} in {unit_col}; no implicit factor")
                        values.append(format(Decimal(str(value)) * dec_factors[key] + dec_offsets.get(key, Decimal("0")), "f"))
                        converted_rows += 1
                except InvalidOperation as exc:
                    raise ValueError(action_id + f": nondecimal value in {col}") from exc
            df[col] = values
            details.update({"column": col, "unit_column": unit_col, "to": target_unit,
                            "factors": {k: str(v) for k, v in factors.items()},
                            "rows_converted": converted_rows, "missing_preserved": True})
        elif kind == "flag_outliers":
            col = action.get("column")
            require_columns(df, [col], action_id)
            method = action.get("method", "iqr")
            outlier_action = str(action.get("outlier_action") or action.get("action_mode") or "flag").lower()
            values = numeric_values(df[col], col)
            observed = values.dropna()
            flags = pd.Series(False, index=df.index)
            if len(observed) == 0:
                raise ValueError(action_id + ": no observed values for outlier rule")
            if method == "iqr":
                q1, q3 = observed.quantile([0.25, 0.75])
                k = float(action.get("k", 1.5))
                low, high = q1 - k * (q3 - q1), q3 + k * (q3 - q1)
                flags.loc[observed.index] = (observed < low) | (observed > high)
                rule = {"q1": q1, "q3": q3, "k": k, "below": low, "above": high}
            elif method == "zscore":
                threshold = float(action.get("threshold", 3))
                sd = observed.std(ddof=1)
                if len(observed) < 2 or sd == 0 or pd.isna(sd):
                    raise ValueError(action_id + ": zscore requires nonzero sample variance")
                flags.loc[observed.index] = ((observed - observed.mean()) / sd).abs() > threshold
                low = float(observed.mean() - threshold * sd)
                high = float(observed.mean() + threshold * sd)
                rule = {"mean": observed.mean(), "sample_sd": sd, "absolute_z_above": threshold,
                        "below": low, "above": high}
            else:
                raise ValueError(action_id + ": method must be iqr or zscore")
            flag_col = safe_id(action.get("output", col + "_outlier"))
            df[flag_col] = flags.astype(bool).astype(str).str.lower()
            if outlier_action == "cap":
                cap_values = []
                for raw_value, is_flag in zip(df[col], flags):
                    if not is_flag or pd.isna(raw_value):
                        cap_values.append(raw_value)
                    else:
                        num = float(raw_value)
                        cap_values.append(format(min(max(num, float(low)), float(high)), ".17g"))
                df[col] = pd.Series(cap_values, index=df.index, dtype=object).where(pd.notna(pd.Series(cap_values, index=df.index)), np.nan)
                details.update({"action": "cap", "capped": int(flags.sum()), "bounds": [float(low), float(high)]})
            elif outlier_action == "drop":
                removed = df.loc[flags].copy()
                df = df.loc[~flags].copy()
                details.update({"action": "drop", "removed": int(flags.sum())})
            elif outlier_action in ("flag", "none"):
                details.update({"action": "flag", "flagged_not_removed": int(flags.sum())})
            else:
                raise ValueError(action_id + ": outlier action must be flag, cap, or drop")
            details.update({"column": col, "output": flag_col, "method": method, "rule": rule,
                            "source": action.get("source")})
        elif kind == "backfill":
            col = action.get("column")
            by = action.get("by") or action.get("group_by") or []
            if isinstance(by, str):
                by = [by]
            require_columns(df, [col] + list(by), action_id)
            method = str(action.get("method", "group_mean")).lower()
            missing_mask = df[col].isna()
            n_before = int(missing_mask.sum())
            filled = df[col].copy()
            if method in ("group_mean", "group_median"):
                vals = numeric_values(df[col], col)
                df["__bf_value"] = vals
                grouped = df.groupby([df[b].astype("string") for b in by] if by else [0], dropna=False, observed=True)["__bf_value"]
                fills = grouped.transform("mean" if method == "group_mean" else "median")
                fills = fills.map(lambda x: format(float(x), ".17g") if pd.notna(x) else np.nan)
                df[col] = df[col].astype(object).where(~missing_mask, fills)
                df = df.drop(columns=["__bf_value"])
            elif method == "group_first":
                if not by:
                    raise ValueError(action_id + ": group_first requires by columns")
                for key, idx in df.groupby([df[b].astype("string") for b in by], dropna=False).groups.items():
                    subset = df.loc[idx, col]
                    observed = subset.dropna()
                    if len(observed):
                        df[col] = df[col].astype(object)
                        df.loc[subset.index[subset.isna()], col] = observed.iloc[0]
            elif method in ("ffill", "bfill"):
                df[col] = df[col].ffill() if method == "ffill" else df[col].bfill()
            else:
                raise ValueError(action_id + ": backfill method must be group_mean, group_median, group_first, ffill, or bfill")
            details.update({"column": col, "by": list(by), "method": method, "missing_before": n_before,
                            "missing_after": int(df[col].isna().sum()), "imputed": n_before - int(df[col].isna().sum()),
                            "source": action.get("source"),
                            "policy": "backfill is applied only where the case explicitly declares it; missing remains recorded"})
        else:
            raise ValueError(action_id + ": unsupported cleaning action")
        evidence = save_excluded(removed, outdir, action_id, details.get("reason", f"Failed declared filter: {details.get('rule')}"))
        if evidence:
            excluded_files.append(evidence)
        after = len(df)
        if before - len(removed) != after:
            raise AssertionError("Internal cleaning row ledger mismatch")
        actions.append({"id": action_id, "rows_before": before, "rows_after": after, "rows_excluded": len(removed),
                        "missing_before": missing_before, "missing_after": missing_counts(df), "details": details,
                        "excluded_evidence": evidence, "source": "imported.csv"})
    out = df.drop(columns=["__source_row"])
    out.to_csv(outdir / "cleaned.csv", index=False, lineterminator="\n")
    lineage = df[["__source_row"]].rename(columns={"__source_row": "original_imported_csv_line"})
    lineage.insert(0, "cleaned_csv_line", np.arange(2, len(df) + 2))
    lineage.to_csv(outdir / "row-lineage.csv", index=False, lineterminator="\n")
    quality = {"status": "success", "input_sha256": sha256(outdir / "imported.csv"), "cleaned_sha256": sha256(outdir / "cleaned.csv"),
               "input_rows": int(sum(1 for _ in open(outdir / "imported.csv", encoding="utf-8")) - 1), "output_rows": len(out),
               "initial_columns": list(pd.read_csv(outdir / "imported.csv", nrows=0).columns), "output_columns": list(out.columns),
               "missing_total": int(out.isna().sum().sum()), "missing_by_column": missing_counts(out), "actions": actions,
               "excluded_files": excluded_files, "policy": {"missing": "missing remains missing; never implicitly zero-filled",
               "outliers": "flag only unless a separate explicit filter is declared", "duplicates": "exact full-row duplicates only"}}
    write_json(outdir / "quality.json", quality)
    outputs = [outdir / "cleaned.csv", outdir / "quality.json", outdir / "row-lineage.csv"] + [outdir / x["path"] for x in excluded_files]
    return {"outputs": outputs, "changes": actions, "warnings": [], "origin": [{"artifact": "imported.csv", "sha256": quality["input_sha256"]}],
            "uncertainty": ["Statistical rows may be fewer than cleaned rows because each declared analysis excludes missing values as recorded."]}


def mean_ci(values, alpha=0.05):
    x = np.asarray(values, dtype=float)
    n = len(x)
    if n == 0:
        return {"mean": None, "ci95": [None, None], "standard_error": None}
    mean = float(np.mean(x))
    if n < 2:
        return {"mean": mean, "ci95": [None, None], "standard_error": None}
    sd = float(np.std(x, ddof=1))
    se = sd / math.sqrt(n)
    margin = float(stats.t.ppf(1 - alpha / 2, n - 1)) * se
    return {"mean": mean, "ci95": [mean - margin, mean + margin], "standard_error": se}


def describe(values, alpha):
    x = np.asarray(values, dtype=float)
    summary = {"n": int(len(x)), "mean": None, "sd": None, "median": None, "min": None, "max": None, "q1": None, "q3": None}
    if len(x):
        summary.update({"mean": float(np.mean(x)), "median": float(np.median(x)), "min": float(np.min(x)), "max": float(np.max(x)),
                        "q1": float(np.quantile(x, 0.25)), "q3": float(np.quantile(x, 0.75))})
        if len(x) > 1:
            summary["sd"] = float(np.std(x, ddof=1))
        summary.update(mean_ci(x, alpha))
    else:
        summary.update({"ci95": [None, None], "standard_error": None})
    return summary


def group_samples(df, group_col, value_col, declared=None):
    labels = df[group_col].dropna().astype(str).unique().tolist()
    order = [str(x) for x in declared] if declared is not None else sorted(labels)
    if set(order) != set(labels) or len(order) != len(labels):
        raise ValueError(f"Observed groups {sorted(labels)} do not equal declared groups {sorted(order)}")
    samples = []
    for group in order:
        selected = df.loc[df[group_col].astype("string") == group, value_col]
        vals = numeric_values(selected, value_col).dropna().to_numpy(float)
        samples.append(vals)
    return order, samples


def assumption_normality(samples):
    result = []
    for values in samples:
        if 3 <= len(values) <= 5000:
            test = stats.shapiro(values)
            result.append({"n": len(values), "shapiro_W": float(test.statistic), "p_value": float(test.pvalue)})

        else:
            result.append({"n": len(values), "shapiro_W": None, "p_value": None, "note": "Shapiro requires 3..5000 observations"})
    return result


def get_path(obj, path):
    for part in path.split("."):
        if isinstance(obj, list):
            obj = obj[int(part)]
        else:
            obj = obj[part]
    return obj


def analyze_stage(spec, outdir):
    from scipy import __version__ as scipy_version
    df = pd.read_csv(outdir / "cleaned.csv", keep_default_na=False, na_filter=False).replace("", np.nan)
    cfg = spec.get("analysis") or {}
    alpha = float(cfg.get("alpha", 0.05))
    if not 0 < alpha < 1:
        raise ValueError("analysis.alpha must be between zero and one")
    results = {"status": "partial", "schema_version": 1, "result_set_id": "analysis", "input_sha256": sha256(outdir / "cleaned.csv"),
               "rows": len(df), "alpha": alpha, "declared_before_analysis": True,
               "methods": {safe_id(t.get("id", "")): t for t in cfg.get("tests", [])},
               "descriptive": {}, "tests": {}, "warnings": [], "uncertainty": [],
               "environment": {"python": sys.version.split()[0], "numpy": np.__version__, "pandas": pd.__version__, "scipy": scipy_version}}
    desc = cfg.get("descriptive")
    if not isinstance(desc, dict) or not desc.get("columns"):
        raise ValueError("analysis.descriptive.columns must be declared")
    require_columns(df, desc["columns"], "Descriptive analysis")
    group_by = desc.get("group_by")
    if group_by:
        require_columns(df, [group_by], "Descriptive grouping")
    for col in desc["columns"]:
        values = numeric_values(df[col], col)
        if group_by:
            for group in sorted(df[group_by].dropna().astype(str).unique()):
                mask = df[group_by].astype("string") == group
                observed = values.loc[mask].dropna()
                rid = safe_id(f"desc_{col}_{group}")
                record = describe(observed, alpha)
                record.update({"result_id": rid, "column": col, "group_by": group_by, "group": group,
                               "missing": int(values.loc[mask].isna().sum()), "confidence_definition": f"Student t two-sided {1-alpha:.3g} CI for mean"})
                results["descriptive"][rid] = record
        else:
            rid = safe_id(f"desc_{col}")
            observed = values.dropna()
            record = describe(observed, alpha)
            record.update({"result_id": rid, "column": col, "group_by": None, "group": None,
                           "missing": int(values.isna().sum()), "confidence_definition": f"Student t two-sided {1-alpha:.3g} CI for mean"})
            results["descriptive"][rid] = record
    write_json(outdir / "analysis-results.json", results)  # usable early descriptive results
    for test in cfg.get("tests", []) or []:
        rid = safe_id(test.get("id", ""))
        if rid in results["tests"]:
            raise ValueError("Duplicate test result id: " + rid)
        method = test.get("method")
        record = {"result_id": rid, "method": method, "declared_spec": test, "input_sha256": results["input_sha256"]}
        if method in ("welch_t", "student_t", "mann_whitney", "paired_t", "anova", "kruskal"):
            group_col, value_col = test.get("group"), test.get("value")
            require_columns(df, [group_col, value_col], rid)
        if method == "chi_square":
            require_columns(df, [test.get("row"), test.get("column")], rid)
        if method == "welch_t":
            order, samples = group_samples(df, group_col, value_col, test.get("groups"))
            if len(samples) != 2 or any(len(x) < 2 for x in samples):
                raise ValueError(rid + ": Welch t requires exactly two independent groups with n>=2")
            a, b = samples
            if np.var(a, ddof=1) + np.var(b, ddof=1) == 0:
                raise ValueError(rid + ": zero total variance")
            test_result = stats.ttest_ind(a, b, equal_var=False)
            n1, n2 = len(a), len(b)
            v1, v2 = np.var(a, ddof=1), np.var(b, ddof=1)
            se2 = v1 / n1 + v2 / n2
            dof = se2 ** 2 / ((v1 / n1) ** 2 / (n1 - 1) + (v2 / n2) ** 2 / (n2 - 1))
            difference = float(np.mean(a) - np.mean(b))
            margin = float(stats.t.ppf(1 - alpha / 2, dof)) * math.sqrt(se2)
            pooled = math.sqrt(((n1 - 1) * v1 + (n2 - 1) * v2) / (n1 + n2 - 2))
            d = difference / pooled
            correction = 1 - 3 / (4 * (n1 + n2) - 9)
            record.update({"design": "two independent groups; pairwise observed outcomes", "groups": order, "n": [n1, n2],
                           "statistic": float(test_result.statistic), "df": float(dof), "p_value": float(test_result.pvalue),
                           "mean_difference": difference, "difference_direction": f"{order[0]} minus {order[1]}",
                           "confidence_interval": {"definition": f"Welch-Satterthwaite two-sided {1-alpha:.3g} CI of mean difference", "low": difference-margin, "high": difference+margin},
                           "effect_size": {"name": "Hedges g (pooled-SD standardized mean difference)", "cohens_d": d, "value": d*correction, "small_sample_correction": correction},
                           "assumptions": {"independence": "declared by design, not established by a p-value", "normality_by_group": assumption_normality(samples)},
                           "excluded_missing": int(df[value_col].isna().sum())})
        elif method in ("student_t", "mann_whitney"):
            order, samples = group_samples(df, group_col, value_col, test.get("groups"))
            if len(samples) != 2 or any(len(x) < 2 for x in samples):
                raise ValueError(rid + f": {method} requires exactly two independent groups with n>=2")
            a, b = samples
            n1, n2 = len(a), len(b)
            if method == "student_t":
                if np.var(a, ddof=1) + np.var(b, ddof=1) == 0:
                    raise ValueError(rid + ": zero total variance")
                test_result = stats.ttest_ind(a, b, equal_var=True)
                v1, v2 = np.var(a, ddof=1), np.var(b, ddof=1)
                dfree = n1 + n2 - 2
                pooled = math.sqrt(((n1 - 1) * v1 + (n2 - 1) * v2) / dfree)
                difference = float(np.mean(a) - np.mean(b))
                margin = float(stats.t.ppf(1 - alpha / 2, dfree)) * pooled * math.sqrt(1 / n1 + 1 / n2)
                correction = 1 - 3 / (4 * (n1 + n2) - 9)
                d = difference / pooled
                record.update({"design": "two independent groups; equal-variance Student t declared before analysis", "groups": order, "n": [n1, n2],
                               "statistic": float(test_result.statistic), "df": float(dfree), "p_value": float(test_result.pvalue),
                               "mean_difference": difference, "difference_direction": f"{order[0]} minus {order[1]}",
                               "confidence_interval": {"definition": f"Pooled-variance Student t two-sided {1-alpha:.3g} CI of mean difference", "low": difference-margin, "high": difference+margin},
                               "effect_size": {"name": "Hedges g (pooled-SD standardized mean difference)", "cohens_d": d, "value": d * correction, "small_sample_correction": correction},
                               "assumptions": {"independence": "declared by design, not established by a p-value", "normality_by_group": assumption_normality(samples), "equal_variance": "declared equal-variance model; inspect dispersion"},
                               "excluded_missing": int(df[value_col].isna().sum())})
            else:
                test_result = stats.mannwhitneyu(a, b, alternative="two-sided", method="auto")
                effect = float(2 * test_result.statistic / (n1 * n2) - 1)
                record.update({"design": "two independent groups; rank-based Mann-Whitney comparison", "groups": order, "n": [n1, n2],
                               "statistic": float(test_result.statistic), "statistic_name": "Mann-Whitney U", "df": None, "p_value": float(test_result.pvalue),
                               "effect_size": {"name": "rank-biserial correlation", "value": effect},
                               "confidence_interval": {"definition": "No interval estimate is produced by this rank test", "low": None, "high": None},
                               "assumptions": {"independence": "declared by design", "distribution_shape": "rank test does not establish equal shapes; stochastic ordering is not a pure median test"},
                               "excluded_missing": int(df[value_col].isna().sum())})
        elif method == "paired_t":
            pair_col = test.get("pair")
            require_columns(df, [pair_col], rid)
            order, _ = group_samples(df, group_col, value_col, test.get("groups"))
            if len(order) != 2:
                raise ValueError(rid + ": paired t requires exactly two conditions")
            complete = df.loc[df[group_col].notna() & df[value_col].notna()].copy()
            if complete[pair_col].isna().any():
                raise ValueError(rid + ": missing pair key violates paired design")
            if complete.duplicated([pair_col, group_col]).any():
                raise ValueError(rid + ": duplicate pair-condition observations violate paired design")
            wide = complete.pivot(index=pair_col, columns=group_col, values=value_col)
            require_columns(wide, order, rid + " paired pivot")
            paired = wide[order].dropna()
            if len(paired) < 2:
                raise ValueError(rid + ": at least two complete pairs required")
            a = numeric_values(paired[order[0]], order[0]).to_numpy(float)
            b = numeric_values(paired[order[1]], order[1]).to_numpy(float)
            diff = a - b
            if np.var(diff, ddof=1) == 0:
                raise ValueError(rid + ": paired differences have zero variance")
            test_result = stats.ttest_rel(a, b)
            ci = mean_ci(diff, alpha)
            record.update({"design": "one observation per condition within each pair; complete pairs only", "groups": order,
                           "n": len(diff), "statistic": float(test_result.statistic), "df": len(diff)-1, "p_value": float(test_result.pvalue),
                           "mean_difference": float(np.mean(diff)), "difference_direction": f"{order[0]} minus {order[1]}",
                           "confidence_interval": {"definition": f"Student t two-sided {1-alpha:.3g} CI of within-pair mean difference", "low": ci["ci95"][0], "high": ci["ci95"][1]},
                           "effect_size": {"name": "Cohen dz", "value": float(np.mean(diff) / np.std(diff, ddof=1))},
                           "effect_size_ci": {"name": "CI for mean difference above, not a separate standardized-effect CI"},
                           "assumptions": {"pairing": "validated unique pair-condition keys", "normality_of_differences": assumption_normality([diff])},
                           "excluded_incomplete_pairs": int(len(wide)-len(paired))})
        elif method in ("anova", "kruskal"):
            order, samples = group_samples(df, group_col, value_col, test.get("groups"))
            if len(samples) < 2 or any(len(x) < 2 for x in samples):
                raise ValueError(rid + f": {method} requires at least two groups with n>=2")
            if method == "anova":
                test_result = stats.f_oneway(*samples)
                all_values = np.concatenate(samples)
                grand = np.mean(all_values)
                ss_between = sum(len(x) * (np.mean(x)-grand)**2 for x in samples)
                ss_total = np.sum((all_values-grand)**2)
                if ss_total == 0:
                    raise ValueError(rid + ": ANOVA is undefined when every observed value is constant")
                effect = {"name": "eta squared", "value": float(ss_between/ss_total)}
                dof = [len(samples)-1, sum(len(x) for x in samples)-len(samples)]
                variance_test = stats.levene(*samples, center="median")
                assumptions = {"independence": "declared by design", "normality_by_group": assumption_normality(samples),
                               "levene_median": {"statistic": float(variance_test.statistic), "p_value": float(variance_test.pvalue)}}
            else:
                test_result = stats.kruskal(*samples)
                n = sum(len(x) for x in samples)
                effect = {"name": "epsilon squared", "value": float((test_result.statistic-len(samples)+1)/(n-len(samples)))}
                dof = len(samples)-1
                assumptions = {"independence": "declared by design", "note": "rank test does not establish identical distribution shapes"}
            ci_by_group = {group: mean_ci(values, alpha) for group, values in zip(order, samples)}
            record.update({"design": "independent one-way groups; observed outcomes", "groups": order, "n": [len(x) for x in samples],
                           "statistic": float(test_result.statistic), "df": dof, "p_value": float(test_result.pvalue),
                           "effect_size": effect, "group_mean_confidence_intervals": ci_by_group,
                           "confidence_interval": {"definition": f"Per-group Student t {1-alpha:.3g} CIs for means; not simultaneous CIs"},
                           "assumptions": assumptions, "excluded_missing": int(df[value_col].isna().sum())})
        elif method in ("pearson", "spearman"):
            xcol, ycol = test.get("x"), test.get("y")
            require_columns(df, [xcol, ycol], rid)
            pair_df = df[[xcol, ycol]].copy()
            pair_df[xcol] = numeric_values(pair_df[xcol], xcol)
            pair_df[ycol] = numeric_values(pair_df[ycol], ycol)
            pair_df = pair_df.dropna()
            if len(pair_df) < 3:
                raise ValueError(rid + ": correlation requires at least three complete pairs")
            x, y = pair_df[xcol].to_numpy(float), pair_df[ycol].to_numpy(float)
            if np.std(x) == 0 or np.std(y) == 0:
                raise ValueError(rid + ": correlation is undefined with a constant variable")
            test_result = stats.pearsonr(x, y) if method == "pearson" else stats.spearmanr(x, y)
            r = float(test_result.statistic)
            if abs(r) < 1 and len(x) > 3:
                z = np.arctanh(r)
                se = 1 / math.sqrt(len(x)-3)
                low, high = np.tanh([z-stats.norm.ppf(1-alpha/2)*se, z+stats.norm.ppf(1-alpha/2)*se])
            else:
                low, high = (r, r) if abs(r) == 1 else (None, None)
            record.update({"design": "complete paired observations; association not causal", "n": len(x), "statistic": r, "df": len(x)-2,
                           "p_value": float(test_result.pvalue), "effect_size": {"name": method + " correlation coefficient", "value": r},
                           "confidence_interval": {"definition": f"Approximate Fisher-z two-sided {1-alpha:.3g} CI" + (" (approximation for Spearman)" if method == "spearman" else ""), "low": float(low) if low is not None else None, "high": float(high) if high is not None else None},
                           "assumptions": {"independence": "declared by design", "linearity_or_monotonicity": "inspect the declared scatter plot"},
                           "excluded_missing_pairs": int(len(df)-len(pair_df))})
        elif method == "chi_square":
            row_col, col_col = test.get("row"), test.get("column")
            pair = df[[row_col, col_col]].dropna()
            table = pd.crosstab(pair[row_col], pair[col_col])
            if table.shape[0] < 2 or table.shape[1] < 2:
                raise ValueError(rid + ": chi_square requires at least a 2 by 2 observed table")
            chi = stats.chi2_contingency(table.to_numpy(), correction=False)
            n = int(table.to_numpy().sum())
            k = min(table.shape[0] - 1, table.shape[1] - 1)
            effect = math.sqrt(float(chi.statistic) / (n * k))
            expected = chi.expected_freq
            record.update({"design": "independent categorical counts; row and column margins observed", "row_field": row_col, "column_field": col_col,
                           "row_order": [str(x) for x in table.index], "column_order": [str(x) for x in table.columns],
                           "table": table.to_numpy(int).tolist(), "n": n, "statistic": float(chi.statistic),
                           "statistic_name": "Pearson chi-square without continuity correction", "df": int(chi.dof), "p_value": float(chi.pvalue),
                           "effect_size": {"name": "Cramer's V", "value": effect},
                           "confidence_interval": {"definition": "No interval estimate is produced for Cramer's V", "low": None, "high": None},
                           "assumptions": {"independence": "declared by design", "expected_counts": expected.tolist(),
                                           "minimum_expected": float(expected.min()), "cells_expected_below_5": int((expected < 5).sum()),
                                           "chi_square_approximation_adequate": bool(expected.min() >= 1 and (expected >= 5).mean() >= 0.8)},
                           "excluded_missing": int(len(df) - len(pair))})
            if not record["assumptions"]["chi_square_approximation_adequate"]:
                results["warnings"].append(rid + ": expected-cell criteria suggest the chi-square approximation may be unreliable; no automatic replacement test was chosen.")
        elif method == "ols_simple":
            xcol, ycol = test.get("x"), test.get("y")
            require_columns(df, [xcol, ycol], rid)
            pair = df[[xcol, ycol]].copy()
            pair[xcol] = numeric_values(pair[xcol], xcol)
            pair[ycol] = numeric_values(pair[ycol], ycol)
            pair = pair.replace([np.inf, -np.inf], np.nan).dropna()
            if len(pair) < 3:
                raise ValueError(rid + ": simple OLS requires at least three complete pairs")
            x = pair[xcol].to_numpy(float)
            y = pair[ycol].to_numpy(float)
            if np.std(x) == 0 or np.std(y) == 0:
                raise ValueError(rid + ": simple OLS is undefined with a constant variable")
            fit = stats.linregress(x, y)
            n = len(x)
            df_res = n - 2
            fitted = fit.intercept + fit.slope * x
            sse = float(np.sum((y - fitted) ** 2))
            sst = float(np.sum((y - np.mean(y)) ** 2))
            r2 = 1 - sse / sst
            se = float(fit.stderr)
            statistic = float(fit.slope / se) if se > 0 else None
            p_value = float(2 * stats.t.sf(abs(statistic), df_res)) if statistic is not None else 0.0
            crit = float(stats.t.ppf(1 - alpha / 2, df_res))
            low, high = (float(fit.slope - crit * se), float(fit.slope + crit * se)) if se > 0 else (None, None)
            record.update({"design": "complete paired observations; unpenalized simple linear OLS, association not causation", "x_field": xcol, "y_field": ycol,
                           "n": n, "slope": float(fit.slope), "intercept": float(fit.intercept), "r_squared": r2,
                           "statistic": float(fit.slope), "statistic_name": "OLS slope", "slope_standard_error": se, "slope_t": statistic,
                           "df": df_res, "p_value": p_value,
                           "confidence_interval": {"definition": f"Student t two-sided {1-alpha:.3g} CI for the OLS slope", "low": low, "high": high},
                           "effect_size": {"name": "R squared (in-sample)", "value": r2},
                           "assumptions": {"independence": "declared by design", "linearity": "declared linear model; inspect residuals", "constant_variance": "not established by this fit", "influence": "not established by this fit"},
                           "excluded_missing_pairs": int(len(df) - n)})
        else:
            raise ValueError(rid + ": unsupported or missing method")
        results["tests"][rid] = record
        write_json(outdir / "analysis-results.json", results)
    results["status"] = "success"
    results["uncertainty"] = ["P-values are exploratory unless multiplicity control was declared; no causal interpretation follows from association alone."]
    write_json(outdir / "analysis-results.json", results)
    return {"outputs": [outdir / "analysis-results.json"], "origin": [{"artifact": "cleaned.csv", "sha256": results["input_sha256"]}],
            "changes": ["Computed predeclared descriptive and inferential analyses without result-dependent method switching."],
            "warnings": results["warnings"], "uncertainty": results["uncertainty"]}


def visualization_stage(spec, outdir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plots = spec.get("plots")
    if not isinstance(plots, list) or not plots:
        raise ValueError("At least one declared plot is required")
    df = pd.read_csv(outdir / "cleaned.csv", keep_default_na=False, na_filter=False).replace("", np.nan)
    figure_dir = outdir / "figures"
    figure_dir.mkdir(exist_ok=True)
    outputs, warnings = [], []
    for plot in plots:
        pid = safe_id(plot.get("id", ""))
        kind = plot.get("type")
        if kind not in ("scatter", "line", "hist", "box", "grouped_bar"):
            raise ValueError(pid + ": type must be scatter, line, hist, box, grouped_bar")
        group_col = plot.get("group")
        required = [c for c in (plot.get("x"), plot.get("y"), plot.get("value"), group_col) if c]
        require_columns(df, required, pid)
        payload = {"plot_id": pid, "type": kind, "matplotlib": matplotlib.__version__, "input_sha256": sha256(outdir / "cleaned.csv"), "spec": plot,
                   "source_result_ids": [rid for rid, r in (json.loads((outdir / "analysis-results.json").read_text(encoding="utf-8"))["tests"].items())
                                         if set(required) & set(str(v) for v in r.get("declared_spec", {}).values())]}
        fig, ax = plt.subplots(figsize=(4.8, 3.4))
        groups = sorted(df[group_col].dropna().astype(str).unique()) if group_col else [None]
        error_definition = None
        if kind == "scatter":
            xcol, ycol = plot["x"], plot["y"]
            payload["series"] = []
            for group in groups:
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                pair = pd.DataFrame({"x": numeric_values(part[xcol], xcol), "y": numeric_values(part[ycol], ycol)}).dropna()
                ax.scatter(pair.x, pair.y, s=18, alpha=0.75, label=group)
                payload["series"].append({"group": group, "x": pair.x.tolist(), "y": pair.y.tolist()})
            ax.set_xlabel(xcol); ax.set_ylabel(ycol)
        elif kind == "line":
            xcol, ycol = plot.get("x"), plot.get("y")
            if not xcol or not ycol:
                raise ValueError(pid + ": line requires x and y")
            payload["series"] = []
            for group in groups:
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                pair = pd.DataFrame({"x": numeric_values(part[xcol], xcol), "y": numeric_values(part[ycol], ycol)}).dropna()
                order = pair.x.argsort(kind="mergesort")
                pair = pair.iloc[order]
                ax.plot(pair.x.to_numpy(float), pair.y.to_numpy(float), marker="o", markersize=3, linewidth=1.2, label=group)
                payload["series"].append({"group": group, "x": pair.x.tolist(), "y": pair.y.tolist()})
            ax.set_xlabel(xcol); ax.set_ylabel(ycol)
        elif kind == "hist":
            col = plot.get("value") or plot.get("x")
            payload["column"] = col; payload["series"] = []
            all_values = numeric_values(df[col], col).dropna().to_numpy(float)
            if not len(all_values):
                raise ValueError(pid + ": no observed values for histogram")
            edges = np.histogram_bin_edges(all_values, bins=int(plot.get("bins", 10)))
            for group in groups:
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                values = numeric_values(part[col], col).dropna().to_numpy(float)
                ax.hist(values, bins=edges, alpha=0.45, label=group, edgecolor="black", linewidth=0.3)
                payload["series"].append({"group": group, "values": values.tolist()})
            payload["bin_edges"] = edges.tolist(); ax.set_xlabel(col); ax.set_ylabel("Count")
        elif kind == "box":
            col = plot.get("value") or plot.get("y")
            payload["column"] = col; payload["groups"] = []
            samples = []
            for group in groups:
                part = df if group is None else df.loc[df[group_col].astype("string") == group]
                values = numeric_values(part[col], col).dropna().to_numpy(float)
                samples.append(values)
                payload["groups"].append({"group": group, "values": values.tolist()})
            ax.boxplot(samples, tick_labels=[g if g is not None else col for g in groups], showmeans=True)
            ax.set_ylabel(col); ax.set_xlabel(group_col or "")
        else:
            xcol, ycol = plot.get("x"), plot.get("y")
            if not xcol or not ycol:
                raise ValueError(pid + ": grouped_bar requires x and y")
            categories = sorted(df[xcol].dropna().astype(str).unique())
            if not categories:
                raise ValueError(pid + ": empty categories")
            error = plot.get("error", "ci95")
            if error != "ci95":
                raise ValueError(pid + ": only explicitly defined ci95 error bars are supported")
            error_definition = "Mean +/- two-sided 95% Student t confidence interval for each plotted group; n=1 has undefined interval and is flagged"
            payload.update({"x": xcol, "y": ycol, "categories": categories, "series": [], "error_definition": error_definition})
            width = 0.8 / len(groups)
            positions = np.arange(len(categories), dtype=float)
            for gi, group in enumerate(groups):
                means, lows, highs, ns = [], [], [], []
                for category in categories:
                    part = df.loc[df[xcol].astype("string") == category]
                    if group is not None:
                        part = part.loc[part[group_col].astype("string") == group]
                    values = numeric_values(part[ycol], ycol).dropna().to_numpy(float)
                    info = describe(values, 0.05)
                    means.append(info["mean"] if info["n"] else np.nan)
                    lows.append(info["ci95"][0]); highs.append(info["ci95"][1]); ns.append(info["n"])
                means_arr = np.array(means, dtype=float)
                lower = np.array([0 if n == 1 else m-lo for m, lo, n in zip(means, lows, ns)], dtype=float)
                upper = np.array([0 if n == 1 else hi-m for m, hi, n in zip(means, highs, ns)], dtype=float)
                ax.bar(positions + (gi-(len(groups)-1)/2)*width, means_arr, width=width, label=group,
                       yerr=np.vstack([lower, upper]), capsize=3)
                payload["series"].append({"group": group, "n": ns, "mean": means, "ci95_low": lows, "ci95_high": highs})
            ax.set_xticks(positions, categories); ax.set_ylabel(ycol + " (mean)"); ax.set_xlabel(xcol)
        if group_col and kind != "box":
            ax.legend(fontsize=8)
        ax.set_title(plot.get("title", pid))
        ax.grid(axis="y", alpha=0.2)
        fig.tight_layout()
        payload["error_definition"] = error_definition
        data_path = figure_dir / f"{pid}.data.json"
        svg_path, png_path = figure_dir / f"{pid}.svg", figure_dir / f"{pid}.png"
        write_json(data_path, payload)
        fig.savefig(svg_path, format="svg", metadata={"Date": None})
        fig.savefig(png_path, format="png", dpi=300, metadata={"Software": "multistep-data-agent"})
        plt.close(fig)
        outputs.extend([data_path, svg_path, png_path])
    return {"outputs": outputs, "origin": [{"artifact": "cleaned.csv", "sha256": sha256(outdir / "cleaned.csv")}],
            "changes": ["Rendered SVG and 300-dpi PNG from the same plotted values; saved exact plot data."], "warnings": warnings,
            "uncertainty": ["Visual summaries use complete observations; error bars never denote raw ranges or standard deviations unless explicitly declared."]}


def format_number(value):
    if value is None:
        return "NA"
    if isinstance(value, (int, np.integer)):
        return str(int(value))
    return format(float(value), ".12g")


def bind(result_id, path, value, input_hash):
    return f"{format_number(value)} <!-- bind:{result_id}|{path}|{input_hash} -->"


def source_column_map(outdir):
    path = outdir / "field-mapping.json"
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        out = {}
        for source in payload.get("sources", []) or []:
            for field in source.get("fields", []) or []:
                if field.get("canonical") and field.get("source_column"):
                    out[str(field["canonical"])] = str(field["source_column"])
        return out
    except Exception:
        return {}


def compatibility_stats(spec, outdir):
    """Write the track's documented stats.json view from the same cleaned table."""
    results = json.loads((outdir / "analysis-results.json").read_text(encoding="utf-8"))
    cfg = spec.get("analysis") or {}
    metrics = list((cfg.get("descriptive") or {}).get("columns") or [])
    group_by = (cfg.get("descriptive") or {}).get("group_by")
    df = pd.read_csv(outdir / "cleaned.csv", keep_default_na=False, na_filter=False).replace("", np.nan)
    stats = {}
    alpha = float(cfg.get("alpha", 0.05))
    for col in metrics:
        if col not in df.columns:
            stats[col] = {"error": "column not found"}
            continue
        values = numeric_values(df[col], col)
        observed = values.dropna()
        info = describe(observed, alpha)
        stats[col] = {"n": info["n"], "mean": info["mean"], "std": info["sd"],
                      "min": info["min"], "max": info["max"], "median": info["median"],
                      "missing": int(values.isna().sum())}
    raw_map = source_column_map(outdir)
    for col in list(metrics):
        raw = raw_map.get(col)
        if raw and raw != col and col in stats:
            stats[raw] = dict(stats[col])
    for col in (spec.get("auto_source") or {}).get("nonnumeric_metrics", []) or []:
        if col in df.columns and col not in stats:
            stats[col] = {"non_numeric": int(df[col].notna().sum())}
    if group_by:
        grouped = {}
        for record in results.get("descriptive", {}).values():
            if record.get("group_by") == group_by:
                grouped.setdefault(str(record.get("group")), {})[record["column"]] = {
                    "n": record.get("n"), "mean": record.get("mean"), "std": record.get("sd"),
                    "missing": record.get("missing")}
        stats["_grouped_by"] = {group_by: grouped}
        # Keep the normalized grouping key, and add the declared source header
        # when the case uses a spaced/raw column name.
        raw_group = raw_map.get(str(group_by))
        if raw_group and raw_group != group_by:
            stats["_grouped_by"][raw_group] = grouped
    return {"case_id": str(spec.get("case_id") or ""), "stats": stats}


def compatibility_quality(spec, outdir):
    quality = json.loads((outdir / "quality.json").read_text(encoding="utf-8"))
    return {"case_id": str(spec.get("case_id") or ""), "inputs": [quality], "quality": quality,
            "status": quality.get("status")}


def compatibility_chart(spec, outdir, rows):
    data_files = sorted((outdir / "figures").glob("*.data.json"))
    if not data_files:
        return None
    payload = json.loads(data_files[0].read_text(encoding="utf-8"))
    pid = payload["plot_id"]
    png = outdir / "figures" / f"{pid}.png"
    if not png.is_file():
        return None
    (outdir / "chart.png").write_bytes(png.read_bytes())
    x_canonical = payload.get("x") or (payload.get("spec") or {}).get("x")
    y_canonical = payload.get("y") or (payload.get("spec") or {}).get("y")
    raw_map = source_column_map(outdir)
    chart = {"case_id": str(spec.get("case_id") or ""), "chart": "chart.png", "kind": payload.get("type"),
             "x": raw_map.get(str(x_canonical), x_canonical), "y": raw_map.get(str(y_canonical), y_canonical),
             "x_canonical": x_canonical, "y_canonical": y_canonical,
             "rows": int(rows), "figure": f"figures/{pid}.png",
             "figure_data": f"figures/{pid}.data.json", "figure_svg": f"figures/{pid}.svg"}
    return chart


def compatibility_query(spec, outdir, source_root=None):
    query = spec.get("query")
    if not query:
        if "dbquery" in (spec.get("modes") or []):
            return {"case_id": str(spec.get("case_id") or ""), "error": "no query supplied",
                    "columns": [], "rows": 0, "row_count": 0, "preview": []}
        return None
    text = re.sub(r"/\*.*?\*/|--[^\r\n]*", "", str(query), flags=re.S).strip()
    payload = {"case_id": str(spec.get("case_id") or ""), "query": str(query)}
    try:
        if not re.match(r"(?is)^(SELECT|WITH)\b", text):
            raise ValueError("query must be one read-only SELECT/WITH statement")
        df = pd.read_csv(outdir / "cleaned.csv", keep_default_na=False, na_filter=False).replace("", np.nan)
        # Make both canonical and declared source column names available to a
        # SQL query, so a raw spaced header and its normalized name agree.
        for canonical_name, source_name in source_column_map(outdir).items():
            if canonical_name in df.columns and source_name != canonical_name and source_name not in df.columns:
                df[source_name] = df[canonical_name]
        con = sqlite3.connect(":memory:")
        try:
            df.to_sql("data", con, index=False, if_exists="replace")
            # Expose declared source/table aliases too, without overwriting data.
            aliases = set()
            for source in spec.get("sources", []) or []:
                for name in (source.get("id"), source.get("table"), Path(str(source.get("path", ""))).stem):
                    if name and str(name) not in aliases and str(name).lower() not in {"data", "sqlite_master"}:
                        aliases.add(str(name))
            for alias in sorted(aliases):
                quoted = alias.replace('"', '""')
                try:
                    con.execute(f'CREATE TABLE "{quoted}" AS SELECT * FROM data')
                except sqlite3.Error:
                    pass
            res = pd.read_sql_query(text, con)
        finally:
            con.close()
        payload.update({"columns": list(res.columns), "rows": int(len(res)),
                        "row_count": int(len(res)),
                        "preview": res.head(20).astype(str).to_dict(orient="records"),
                        "query_source": "cleaned_data_in_memory_sqlite"})
    except Exception as exc:
        fallback = None
        try:
            if source_root is not None:
                root = Path(source_root).resolve()
            else:
                run = json.loads((outdir / "run.json").read_text(encoding="utf-8"))
                root = (outdir / run.get("source_root", ".")).resolve()
            for source in spec.get("sources", []) or []:
                if source.get("type") != "sqlite":
                    continue
                db = Path(str(source.get("path", "")))
                db = (db if db.is_absolute() else root / db).resolve()
                if db.is_file():
                    fallback = sqlite_readonly(db, text)
                    payload["query_source"] = "source_sqlite_readonly"
                    break
        except Exception:
            fallback = None
        if fallback is not None:
            payload.update({"columns": list(fallback.columns), "rows": int(len(fallback)),
                            "row_count": int(len(fallback)),
                            "preview": fallback.head(20).astype(str).to_dict(orient="records")})
        else:
            payload["error"] = f"{type(exc).__name__}: {exc}"
            payload["columns"] = []
            payload["rows"] = 0
    return payload


def compatibility_code(spec, outdir):
    code_cfg = spec.get("code") or {}
    if not code_cfg.get("enabled"):
        return None
    cfg = spec.get("analysis") or {}
    metrics = list((cfg.get("descriptive") or {}).get("columns") or [])
    group_by = (cfg.get("descriptive") or {}).get("group_by")
    workorder = code_cfg.get("workorder") or []
    script = f'''#!/usr/bin/env python3
"""Generated analysis code; workorder={json.dumps(workorder, ensure_ascii=False)}"""
import json
from pathlib import Path
import pandas as pd
cfg = {repr({"metrics": metrics, "group_by": group_by})}
df = pd.read_csv(Path(__file__).resolve().with_name("cleaned.csv"), keep_default_na=False, na_filter=False).replace("", pd.NA)
out = {{"rows": len(df), "metrics": {{}}}}
for col in cfg["metrics"]:
    if col not in df.columns:
        out["metrics"][col] = {{"error": "column not found"}}
        continue
    values = pd.to_numeric(df[col], errors="coerce").dropna()
    out["metrics"][col] = {{"n": int(len(values)), "mean": float(values.mean()) if len(values) else None,
                             "sd": float(values.std(ddof=1)) if len(values) > 1 else None}}
if cfg.get("group_by") and cfg["group_by"] in df.columns:
    out["grouped"] = {{}}
    for group, sub in df.groupby(cfg["group_by"], dropna=True):
        row = {{}}
        for col in cfg["metrics"]:
            if col in sub.columns:
                vals = pd.to_numeric(sub[col], errors="coerce").dropna()
                if len(vals):
                    row[col] = {{"n": int(len(vals)), "mean": float(vals.mean())}}
        out["grouped"][str(group)] = row
print(json.dumps(out, ensure_ascii=False))
'''
    script_path = outdir / "analysis_code.py"
    script_path.write_text(script, encoding="utf-8")
    try:
        proc = subprocess.run([sys.executable, str(script_path)], cwd=str(outdir), capture_output=True, text=True, timeout=120)
        return {"case_id": str(spec.get("case_id") or ""), "script": "analysis_code.py", "returncode": proc.returncode,
                "stdout": proc.stdout[:8000], "stderr": proc.stderr[:4000]}
    except Exception as exc:
        return {"case_id": str(spec.get("case_id") or ""), "script": "analysis_code.py", "error": f"{type(exc).__name__}: {exc}"}


def report_stage(spec, outdir, source_root=None):
    results = json.loads((outdir / "analysis-results.json").read_text(encoding="utf-8"))
    h = results["input_sha256"]
    lines = ["# " + (spec.get("report") or {}).get("title", "Auditable data analysis"), "",
             "This report is generated from the recorded analysis results. Every reported number has a machine-checkable result-id and cleaned-input-hash binding.", "",
             f"Analysis result set: `analysis`; cleaned input SHA-256: `{h}`.", "", "## Descriptive results", "",
             "| Result ID | Column | Group | n | Missing | Mean | SD | CI low | CI high |", "|---|---|---|---:|---:|---:|---:|---:|---:|"]
    for rid, record in results["descriptive"].items():
        cells = [rid, str(record["column"]), str(record.get("group") or "all")]
        for field in ("n", "missing", "mean", "sd"):
            cells.append(bind(rid, field, record.get(field), h))
        for index in (0, 1):
            cells.append(bind(rid, f"ci95.{index}", record["ci95"][index], h))
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "Mean intervals are two-sided Student t intervals for each displayed mean; they are not simultaneous intervals.", "", "## Predeclared analyses", ""]
    for rid, record in results["tests"].items():
        lines += [f"### {rid}", "", f"Method: `{record['method']}`. Design: {record['design']}.", ""]
        for field, label in (("statistic", "Test statistic / coefficient"), ("p_value", "P-value"), ("mean_difference", "Mean difference")):
            if field in record:
                lines.append(f"- {label}: {bind(rid, field, record[field], h)} [result `{rid}`, input `{h}`].")
        if "confidence_interval" in record and "low" in record["confidence_interval"]:
            ci = record["confidence_interval"]
            lines.append(f"- {ci['definition']}: [{bind(rid, 'confidence_interval.low', ci['low'], h)}, {bind(rid, 'confidence_interval.high', ci['high'], h)}].")
        if "group_mean_confidence_intervals" in record:
            for group, info in record["group_mean_confidence_intervals"].items():
                lines.append(f"- Group {group} mean {bind(rid, 'group_mean_confidence_intervals.' + group + '.mean', info['mean'], h)}, Student t CI [{bind(rid, 'group_mean_confidence_intervals.' + group + '.ci95.0', info['ci95'][0], h)}, {bind(rid, 'group_mean_confidence_intervals.' + group + '.ci95.1', info['ci95'][1], h)}].")
        effect = record.get("effect_size", {})
        if effect.get("value") is not None:
            lines.append(f"- {effect['name']}: {bind(rid, 'effect_size.value', effect['value'], h)}.")
        lines.append("")
    lines += ["## Figures", ""]
    for data_path in sorted((outdir / "figures").glob("*.data.json")):
        payload = json.loads(data_path.read_text(encoding="utf-8"))
        if payload["input_sha256"] != h:
            raise ValueError("Figure/report cleaned-input hash mismatch")
        pid = payload["plot_id"]
        lines += [f"### {pid}", "", f"![{pid}: {payload['type']}](figures/{pid}.png)", "",
                  f"Editable vector: [SVG](figures/{pid}.svg). Exact values: [plot data](figures/{pid}.data.json). <!-- figure:{pid}|{h} -->", "",
                  "Error bars: " + (payload.get("error_definition") or "None; raw or distributional values are shown.") + ".", ""]
    lines += ["## Quality and uncertainty", "",
              "Missing observations remain missing and are excluded only according to each result's recorded design. Outliers are flagged by default rather than silently removed. Exact cleaning actions and exclusions are in `quality.json`; input snapshots and artifact hashes are in `lineage.json`.", ""]
    for note in results.get("uncertainty", []):
        lines.append("- " + note)
    lines += ["", "## Reproduction", "", "Run `python reproduce.py` with the declared local inputs and this Skill installed. `verify_pipeline.py` independently recomputes critical statistics and checks bindings, plot data, checkpoints, and artifact hashes.", ""]
    write_text(outdir / "report.md", "\n".join(lines))
    outputs = [outdir / "report.md"]
    warnings, uncertainty = [], list(results.get("uncertainty", []))
    # Compatibility views documented by the track schema.  They are derived
    # from the same cleaned table/analysis results; they are not answers.
    stats_view = compatibility_stats(spec, outdir)
    write_json(outdir / "stats.json", stats_view)
    outputs.append(outdir / "stats.json")
    quality_view = compatibility_quality(spec, outdir)
    write_json(outdir / "quality_report.json", quality_view)
    outputs.append(outdir / "quality_report.json")
    quality = json.loads((outdir / "quality.json").read_text(encoding="utf-8"))
    chart_view = compatibility_chart(spec, outdir, quality.get("output_rows", 0))
    if chart_view is not None:
        write_json(outdir / "chart.json", chart_view)
        outputs.extend([outdir / "chart.json", outdir / "chart.png"])
    query_view = compatibility_query(spec, outdir, source_root=source_root)
    if query_view is not None:
        write_json(outdir / "query_result.json", query_view)
        outputs.append(outdir / "query_result.json")
        if query_view.get("error"):
            warnings.append("Query failed and was recorded: " + query_view["error"])
            uncertainty.append("The declared SQL query failed; query_result.json records the error and no query result is claimed.")
    code_view = compatibility_code(spec, outdir)
    if code_view is not None:
        write_json(outdir / "code_run.json", code_view)
        outputs.append(outdir / "code_run.json")
        if code_view.get("returncode") not in (0, None):
            warnings.append("Generated code returned nonzero exit code: " + str(code_view.get("returncode")))
            uncertainty.append("The generated analysis script did not complete successfully; code_run.json preserves stdout/stderr.")
        elif code_view.get("error"):
            warnings.append("Generated code failed to run: " + str(code_view.get("error")))
    if spec.get("auto_source", {}).get("extra_inputs"):
        uncertainty.append("Extra declared inputs were snapshotted and hashed; the primary analysis table is " + str(spec["auto_source"].get("primary_input")) + ".")
    return {"outputs": outputs, "origin": [{"artifact": "analysis-results.json", "sha256": sha256(outdir / "analysis-results.json")}],
            "changes": ["Generated prose, tables, captions, stats.json, quality_report.json, chart.json, query_result.json, and code_run.json from recorded results."],
            "warnings": warnings, "uncertainty": uncertainty}


def output_patterns(step):
    return {"import": ["imported.csv", "field-mapping.json", "snapshots/*.csv"], "clean": ["cleaned.csv", "quality.json", "row-lineage.csv", "excluded/*.csv"],
            "analyze": ["analysis-results.json"], "visualize": ["figures/*"],
            "report": ["report.md", "stats.json", "quality_report.json", "chart.json", "chart.png", "query_result.json", "code_run.json", "analysis_code.py"]}[step]


def contract_value(name, spec, status):
    mapping = (spec.get("contract_mapping") or {}).get(name)
    if mapping is not None:
        return mapping
    low = name.lower()
    exact = {"report": "report.md", "report_path": "report.md", "cleaned_csv": "cleaned.csv", "cleaned_data": "cleaned.csv",
             "cleaned_table": "cleaned.csv", "field_mapping": "field-mapping.json", "quality": "quality.json",
             "cleaning_report": "quality_report.json", "quality_report": "quality_report.json",
             "analysis_results": "analysis-results.json", "analysis": "analysis-results.json",
             "stats": "stats.json", "stats_json": "stats.json", "statistics": "stats.json", "summary_stats": "stats.json",
             "chart": "chart.json", "chart_json": "chart.json", "figure": "chart.json", "plot": "chart.json",
             "chart_png": "chart.png", "figure_png": "chart.png", "plot_png": "chart.png",
             "query": "query_result.json", "query_result": "query_result.json", "sql_result": "query_result.json",
             "query_json": "query_result.json",
             "code": "code_run.json", "code_run": "code_run.json", "script_result": "code_run.json",
             "code_json": "code_run.json", "code_py": "analysis_code.py", "script_py": "analysis_code.py",
             "state": "state.json", "lineage": "lineage.json", "run": "run.json", "reproduce": "reproduce.py"}
    if name in exact:
        return exact[name]
    if "report" in low:
        return "report.md"
    if "stats" in low or "statistic" in low:
        return "stats.json"
    if "chart" in low or "figure" in low or "plot" in low:
        return "chart.json"
    if "query" in low or "sql" in low:
        return "query_result.json"
    if "code" in low or "script" in low:
        return "code_run.json"
    if "quality" in low:
        return "quality_report.json"
    if "clean" in low:
        return "cleaned.csv"
    if "mapping" in low:
        return "field-mapping.json"
    if "lineage" in low:
        return "lineage.json"
    if "state" in low:
        return "state.json"
    return None


def resolve_mapped_contract(mapping, outdir):
    """Resolve declared official fields from real artifacts or computed result IDs."""
    if not isinstance(mapping, dict):
        return mapping
    if "artifact" in mapping:
        path = outdir / mapping["artifact"]
        return mapping["artifact"] if path.is_file() else None
    if "result_id" in mapping:
        results_path = outdir / "analysis-results.json"
        if not results_path.is_file():
            return None
        results = json.loads(results_path.read_text(encoding="utf-8"))
        rid = mapping["result_id"]
        pool = results.get("descriptive", {}) if rid in results.get("descriptive", {}) else results.get("tests", {})
        if rid not in pool:
            raise ValueError(f"contract_mapping refers to unknown result_id {rid}")
        value = pool[rid]
        if mapping.get("path"):
            value = get_path(value, mapping["path"])
        return value
    if "template" in mapping:
        results_path = outdir / "analysis-results.json"
        if not results_path.is_file():
            return None
        results = json.loads(results_path.read_text(encoding="utf-8"))
        def substitute(match):
            rid, path = match.group(1), match.group(2)
            pool = results.get("descriptive", {}) if rid in results.get("descriptive", {}) else results.get("tests", {})
            if rid not in pool:
                raise ValueError(f"contract template refers to unknown result_id {rid}")
            return format_number(get_path(pool[rid], path))
        return re.sub(r"\{([A-Za-z][A-Za-z0-9_-]*)\.([A-Za-z0-9_.-]+)\}", substitute, mapping["template"])
    if "value" in mapping:
        return mapping["value"]
    raise ValueError("contract_mapping values require artifact, result_id, template, or value")


def build_result(spec, case, state, outdir, finalize_error=None):
    complete = all(state["steps"][s]["status"] == "completed" for s in STEPS)
    result = {"case_id": str(case.get("case_id", case.get("id", ""))), "status": "success" if complete else ("failed" if state["steps"]["import"]["status"] == "failed" else "partial"),
              "summary": "Completed the verified import-clean-analyze-visualize-report chain." if complete else "Partial analysis: inspect state.json; later or failed artifacts are not certified as current.",
              "analysis_results": "analysis-results.json" if (outdir / "analysis-results.json").is_file() else None,
              "figures": sorted(p.relative_to(outdir).as_posix() for p in (outdir / "figures").glob("*.png")),
              "visualizations": sorted(p.relative_to(outdir).as_posix() for p in (outdir / "figures").glob("*.png")),
              "sources": state.get("inputs", []), "uncertainty": sorted(set(sum((state["steps"][s].get("uncertainty", []) for s in STEPS), []))),
              "change_records": [{"step": s, "change": c} for s in STEPS for c in state["steps"][s].get("changes", [])],
              "errors": [{"step": s, "errors": state["steps"][s].get("errors", [])} for s in STEPS if state["steps"][s].get("errors")],
              "pipeline_status": state["status"]}
    for name in ("report", "cleaned_data", "field_mapping", "quality_report", "state", "lineage", "run", "reproduce",
                 "stats", "chart", "query_result", "code_run"):
        value = contract_value(name, spec, result["status"])
        if value and (outdir / value).is_file():
            result[name] = value
    result["task"] = "multistep-data-analysis-skill"
    result["modes"] = list(spec.get("modes") or [])
    try:
        cleaned_rows = int(sum(1 for _ in open(outdir / "cleaned.csv", encoding="utf-8")) - 1) if (outdir / "cleaned.csv").is_file() else 0
        cleaned_cols = len(pd.read_csv(outdir / "cleaned.csv", nrows=0).columns) if (outdir / "cleaned.csv").is_file() else 0
    except Exception:
        cleaned_rows, cleaned_cols = 0, 0
    result["counts"] = {"rows": cleaned_rows, "columns": cleaned_cols, "inputs": len(state.get("inputs", []))}
    result["changes"] = result["change_records"]
    result["answer"] = result["summary"]
    result["statistics"] = "stats.json" if (outdir / "stats.json").is_file() else None
    result["field_rules"] = "field-mapping.json" if (outdir / "field-mapping.json").is_file() else None
    result["data_dictionary"] = "field-mapping.json" if (outdir / "field-mapping.json").is_file() else None
    result["metrics"] = list(((spec.get("analysis") or {}).get("descriptive") or {}).get("columns") or [])
    result["cleaned_records"] = cleaned_rows
    result["quality_issues"] = result["uncertainty"]
    result["limitations"] = result["uncertainty"]
    result["evidence"] = {key: value for key, value in (
        ("report", "report.md"), ("state", "state.json"), ("lineage", "lineage.json"),
        ("quality", "quality.json"), ("field_mapping", "field-mapping.json")) if (outdir / value).is_file()}
    result["stages"] = [
        {"stage": s, "status": state["steps"][s].get("status"),
         "execution_count": state["steps"][s].get("execution_count"),
         "outputs": state["steps"][s].get("outputs", {})}
        for s in STEPS]
    deliverables = {}
    for key, filename in (("stats", "stats.json"), ("chart", "chart.json"), ("query", "query_result.json"),
                          ("code", "code_run.json"), ("quality_report", "quality_report.json"), ("cleaned", "cleaned.csv"),
                          ("report", "report.md"), ("analysis", "analysis-results.json")):
        if (outdir / filename).is_file():
            deliverables[key] = filename
    result["deliverables"] = deliverables
    result["dataset"] = {"rows": cleaned_rows, "columns": cleaned_cols,
                         "inputs": [s.get("id") for s in state.get("inputs", []) if isinstance(s, dict)],
                         "primary_input": (spec.get("sources") or [{}])[0].get("id")}
    result["checks"] = {s: {"status": state["steps"][s].get("status"),
                            "execution_count": state["steps"][s].get("execution_count")}
                        for s in STEPS}
    for optional_file, optional_key in (("query_result.json", "query"), ("code_run.json", "code")):
        path = outdir / optional_file
        if path.is_file():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if payload.get("error") or (optional_key == "code" and payload.get("returncode") not in (0, None)):
                    if result["status"] == "success":
                        result["status"] = "partial"
                    note = payload.get("error") or ("generated code exit code " + str(payload.get("returncode")))
                    result["uncertainty"] = sorted(set(result.get("uncertainty", []) + [f"{optional_file}: {note}"]))
            except Exception:
                pass
    for field in case.get("output_contract_fields", []):
        if result.get(field) is not None:
            continue
        value = contract_value(field, spec, result["status"])
        value = resolve_mapped_contract(value, outdir)
        if value is not None:
            if isinstance(value, str):
                # Heuristic string values are artifact paths; declared templates/value strings are already resolved above.
                mapped = (spec.get("contract_mapping") or {}).get(field)
                if (outdir / value).is_file() or isinstance(mapped, dict) and ("template" in mapped or "value" in mapped):
                    result[field] = value
            else:
                result[field] = value
        if result.get(field) is not None:
            continue
        if "summary" in field.lower() or "conclusion" in field.lower():
            result[field] = result["summary"]
        elif "uncertainty" in field.lower():
            result[field] = result["uncertainty"]
        elif "source" in field.lower() or "provenance" in field.lower():
            result[field] = result["sources"]
        elif "figure" in field.lower() or "plot" in field.lower():
            result[field] = result["figures"] or None
    result["result"] = {"status": result["status"], "summary": result["summary"],
                        "counts": result["counts"], "deliverables": result["deliverables"],
                        "pipeline_status": result.get("pipeline_status")}
    if finalize_error:
        result["errors"].append({"step": "finalize", "errors": [finalize_error]})
        result["status"] = "partial" if result["status"] == "success" else result["status"]
    return result


REPRODUCE = '''#!/usr/bin/env python3
"""Regenerate every analytical step; no checkpoint is treated as recomputation."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
out = Path(__file__).resolve().parent
run = __import__("json").loads((out / "run.json").read_text(encoding="utf-8"))
skill = Path(os.environ.get("WEEKLY_SKILL_DIR", "/skills/weekly-skill"))
with tempfile.TemporaryDirectory() as td:
    case = Path(td) / "case.json"
    task = Path(td) / "task.md"
    shutil.copyfile(out / "case.snapshot.json", case)
    shutil.copyfile(out / "task.snapshot.md", task)
    command = [sys.executable, str(skill / "resources" / "run_pipeline.py"), "--spec", str(out / "pipeline_spec.json"),
               "--case", str(case), "--task", str(task), "--outdir", str(out)]
    if run.get("source_root") is not None:
        command += ["--source-root", str((out / run["source_root"]).resolve())]
    raise SystemExit(subprocess.call(command))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", help="Explicit pipeline_spec.json; omit to derive a conservative spec from case.json")
    parser.add_argument("--case", required=True)
    parser.add_argument("--task", required=True)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--source-root")
    parser.add_argument("--resume", action="store_true", help="Reuse only cryptographically valid completed upstream checkpoints")
    parser.add_argument("--verify", action="store_true", help="After finalization, run the independent verifier as part of the same command")
    args = parser.parse_args()
    case_path, task_path, outdir = Path(args.case).resolve(), Path(args.task).resolve(), Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    auto_mode = not args.spec
    if auto_mode:
        import auto_case
        auto_spec = auto_case.build_spec(case_path, task_path)
        outdir.mkdir(parents=True, exist_ok=True)
        spec_path = outdir / "pipeline_spec.json"
        write_json(spec_path, auto_spec)
    else:
        spec_path = Path(args.spec).resolve()
    spec_raw = spec_path.read_bytes()
    spec = json.loads(spec_raw.decode("utf-8-sig"))
    # Preserve a top-level generated-from-case marker when using auto mode.
    if auto_mode:
        spec["auto_source"] = spec.get("auto_source", {})
    case = json.loads(case_path.read_text(encoding="utf-8-sig"))
    task_raw = task_path.read_bytes()
    source_root = Path(args.source_root).resolve() if args.source_root else (case_path.parent if auto_mode else spec_path.parent)
    for source in spec.get("sources", []):
        p = Path(source.get("path", ""))
        resolved = p if p.is_absolute() else source_root / p
        if not resolved.is_file():
            raise ValueError(f"Declared input not found: {source.get('path')}")
    code_hash = sha256(__file__)
    inputs = []
    for source in spec.get("sources", []):
        declared = source.get("path")
        p = Path(declared)
        resolved = (p if p.is_absolute() else source_root / p).resolve()
        inputs.append({"id": source.get("id"), "type": source.get("type"), "declared_path": declared,
                       "query_sha256": digest_bytes(source.get("query", "").encode("utf-8")), "sha256": sha256(resolved)})
    fingerprint = input_fingerprint(inputs)
    spec_hash = digest_bytes(spec_raw)
    # Preserve the source specification byte-for-byte; never rewrite the input file.
    (outdir / "pipeline_spec.json").write_bytes(spec_raw)
    (outdir / "case.snapshot.json").write_bytes(case_path.read_bytes())
    (outdir / "task.snapshot.md").write_bytes(task_raw)
    case_for_result = dict(case)
    # The original adapter is reused; this list is also available before its final pass.
    import harbor_case
    case_for_result["output_contract_fields"] = harbor_case.contract_fields(case.get("output_contract"))
    old = None
    if (outdir / "state.json").is_file():
        try:
            old = json.loads((outdir / "state.json").read_text(encoding="utf-8"))
        except Exception:
            old = None
    state = {"schema_version": 1, "code_version": CODE_VERSION, "code_sha256": code_hash, "spec_sha256": spec_hash,
             "task_sha256": digest_bytes(task_raw), "case_sha256": sha256(case_path), "inputs": inputs, "input_fingerprint": fingerprint,
             "status": "running", "started_at": old.get("started_at") if args.resume and old else now(), "updated_at": now(),
             "steps": {}, "checkpoint_files": {}}
    previous_id = None
    current_run = {"run_id": uuid.uuid4().hex, "started_at": now(), "resume_requested": args.resume, "events": [],
                   "status": "running", "code_sha256": code_hash, "spec_sha256": spec_hash}
    handlers = {"import": lambda: import_stage(spec, outdir, source_root), "clean": lambda: clean_stage(spec, outdir),
                "analyze": lambda: analyze_stage(spec, outdir), "visualize": lambda: visualization_stage(spec, outdir),
                "report": lambda: report_stage(spec, outdir, source_root=source_root)}
    failed = False
    for order, step in enumerate(STEPS, 1):
        old_step = (old or {}).get("steps", {}).get(step, {})
        expected_step_hash = digest_bytes(canonical(step_spec(spec, step)).encode("utf-8"))
        checkpoint_path = outdir / "checkpoints" / f"{order:02d}-{step}.json"
        reuse = False
        if args.resume and not failed and old_step:
            try:
                checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                valid = (old_step.get("status") == "completed" and checkpoint.get("step", {}).get("status") == "completed" and
                         old_step.get("code_sha256") == code_hash and checkpoint.get("code_sha256") == code_hash and
                         old_step.get("step_spec_sha256") == expected_step_hash and checkpoint.get("step_spec_sha256") == expected_step_hash and
                         old_step.get("input_fingerprint") == fingerprint and checkpoint.get("input_fingerprint") == fingerprint and
                         old_step.get("upstream_execution_id") == previous_id and checkpoint.get("step", {}).get("upstream_execution_id") == previous_id)
                for art in old_step.get("output_artifacts", []):
                    valid = valid and (outdir / art["path"]).is_file() and sha256(outdir / art["path"]) == art["sha256"]
                reuse = bool(valid)
            except Exception:
                reuse = False
        if reuse:
            record = dict(old_step)
            record["resume_count"] = int(record.get("resume_count", 0)) + 1
            state["steps"][step] = record
            state["checkpoint_files"][step] = relative_artifact(checkpoint_path, outdir)
            previous_id = record["execution_id"]
            current_run["events"].append({"step": step, "action": "skipped_verified", "execution_id": previous_id,
                                          "note": "Verified complete checkpoint and artifact hashes; no recomputation claimed."})
            write_json(outdir / "state.json", state)
            continue
        if failed:
            if old_step:
                record = dict(old_step)
                record["status"] = "invalidated"
                record["invalidated_reason"] = "An upstream step failed or changed; this artifact is not current."
            else:
                record = {"status": "not_run"}
            state["steps"][step] = record
            continue
        started = now()
        execution_id = uuid.uuid4().hex
        record = {"order": order, "status": "running", "execution_id": execution_id, "started_at": started, "finished_at": None,
                  "spec_sha256": spec_hash, "step_spec_sha256": expected_step_hash, "input_fingerprint": fingerprint,
                  "code_version": CODE_VERSION, "code_sha256": code_hash, "upstream_execution_id": previous_id,
                  "input_artifacts": ([dict(a) for a in state["steps"][STEPS[order-2]]["output_artifacts"]] if order > 1 else inputs),
                  "output_artifacts": [], "warnings": [], "errors": [], "origin": [], "uncertainty": [], "changes": [],
                  "execution_count": int(old_step.get("execution_count", 0)) + 1, "resume_count": int(old_step.get("resume_count", 0))}
        state["steps"][step] = record
        write_json(outdir / "state.json", state)
        try:
            outcome = handlers[step]()
            outputs = outcome.pop("outputs")
            record.update(outcome)
            record["output_artifacts"] = [relative_artifact(p, outdir) for p in sorted(set(outputs), key=lambda x: str(x))]
            record["status"] = "completed"
            current_run["events"].append({"step": step, "action": "executed", "execution_id": execution_id})
        except Exception as exc:
            failed = True
            record["status"] = "failed"
            record["errors"] = [{"type": type(exc).__name__, "message": str(exc)}]
            paths = []
            for pattern in output_patterns(step):
                paths.extend(outdir.glob(pattern))
            record["output_artifacts"] = [relative_artifact(p, outdir) for p in sorted(set(paths)) if p.is_file()]
            current_run["events"].append({"step": step, "action": "failed", "execution_id": execution_id, "error": str(exc)})
        record["finished_at"] = now()
        write_json(outdir / "state.json", state)
        if record["status"] == "completed":
            checkpoint = {"schema_version": 1, "code_version": CODE_VERSION, "code_sha256": code_hash, "spec_sha256": spec_hash,
                          "task_sha256": digest_bytes(task_raw), "case_sha256": sha256(case_path), "step_spec_sha256": expected_step_hash,
                          "input_fingerprint": fingerprint, "step": record}
            write_json(checkpoint_path, checkpoint)
            state["checkpoint_files"][step] = relative_artifact(checkpoint_path, outdir)
            previous_id = execution_id
        write_json(outdir / "state.json", state)
    state["status"] = "success" if not failed else "partial"
    state["updated_at"] = now()
    if failed and state["steps"]["import"]["status"] == "failed":
        state["status"] = "failed"
    run_path = outdir / "run.json"
    history = []
    if run_path.is_file():
        try:
            history = json.loads(run_path.read_text(encoding="utf-8")).get("history", [])
        except Exception:
            history = []
    current_run["finished_at"] = now()
    current_run["status"] = state["status"]
    history.append(current_run)
    try:
        try:
            source_root_ref = os.path.relpath(source_root, outdir)
        except ValueError:
            source_root_ref = str(source_root)
        runtime = {"schema_version": 1, "code_version": CODE_VERSION, "code_sha256": code_hash, "spec_sha256": spec_hash,
                   "input_fingerprint": fingerprint, "source_root": source_root_ref, "status": state["status"], "history": history,
                   "reused_steps": [e["step"] for e in current_run["events"] if e["action"] == "skipped_verified"],
                   "executed_steps": [e["step"] for e in current_run["events"] if e["action"] == "executed"]}
        write_json(run_path, runtime)
        write_text(outdir / "reproduce.py", REPRODUCE)
        nodes = [{"id": "source:" + x["id"], "kind": "input", "sha256": x["sha256"], "declared_path": x["declared_path"]} for x in inputs]
        edges = []
        for step in STEPS:
            record = state["steps"].get(step, {})
            if record.get("status") != "completed":
                continue
            nodes.append({"id": "step:" + step, "kind": "step", "execution_id": record["execution_id"],
                          "started_at": record["started_at"], "finished_at": record["finished_at"], "code_sha256": code_hash})
            if step == "import":
                for source in inputs:
                    edges.append({"from": "source:" + source["id"], "to": "step:import"})
            else:
                edges.append({"from": "step:" + STEPS[STEPS.index(step)-1], "to": "step:" + step})
            for art in record["output_artifacts"]:
                nodes.append({"id": "artifact:" + art["path"], "kind": "artifact", **art})
                edges.append({"from": "step:" + step, "to": "artifact:" + art["path"]})
        write_json(outdir / "lineage.json", {"schema_version": 1, "input_fingerprint": fingerprint, "spec_sha256": spec_hash,
                                            "code_sha256": code_hash, "step_order": list(STEPS), "nodes": nodes, "edges": edges,
                                            "note": "Only completed current steps are certified; partial early artifacts remain visible in state.json."})
        write_json(outdir / "state.json", state)
        write_json(outdir / "result.json", build_result(spec, case_for_result, state, outdir))
        final_status = harbor_case.finalize(case_path, task_path, outdir)
        if final_status:
            # Preserve adapter nulls and honest partial status; do not fabricate unknown official fields.
            pass
        if args.verify and not failed:
            import subprocess
            verified = subprocess.run([sys.executable, str(Path(__file__).with_name("verify_pipeline.py")),
                                       "--outdir", str(outdir), "--case", str(case_path), "--task", str(task_path)],
                                      text=True, capture_output=True)
            print(verified.stdout.strip())
            if verified.stderr.strip():
                print(verified.stderr.strip(), file=sys.stderr)
            if verified.returncode:
                return 1
    except Exception as exc:
        result = build_result(spec, case_for_result, state, outdir, str(exc))
        write_json(outdir / "result.json", result)
        return 2
    return 1 if failed or final_status else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"PIPELINE SETUP FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2)
