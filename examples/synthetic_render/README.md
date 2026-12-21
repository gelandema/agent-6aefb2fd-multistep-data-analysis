# SYNTHETIC rendered-output directory

This directory is the documented destination for a local demonstration output.
Binary or generated deliverables are intentionally **not** bundled in the text-only
submission. Generate them from the synthetic input with:

```bash
python resources/run_pipeline.py \
  --spec examples/synthetic_input/pipeline_spec.json \
  --case examples/synthetic_input/case.json \
  --task examples/synthetic_input/task.md \
  --outdir examples/synthetic_render \
  --verify
```

The run creates text artifacts (`report.md`, `analysis-results.json`,
`quality.json`, `field-mapping.json`, `cleaned.csv`, `state.json`, `lineage.json`,
`run.json`, `pipeline_spec.json`, `result.json`, per-step checkpoints and
`figures/*.svg` / `figures/*.data.json`) plus generated `figures/*.png`.
All inputs here are synthetic; this directory is an interface example, not an
official case answer.
