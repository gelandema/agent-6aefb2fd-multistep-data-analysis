---
name: weekly-skill
description: 本地执行可复核的科研数据导入、显式清洗、预声明统计（含 OLS、Welch/Student t、Mann-Whitney、ANOVA/Kruskal、卡方与相关）、SVG/300dpi PNG 可视化和数字绑定报告；支持 CSV/TSV/SQLite 只读查询、逐步 checkpoint 断点恢复、集成独立篡改检查与官方 output_contract 动态定稿。
---

# 多步骤科研数据分析

## 先读任务，不猜案例

读取真实 `/input/case.json`、`/input/task.md`、数据字典和全部实际材料。官方任务与 `output_contract` 优先；按字段语义选用 Concrete、Iris、Wine 或 SQLite 中的真实数据，不根据名称预设列，不下载数据，不套用合成答案。先交付可运行链，再补充说明，不把时间花在复杂计划表上。

正常工作流只有下列 **2 条命令**，`SKILL_DIR=/skills/weekly-skill` 是平台安装路径。

### 1. 盘点真实输入和动态合同

```bash
python "$SKILL_DIR/resources/harbor_case.py" inspect --case /input/case.json --task /input/task.md --out /app/work/context.json
```

同时读取原任务、字典和 `context.json`。完成要求写作 `/app/work/pipeline_spec.json`；完整 schema 见 `README.md`，可参照 `examples/synthetic_input/pipeline_spec.json` 的接口而非其数字。

### 2. 执行或恢复五步链并独立复核

```bash
python "$SKILL_DIR/resources/run_pipeline.py" --spec /app/work/pipeline_spec.json --case /input/case.json --task /input/task.md --outdir /app/output --resume --verify
```

首次执行可省略 `--resume`。`--verify` 在同一次运行中调用独立 `verify_pipeline.py`，只有 `VERIFY PASS` 才表示结构、哈希、checkpoint、清洗账、关键统计、图数据和报告绑定均完整；它不保证科学设计适合实际任务，agent 仍须检查设计和结论。非零退出必须读取 `state.json`、错误和 verifier 输出：修复 spec 后再次用 `--resume --verify`，不能把失败说成成功。仅验证完整的 checkpoint 会复用；其日志是 `skipped_verified`，不是重新计算。输入、该步 spec、代码或上游 execution ID 变化会使下游失效。中途失败保留已完成步骤和该步 early artifacts。

运行器已经调用同一 `harbor_case.py finalize` 适配器；逐字段核对官方 `output_contract`，不要另造固定合同替代。需要特殊字段时，在 spec 的 `contract_mapping` 用真实 `{artifact:...}`、`{result_id:...,path:...}` 或 `{template:...}` 绑定后恢复运行。未知值保留 `null` 并说明；finalize 返回 1 表示合同未完成，不得编值消错。需要单独诊断时仍可直接运行 `harbor_case.py finalize` 与 `verify_pipeline.py`。

## 必交付产物

`/app/output` 至少含 `cleaned.csv`、`field-mapping.json`、`quality.json`、`analysis-results.json`、真实 SVG 与 PNG、`report.md`、`state.json`、`lineage.json`、`run.json`、`reproduce.py`、`result.json`、`pipeline_spec.json` 和逐步 checkpoint。

- `quality.json` 逐步记录行数、缺失、排除原因、证据文件与来源；缺失不默认填零，异常默认仅 flag。
- 统计必须在 `analysis` 预先声明。设计不符、空表、缺列、重复 join key、未对齐 key 或不明确单位直接失败；不能看到结果后换方法。
- 报告数字由结果 ID 生成，`bind` 注释绑定 cleaned-input hash；正文、表格和图注不得手工回填数字。
- `result.json` 保留正确 `case_id`、官方字段、状态、来源、不确定性、变更和真实产物哈希。材料限制写 `partial/failed`，不要伪造正式结果。

## 选择规则与边界

- 源只能为本地 CSV/TSV 或现有 SQLite 文件；SQL 仅一条只读 SELECT/WITH...SELECT，URI `mode=ro` 加 authorizer 双重限制。
- 多表必须显式映射 canonical 字段，并以无重复、无缺失、完全对齐的字符串表示主键一对一 join；不模糊匹配。多对多、层级或不等键集需要另建可信键，不可静默笛卡尔展开。
- 清洗按数组顺序执行；duplicate 仅整行精确重复，keep first 并保留理由。筛选条件中的缺失不通过。单位转换需要 Decimal factor/from/to，冲突单位报错。
- Welch/Student t、Mann-Whitney 仅两独立组；paired t 需 pair+condition 唯一键；ANOVA/Kruskal 为独立 one-way；相关和 OLS 使用完整成对值；chi-square 需至少 2x2 列联表。正态性/方差检查是诊断，不替代设计判断；Mann-Whitney 不自动解释为中位数检验；OLS 是内样本、非因果、未惩罚回归，需检查残差、共线性与影响点。探索性多重检验不作因果结论。
- 图支持 scatter、hist、box、grouped bar。 grouped bar 只画均值及明确的双侧 Student t 95% CI；单样本区间未定义，不伪装为零测量误差。

仅本地合成接口示例与最小说明位于 `examples/` 和 `README.md`；正式 UCI 案例只在平台运行时处理。19 项合成测试（含 resume、恢复、失效、SQLite 拒绝写、四类新增统计方法与篡改）可用 `python resources/selftest.py` 重跑。`benchmark/results/ablation_v1_0_vs_v1_1.json` 记录本地工程消融，不是官方分数。
