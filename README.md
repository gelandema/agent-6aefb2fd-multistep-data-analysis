# 多步骤数据分析 Skill（本地、可复核）

## 用途与运行环境

把本地科研表格或现有 SQLite 查询推进到“导入 → 清洗 → 分析 → 可视化 → 报告”的一条真实链，并保留可执行证据。适用于明确的单表或一对一主键整合、长表组间/配对分析和常见分布图。官方 `/input/case.json`、`task.md` 与数据字典始终优先于示例。

仅使用 Python 标准库及已有 numpy、pandas、scipy、matplotlib；无网络请求、安装器或外部服务。本地回归环境为 Python 3.12.14、numpy 2.5.3、pandas 3.1.2、scipy 1.18.1；版本写入每次分析结果，图数据记录 matplotlib 版本。固定 UCI Concrete/Iris/Wine 只由官方运行时提供，本提交不含正式数据或答案。

## 最小合成示例

`examples/synthetic_input/` 是明确标记 SYNTHETIC 的公开接口示例；`examples/synthetic_render/` 是文档约定的本地演示输出目录，文本型提交只保留 `README.md`，不捆绑生成的 SVG/300dpi PNG，也不是正式案例输出。复跑（Skill 根目录）可用两条正常命令：

```bash
python resources/harbor_case.py inspect --case examples/synthetic_input/case.json --task examples/synthetic_input/task.md --out context.json
python resources/run_pipeline.py --case examples/synthetic_input/case.json --task examples/synthetic_input/task.md --outdir work-output --verify
```

第二条命令在省略 `--spec` 时由 `auto_case.py` 从实际 `case.json` 的 `modes`、`inputs`、`dictionary`、`rules`、`units`、`metrics`、`group_by`、`chart`、`query`、`workorder` 生成声明式 `pipeline_spec.json`；它递归发现输入目录中的 CSV/TSV/SQLite/XLSX，支持同一快照多格式文件、嵌套 materials 目录、多表 SQLite 最大表选择与 `species/class/cultivar` 分组推断，并把候选与选择写入 `auto_source.input_selection`。也显式支持 `--spec examples/synthetic_input/pipeline_spec.json` 复跑完整手动 spec 接口。`--verify` 在同一次运行中调用独立 verifier；也可以单独运行 `verify_pipeline.py --outdir work-output --case ... --task ...` 诊断。相对源路径默认相对 spec 所在目录；也可用 `--source-root DIR` 显式指定。两条正常官方命令流程见 `SKILL.md`。

## pipeline_spec.json 接口

### 输入、映射、join

```json
{
  "version": 1,
  "sources": [
    {"id": "obs", "type": "csv", "path": "observations.csv"},
    {"id": "meta", "type": "sqlite", "path": "study.sqlite", "query": "SELECT sample_id, arm FROM metadata"}
  ],
  "field_mapping": {
    "obs": {"id": "sample", "value": {"column": "response", "unit": "g", "semantic": "mass"}},
    "meta": {"meta_id": "sample_id", "arm": "arm"}
  },
  "joins": [{"left": "obs", "right": "meta", "left_key": "id", "right_key": "meta_id", "output": "joined"}],
  "output_table": "joined"
}
```

- `type` 为 `csv`、`tsv` 或 `sqlite`；CSV 默认自动尝试utf-8/utf-16/gb18030/cp1252/latin-1并拒绝含替换符或 NUL 的解码，也可用 `encoding` 明确声明。导入保留原始字符串和空单元格，另存 raw snapshot。
- SQLite 必须 `query`，只允许一条 SELECT 或 WITH...SELECT。连接采用 `mode=ro`、`query_only` 和 authorizer，写语句、PRAGMA 注入、附件等拒绝；数据库文件本身纳入输入 hash。
- 单表未给 mapping 时使用源字段恒等映射；多表每个源必须显式映射。mapping 的键是 canonical 字段，字符串值是源列；对象可附 `unit/semantic`。
- 默认 join 要求 key 无缺失/无重复且两侧 key 集完全一致，以大小写敏感的精确字符串表示一对一 join，不 trim、不模糊匹配；映射后字段碰撞会报错。显式声明 `how=left`、`how=inner_drop` 或 `drop_unmatched=true` 时按软对账 join 执行，未匹配/缺失 key 行只在 `field-mapping.json` 的 `join_outcomes` 记录数量后排除，不静默丢弃；多对多和近似匹配仍拒绝。

### 清洗（按声明顺序）

`cleaning` 是动作对象数组：

| action | 必要参数与行为 |
|---|---|
| `sentinel_to_missing` | `column`, `sentinels` 数组；精确匹配，不去空格/改大小写；缺失不置零。 |
| `drop_exact_duplicates` | 所有映射字段完全一致才 keep first；`reason` 写入 ledger，源行号不参与比较；排除行另存证据。 |
| `drop_duplicate_keys` | `columns` 显式键列 keep first；缺失 key 行保留并计数，不按 NaN 误判重复。 |
| `impute_missing` | 仅显式声明时使用，`column`, `method=zero/mean/median/constant`；记录填补前后缺失数，`zero` 不会静默作用于未声明字段。 |
| `filter` | `column`, `op`, `value`；`== != > >= < <= in not_in is_missing not_missing`。比较中的 missing 不通过。 |
| `convert_unit` | `column`, `factor`, `from`, `to`, 可选 `offset`；每个非缺失值用 `Decimal(str)` 的仿射规则转换，与 mapping 单位冲突时失败。 |
| `convert_unit_by_column` | `column`, `unit_column`, `factors`, `to`, 可选 `offsets`；逐行查显式因子，未知单位或零因子失败。 |
| `convert_type` | `column`, `type`：`float/int/string/boolean/datetime`；错误显式失败，datetime 可给 `format`。 |
| `flag_outliers` | `column`, `method=iqr/zscore`, 可选 `outlier_action=flag/cap/drop`；IQR 可选 `k`，zscore 可选 `threshold`。默认只 flag；cap/drop 写 ledger 和证据。 |
| `backfill` | 仅 case 明确声明时使用，`column`, `by`, `method=group_mean/group_median/group_first/ffill/bfill`；没有声明不猜测填补。 |

任何行数变化写 `rows_before/rows_after/rows_excluded`、排除原因及 CSV 证据。`row-lineage.csv` 将 cleaned CSV 行回指 imported CSV 原始行。类型/单位转换保留 missing；缺失分析按结果各自记录成对或完整观测排除。

### 预先声明统计

```json
"analysis": {
  "alpha": 0.05,
  "descriptive": {"columns": ["value"], "group_by": "arm"},
  "tests": [
    {"id": "welch_main", "method": "welch_t", "group": "arm", "value": "value", "groups": ["control", "treated"]},
    {"id": "pre_post", "method": "paired_t", "pair": "subject", "group": "time", "value": "value", "groups": ["pre", "post"]},
    {"id": "three_arms", "method": "anova", "group": "arm", "value": "value", "groups": ["A", "B", "C"]},
    {"id": "rank_check", "method": "kruskal", "group": "arm", "value": "value", "groups": ["A", "B", "C"]},
    {"id": "association", "method": "pearson", "x": "dose", "y": "value"},
    {"id": "monotone", "method": "spearman", "x": "dose", "y": "value"}
  ]
}
```

只声明任务实际需要的检验，不必机械地执行全部方法。描述统计含 n/missing/mean/sd/quantiles/median/range 和均值 Student t CI。

| 方法 | 设计拒绝条件 | 效应量和区间 |
|---|---|---|
| Welch t | 非两独立组、任一组 n<2、总方差零 | 均值差 Welch-Satterthwaite CI、Cohen d、Hedges g 小样本修正 |
| Student t | 非两独立组、任一组 n<2、总方差零 | 等方差假设下均值差合并方差 t CI、Hedges g；明确声明等方差模型 |
| Mann-Whitney | 非两独立组、任一组 n<2 | U 统计量、秩双列相关；不自动解释为中位数检验，不制造效应 CI |
| paired t | pair-condition 重复、非两条件、完整对<2、差值方差零 | 对内均值差 t CI、Cohen dz；记录不完整对排除 |
| one-way ANOVA | <2 组或任一组 n<2 | eta squared、各组均值 t CI、Shapiro/Levene 诊断 |
| Kruskal | <2 组或任一组 n<2 | epsilon squared、各组描述 CI；不据此声称分布形状相同 |
| Pearson/Spearman | 完整对<3或常量列 | 相关系数及近似 Fisher-z CI；Spearman 明确标为近似 |
| OLS simple | 完整对<3 或常量列 | 斜率、截距、slope SE/t/CI、R-squared；内样本、非因果，不替代残差/影响检查 |
| chi-square | 观测列联表小于 2x2 | 无连续性校正 Pearson chi-square、Cramér V、期望频数与近似适用性诊断 |

所有方法连同参数在执行前写入结果；即使分析中途失败也保留已完成描述结果。设计的独立性不能只靠 p 值证明；多重检验默认标为探索性，不自动宣称已控制 FDR。

### 图与数字绑定

`plots` 数组每项需唯一 `id` 和 `type`：

- scatter：`x`, `y`, 可选 `group`；
- line：`x`, `y`, 可选 `group`（按 x 排序后绘线并保存精确顺序）；
- hist：`value`（或 `x`）、可选 `group`, `bins`；
- box：`value`（或 `y`）、可选 `group`；
- grouped_bar：`x`, `y`, 可选 `group`, `error=ci95`。

同一 figure 保存 `.svg`、300dpi `.png` 和 `.data.json`。后者保存真实散点位置、hist 数据/边界、box 样本或 bar 均值/n/CI。Grouped bar 误差线定义为每组均值的双侧 Student t 95% CI；n=1 区间未定义，不误标为 SD/SEM 或测量误差。

`report.md` 由结果对象生成。数字形如 `0.01 <!-- bind:result_id|field.path|cleaned_sha256 -->`；图注有 figure ID/hash。不要手改这些数字；修改 spec 后重跑整条受影响链。

### 动态官方 output_contract 与固定题面兼容视图

自动 case 适配同时输出固定题面文档约定的 `stats.json`（`stats{column}` 与 `_grouped_by`，同时保留原始列名别名）、`quality_report.json`、`chart.json`/`chart.png`、`query_result.json`、`code_run.json`，以及 `result.json` 的 `modes`、`counts`、`deliverables`；这些值均由 cleaned 表/真实执行生成。SQL 查询在内存只读连接中执行并同时暴露规范化列名与原始列名；失败时若输入为 SQLite 会再用真实只读数据库尝试并记录来源，仍失败则写入 `query_result.json` 并保持 partial。生成的分析代码会真实运行并保存 stdout/stderr/returncode。通用 artifact 字段自动绑定。任务特有字段在顶层 `contract_mapping` 声明，键名必须来自实际 `case.json`：

```json
"contract_mapping": {
  "primary_p": {"result_id": "welch_main", "path": "p_value"},
  "main_csv": {"artifact": "cleaned.csv"},
  "short_answer": {"template": "Mean difference {welch_main.mean_difference}; p={welch_main.p_value}."}
}
```

`template` 只能回填真实结果 ID 的 `{result_id.field.path}`；不能用预制正式答案代替执行。`value` 可用于任务要求的非数字静态标识，未知/无法判断字段仍应为 `null` 并保持 partial。适配器最终生成官方字段列表、未决字段、输入来源和产物 hash。

## checkpoint、失败恢复与复现

步骤固定为 import、clean、analyze、visualize、report。每步记录 spec/input/code hash、上游 execution ID、起止时间、输入输出 artifact hash、warnings/errors、origin、uncertainty、changes、实际执行次数和恢复次数。

- `--resume` 只复用 completed、逐步 spec 相同、输入/代码相同、上游 ID 连续且所有输出 hash 匹配的 checkpoint；在 `run.json` 标 `skipped_verified`，不增加 execution count。
- 某步 spec 改变只保留有效上游；其新 execution ID 使全部下游失效。原始输入变化使 import 及全部下游重算。分析失败修复后可重用 import/clean。
- 失败保存可用 raw snapshot、清洗表、描述统计或已渲染图；`state.json` 标明失败/未运行/失效。旧产物不等于当前成功证据。
- `reproduce.py` 不使用 resume，重新计算各步；需要原声明本地输入仍存在，并设置 `WEEKLY_SKILL_DIR`（默认 `/skills/weekly-skill`）。case/task 使用输出中的字节快照，在临时目录交给适配器。

## 独立验证与质量边界

```bash
python resources/selftest.py
python resources/harbor_case.py selftest
```

自检合成 23 个端到端/负向测试（含递归多文件自动 case 适配、CSV/TSV/SQLite/XLSX、兼容输出、代码/SQL 执行与软对账 join）；证据见 `TEST-RESULTS.json`。`benchmark/results/ablation_v1_0_vs_v1_1.json` 记录公开基线提交 `b9f9024` 对当前树的本地合成消融：4 个新增统计方法从不可运行到完整链并核验通过，`--verify` 参数从拒绝到成功，正常命令 `4→2`，缺失的 `examples/synthetic_render/` 路径被补齐；这些是工程证据，不是官方分数。独立 verifier 不导入运行器，复算关键描述统计、检验和图值，检查 300dpi pHYs、SVG XML、清洗排除账、步序/checkpoint、result 合同/产物 hash 和报告绑定。`VERIFY PASS` 不是对科学因果设计的自动批准。

安全边界：这是内容完整性复核，不是带密钥的数字签名；若攻击者同时改所有产物及验证代码，本工具无法提供外部信任根。数据规模受本地内存和 900 秒平台预算限制；当前 join 仅一对一，编码需显式可解，不支持插补、模糊实体解析、复杂重复测量混合模型、自动多重校正或自动因果推断。

公开仓库为 `https://github.com/gelandema/agent-6aefb2fd-multistep-data-analysis`，入口见 `GITHUB_URL.txt`。
