# SUBMISSION

## 好任务

科研数据交付常停在“一个结论和一张截图”：重复记录为什么删除、缺失是否被当成零、单位如何换、统计设计与图是否同源难以回查，中途失败又迫使从头重跑。此 Skill 将真实高频的导入、清洗、分析、可视化和报告串成多步证据链，重点不是复杂计划界面，而是让每个数字、排除行、图值与输入 hash 都能复核。

## 好作品

Agent 先读实际 task、数据字典、case output_contract；标准题面可直接运行自动适配命令，由 `auto_case.py` 把 `modes`、`inputs`、`dictionary`、`rules`、`units`、`metrics`、`group_by`、`chart`、`query`、`workorder` 转成带来源定位的 `pipeline_spec.json`，证据不足仍拒绝猜值；复杂任务仍可显式编写 spec。运行器支持本地 CSV/TSV（编码审计）、SQLite 只读 SELECT、多表显式映射和严格一对一主键 join（显式声明时可软对账并记录未匹配行）；清洗提供 sentinel→missing、精确/显式键重复删除、筛选、显式 zero/mean/median 填补、单位列 Decimal 转换、异常值 flag/cap/drop 和显式 backfill，并记录每一步行数与排除证据。

分析按任务预声明描述统计、Welch/Student t、Mann-Whitney、配对 t、ANOVA/Kruskal、卡方、Pearson/Spearman 和 simple OLS，输出相应效应量、CI 与设计边界。scatter/line/hist/box/grouped_bar 实际生成 SVG、300dpi PNG 和真实图数据；报告正文、表格、图注从结果 ID 自动回填。自动适配还生成与固定题面兼容的 `stats.json`、`quality_report.json`、`chart.json`、`query_result.json`、`code_run.json`，并真实执行 SQL 与生成代码；查询/代码失败写入错误并保持 partial。逐步 state/checkpoint 保存输入、代码、上下游 execution ID、产物 hash、质量账和异常；resume 不冒充重算，spec/输入/上游变化使下游失效。独立 verifier 复算关键结果并拒绝陈旧 checkpoint、报告/state 篡改。正常流程用两条命令完成 inspect 与 run（可省略 spec 自动适配）；`--verify` 在同一次运行内调用独立 verifier。动态合同直接复用 Harbor 适配器定稿。

调用与完整 spec 见 `SKILL.md`、`README.md`。合成最小输入位于 `examples/synthetic_input/`；`examples/synthetic_render/` 只保留生成的接口说明，实际渲染产物由示例命令生成，不作为预生成正式答案捆绑。不含 UCI 正式案例答案。

## 好效果

本地实际运行 23 项 synthetic 测试，23 通过、0 失败、0 error；覆盖递归多文件自动 case 适配（CSV/SQLite/XLSX、兼容输出、SQL 查询和真实代码执行）、软对账 join、十类统计和五类图、resume 不重复、分析失败修复恢复、输入/清洗规则变化的下游失效、一对一 TSV/CSV join、重复 key 拒绝、missing 不转零、Welch/图/报告一致、SQLite SELECT 与写拒绝、空表/缺列、report/state 篡改、陈旧 checkpoint、Decimal 账和配对设计失败。`benchmark/results/ablation_v1_0_vs_v1_1.json` 记录公开基线提交 `b9f9024` 对当前树的本地合成消融：四个新增统计方法从拒绝到完整链通过、`--verify` 从拒绝到成功、正常命令 `4→2`、缺失示例路径补齐；这是工程证据，不是官方分数。复用 `harbor_case.py` selftest 亦通过。机器可读结果见 `TEST-RESULTS.json`。

本任务未加载固定 UCI 正式数据进行本地测试，也不声称基础 Agent 对照胜率或平台分数；这些须由官方运行时给出。已知边界是一对一 join、内存内处理、显式编码、常规单因素/配对设计与 simple OLS，以及无外部密钥时不能防御同时改全套代码和产物的攻击。公开作品地址见 `GITHUB_URL.txt`。
