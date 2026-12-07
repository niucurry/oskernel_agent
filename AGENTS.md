# Agent notes

## Experiment acceptance and reuse (user preference, 2026-11-26)

- 实验和代码不要求绝对完美。验收标准是：基本功能完整，没有已知且明显影响结果的错误；不要追求无限加固、全指标领先或一次补齐顶刊所需的全部证据。
- 优先复用已有源码快照、原始请求/回答、读取回执和有效结果。优先离线修正评分、统计和报告；只有修复实际影响模型执行轨迹或已有结果不可用时，才考虑必要的补跑。
- 冻结归档保持不变。原始分数、纠错后的重评分、修复后的补跑必须分别标注；不要修改旧哈希、伪装模型回答或静默混合不同版本的结果。
- 对读取覆盖范围有限、模型偶发误判、单次重复、少量未复核发现等限制，能如实披露且不破坏本次比较时，不作为无限扩展任务或全量重跑的理由。
- 停止条件：本次修复相关测试通过，必要的免费端到端演练通过，已知重大问题已修复或被明确隔离，复用/补跑来源可追溯。达到后交付，不继续扩展非必要功能。
- 研究成果与总索引：`docs/research/README.md`（主成果报告：`docs/research/s1-m1-dual-self-consistency-2026-11-29.md`）。

## Workspace layout (organized 2026-12-07)

- `agent/` — Main repository (`src/oskernel_agent/`, `tests/`, `docs/research/`, `experiments/s1_m1_stability_20261129/`).
- `../benchmarks/kernels/` — 6 frozen C/Rust OS kernel source trees (`sc7`, `mossos`, `freertos`, `contiki_ng`, `chibios`, `threadx`; keep `mossos/vendor/` intact for `[patch.crates-io]` indexing).
- `../benchmarks/fixtures/` — Lightweight regression fixtures (`dev-proto-host-sliced-review-20261127`, `dev-proto-branch-holdout-freertos-20261127`).
- `../benchmarks/results/s1-m1-stability-20261129/` — Cleaned Phase 1–5 formal summaries, stage results, ledgers, blind-audit packets, and judge HTML reports.
- `../env_config/` — Python `venv-pip-freeze.txt`, `versions.txt`, and OpenCode config snapshots.

## Tests

- Zero-dependency pure-stdlib audit tests (works directly with system `python3`, zero API cost):
  `PYTHONPATH=src python3 -m unittest tests/test_s1_m1_audit.py -v`
- Offline Phase 1–3 reanalysis checks (zero API cost):
  `PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/offline_reanalysis.py`
  `PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/p0_exact_occurrence_audit.py`
- Full `pytest` unit tests (requires a venv created from `../env_config/venv-pip-freeze.txt` with `pytest` and `mcp[cli]==1.30.0`):
  `PYTHONPATH=src python -m pytest tests/test_recall_probe.py tests/test_read_canary.py tests/test_read_coverage.py tests/test_read_audit.py tests/test_llm_batch.py -q`
  (recall gate also: `tests/test_recall_check.py tests/test_claim_review.py tests/test_evidence_plan.py tests/test_evaluation_assertions.py`).
- Real OpenCode + MCP tests (localhost scripted model, no API cost) are opt-in:
  `OSKERNEL_TEST_OPENCODE=1 PYTHONPATH=src python -m pytest tests/test_read_audit_opencode.py tests/test_recall_probe_opencode.py tests/test_recall_check_opencode.py -q`
  with a fresh `--basetemp` (reusing a basetemp across runs caused spurious setup errors).
- Tests that fake OpenCode patch `llm_batch._run_process` (it kills the whole process group on timeout), not `subprocess.run`.
- No `ruff` is installed on this machine.

## OpenCode 1.14.48 gotchas

- `opencode run --session <id> --fork` is broken (posts an empty body, prints "Session not found").
  `cli/recall_probe.py` forks by copying the session's data/state directories instead.
- Every OpenCode process leaves a ~5MB native library in `TMPDIR`, and every isolated data home
  installs ~60MB of `node_modules` into its config dir. The root disk is small (30GB, often
  nearly full), so experiment runners set a per-run `TMPDIR` and delete `node_modules` afterwards.
- With `permission: {"*": "deny"}` an agent's requests carry no `tools` at all.

## Post-report recall experiment

`python -m oskernel_agent.cli.recall_probe --help` (`prepare`/`evaluate`/`analyze` are offline;
`run`/`replay` call the real API). The local recorder (`engines/request_recorder.py`) injects
the API key, so OpenCode configs only hold a placeholder, and it logs bodies, never headers.
`replay --model X --upstream https://api.siliconflow.cn/v1` re-asks a recorded context to another
model (SiliconFlow needs the `/v1` suffix; larger models hit per-model TPM limits with ~54k-token
requests, so use few workers). Results go to `replay-<model>.jsonl`; `analyze` reports per-model
validity checks under `validity`.
