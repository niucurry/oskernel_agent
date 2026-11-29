# Repository recall experiment: running the frozen protocol

Use the experiment Python, not the system Python (which lacks MCP):

```bash
cd /home/niu/agent
export PYTHONPATH=src
export PYTHONDONTWRITEBYTECODE=1
EXPERIMENT_PYTHON=/home/niu/agent-recall-probe-20261029/venv/bin/python
```

`main` compares complete workflows across five C/Rust kernel families. `planner_ablation`
holds the bounded first pass, closure rounds, review, revision and budgets fixed while
varying the reading planner. Use the latter for claims about the planner's contribution.
Neither suite creates an independent holdout from families already used in development.

Freeze into a **new directory outside the repository**, then rehearse with the local scripted
model (real OpenCode and MCP, no paid API requests):

```bash
"$EXPERIMENT_PYTHON" experiments/repo_recall_benchmark_20261123/study_repo_recall.py freeze \
  --suite main --output /home/niu/agent-repo-recall-20261123/NEW_STUDY_DIRECTORY
"$EXPERIMENT_PYTHON" experiments/repo_recall_benchmark_20261123/study_repo_recall.py rehearse \
  --study /home/niu/agent-repo-recall-20261123/NEW_STUDY_DIRECTORY
```

For a planner study substitute `--suite planner_ablation` and a separate new directory.
Rehearsal must end with `rehearsal_verified` and `all_runs_completed: true`.
Its scores are synthetic fixture assertions, **not measured model performance**.

Only when intentionally starting the paid experiment, use the exact proposal SHA printed
by `freeze` (or `sha256sum <study>/proposal.json`):

```bash
"$EXPERIMENT_PYTHON" experiments/repo_recall_benchmark_20261123/study_repo_recall.py execute-approved \
  --study /home/niu/agent-repo-recall-20261123/NEW_STUDY_DIRECTORY \
  --proposal-sha256 SHA256_FROM_FREEZE
```

Do not edit source code, benchmark files, or frozen inputs after freezing. The entry point
checks their hashes and each worker checks its copied runtime against the frozen manifest.
If they change, make a new freeze and repeat rehearsal. A completed/partial run directory
is not overwritten or silently resumed. Historical Study01–06 directories must stay intact.

Read `observed/repo-recall-summary.json` using `by_method_valid_delivery` for valid reports,
including valid first-pass fallback reports when a self-check exhausts budget. Report
`by_method` (strict zero-denial completion) and budget denials separately. Corresponding
paired analyses are `study-analysis-valid-delivery.json` and `study-analysis.json`.

Interpretation limits:

- Source-span verification establishes that code was returned to the model; it does not
  establish semantic correctness. `verified_findings_total` is a legacy span-traceability
  field, not a count of human-confirmed bugs.
- Candidate/planner arms review at most 12 prioritized findings. The final JSON and HTML
  distinguish model-supported, insufficient, and unreviewed findings. Refuted findings are
  retracted and retained in the audit trail; revisions cannot silently restore them.
- Revised grounded claims require a second independent semantic review. A failed or absent
  review leaves their final prediction unknown. All extra calls consume the existing budget.
- Module/claim consistency warnings are heuristic. Gold provenance is source-inspected
  catalog data; it is not a blinded human annotation study.
- `cross_file_edge_coread_recall` measures both endpoints of call edges. File touch and
  callee-only recall are different, weaker coverage measures.
- Frozen price estimates use recorded rates, not a live billing guarantee. Local rehearsal
  does not test provider credentials, current quotas, remote latency, or real-model accuracy.
