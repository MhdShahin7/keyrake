# Architecture

```
git repo (.git)
   │  rev-list --objects --all  →  object_paths()      (gitindex.py)
   │  cat-file --batch (one process, all bodies read)  (gitindex.py)
   ▼
unique blobs (dedup by SHA) ──► detect_content()       (detect.py)
                                 ├─ rules.py  (15 provider signatures)
                                 ├─ entropy.py (Shannon + context gate)
                                 └─ IgnoreSpec (.keyrakeignore / inline)
   ▼
Finding(rule, severity, confidence, path, line, sha256, masked, value*)
                                                      * in memory only
   ▼
build_trail()                                          (trail.py)
   ├─ pickaxe: git log --all -S<value> -- <path>
   ├─ branches/tags: for-each-ref --contains <intro-sha>
   ├─ head_content(): still exposed in HEAD?
   └─ score_risk() → 0..100 → Critical/High/Medium/Low
   ▼
EnrichedFinding ──► report.py (console/json/md/html)
                 ──► sarif.py (SARIF 2.1.0)
                 ──► remediate.py (rotation + filter-repo runbook)
```

## Key design decisions
- **Blob deduplication instead of per-commit diffing.** A secret added in commit 1 and carried through 30 commits still lives in one blob; scanning unique blobs is fast and deterministic. Provenance is recovered afterwards with pickaxe rather than by re-scanning every diff.
- **Always consume every `--batch` record body.** Commit and tree objects are skipped for detection but their bytes must be read or the batch stream desynchronizes. This is covered by `test_object_and_blob_stream`.
- **Pickaxe for provenance, path-scoped.** `-S<value> -- <path>` finds both the commit that introduced the value and the commit that removed it; the oldest result is the introduction. `for-each-ref --contains` on that SHA maps the branches/tags currently carrying it.
- **One finding per (secret, path).** Signature rules outrank the generic assignment rule and entropy heuristic on the same line; `scanner._dedupe` collapses repeated blobs under the strongest rule.
- **No raw secrets in outputs.** `Finding.value` is excluded from every `to_dict()`, report renderer, JSON, HTML and SARIF payload. Tests assert that none of the seeded secrets appear in rendered output. `--write-expressions` is the only path that writes raw values, to a gitignored local file with an explicit warning.
- **Zero runtime dependencies.** Only Python stdlib + the `git` CLI are needed, so the evaluator can clone and run without `pip install` of third-party packages (editable install is still provided for the console script).

## Risk scoring (deterministic)
```
score = base[severity]                  critical 50 | high 35 | medium 20 | low 10
      + 10 (high confidence) / 0 / -10 (low confidence)
      + 20 if still present in HEAD
      + min(15, (commits - 1) * 5)
      + min(10, (branches + tags) * 3)
clamp 0..100; critical + in_head + high confidence ⇒ score >= 90

Critical >= 75 | High >= 50 | Medium >= 25 | Low < 25
```
This is why deleting a file from HEAD drops a finding from Critical to High — it is no longer live, but still exposed in history.

## Extension points
Add a provider by appending a `Rule` to `RULES` in `rules.py`; add a new output by a renderer in `report.py` plus a `--format` choice in `cli.py`. New git backends only need to implement the `GitRepo` interface in `gitindex.py`.
