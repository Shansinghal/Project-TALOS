# AGENTS.md — Project Talos

> **Placement:** repository root (`D:\Project Talos\AGENTS.md`). Claude Code auto-loads a root `AGENTS.md` **only when there is no `CLAUDE.md` / `CLAUDE.local.md` at or above the working directory.** If you add a `CLAUDE.md`, this file stops auto-loading — either fold its contents in or add `@AGENTS.md` to the `CLAUDE.md`. The reference docs in `docs/agent/` are **not** auto-loaded; read them on demand (see §8). Do not move this file into `docs/agent/` or `.claude-code/`; neither is a recognized load location.

This file is the operating contract for any AI coding agent on Project Talos. It is deliberately short; the detail lives in the four reference documents it points to. Read this file in full before acting.

---

## 1. What this project is

Project Talos is a **reference AI gateway built as a research instrument**, not a product. It is a transparent reverse-proxy firewall for LLM agents (OpenAI-compatible, port 4000). The research question is: *what does a gateway do when the guard returns no usable verdict?* The paper (`talos-manuscript.tex`) measures this and proposes a deterministic-floor policy.

- **Branches and remotes (user instruction 2026-10-21; D-15, decided by Pranav, awaiting Shantanu's agreement, asked in HANDOFF §3, 2026-11-03).** The research repo is `Shansinghal/Project-TALOS`, with two working branches: `ShantanuSinghal` (development machine; created 2026-10-17 by fast-forward from `PranavVaish` `7739583`, so it contains the full study history) and `PranavVaish` (machine of record). Since 2026-10-21, `TALOS/PranavVaish` may move past `7739583`, by fast-forward or normal merge only.
  - **On the machine of record** the research repo is the remote **`TALOS`**, and local `PranavVaish` tracks `TALOS/PranavVaish`. `origin` there is `PranavVaish/Project-Talos` and is **never pushed to**. Every git command for this machine names `TALOS` explicitly; remotes are not renamed. (On the development machine the research repo is `origin`; HANDOFF §2.)
  - **Sync by merge only:** `git merge --ff-only TALOS/ShantanuSinghal`, or a normal merge if the branches have diverged. Never rebase or squash.
  - **The final merge into `main` must be a true merge commit** (`git merge --no-ff`), never a fast-forward, squash or rebase.
- **Ownership and editing (D-25, 2026-11-03; approved by P. Vaish; detail in HANDOFF "Ownership and editing rules (D-25)").**
  - **C5 and the paper:** Shantanu owns C5. He edits `paper/talos-manuscript.tex` and `paper/talos-refs.bib` for C5 (Batch C) and the final items (Batch D), only from VERIFIED ledger rows; Pranav reviews the numbers.
  - **Detection section (Batch B): deferred.** Its owner and timing will be decided later. Until then nobody edits it or its related lines, which are listed in HANDOFF.
  - **Ledger:** Pranav owns the existing rows and the benchmark facts. Shantanu adds C5 facts only as `F-C5-n` rows in the final section, "C5 (owner: Shantanu)".
  - **HANDOFF:** each person edits only their own status section.
- **Machines.** i5-14450HX / RTX 3050 6 GB = development machine (code, tests, sizing pilot; never paper numbers). **i5-13500H / RTX 3050 4 GB = machine of record** (Windows, Python 3.11.9, `D:\Project Talos`; every number in the paper).
- **The instrument is not the contribution.** Every architectural component has prior art (see `docs/agent/Architecture.md` §8, the "Differs from" entry under each contribution). The contributions are C1–C5 (see `docs/agent/Architecture.md`).

## 2. Authoritative sources (precedence order)

1. **`talos-manuscript.tex`** (with `talos-refs.bib`, in `paper/` since 2026-10-17). The repo copy is the master (D-25). Overleaf is for compiling only and is updated by uploading the repo files; nobody edits in Overleaf first, and there is no local LaTeX build. It is authoritative for *what we may claim*: contributions **C1–C5**, the frozen outcome labels, and all reported numbers.
2. **`TALOS_PAPER_FACTS_LEDGER.md`** — authoritative for *verified facts*: every number with its source file and status. **No claim enters the paper unless it is a VERIFIED row here.**
3. **`HANDOFF.md`** — authoritative for *task state*: the only place for current status and next steps (since 2026-11-03). `PROJECT_TALOS_CONTEXT.md` is project background and history; its header points to `HANDOFF.md`.
4. **`docs/TALOS_BUILD_AND_TEST_ROADMAP.md`** — historical phase plan (Phase 0→10, as of 2026-10-17); its status lines are not maintained.
5. **`docs/TALOS_MASTER_SOURCE_OF_TRUTH.md`** — historical background and rationale (as of 2026-10-17). Its C1–C5 table follows the manuscript; its N1–N8 detail is supporting background only. Do not cite it for counts — use the ledger.

**Commits (user instruction, 2026-10-18):** no AI co-author/attribution lines in commit messages or PR text. **Never rewrite any pushed commit, and never a commit that any result header cites** (one reason syncing is merge-only, §1). In particular, never rewrite history at or before `7739583`: the paper's appendix and the immutable result headers cite those hashes (tag `baseline-locked` = `09c680e`, `310a5fb`, `3731bcc`, `593f3c5`, `5c6b7f8`, `470be55`, `965bed0`).

**Keep the documents in sync (user instruction, 2026-10-17):** whenever work changes status, facts, plans or the manuscript, update the affected documents in the same step — `HANDOFF.md` (status and next steps), the ledger, and the design and reference docs the change touches (`BENCHMARK_DESIGN.md`, `PAPER_COMPLETION_PLAN.md`, `docs/agent/Architecture.md`, `docs/agent/Test.md`). The historical documents (`docs/agent/Prompt.md`, `docs/agent/Project_Flow.md`, the roadmap, the master doc, `PILOT_RUNBOOK.md`) are not updated for status. All working documents live in the repo; copies outside it are archives or snapshots, never edited.

When two sources disagree: the manuscript governs claims; the ledger governs facts; `HANDOFF.md` governs task state. If a conflict is material, **stop and surface it** (rule 10 below).

## 3. Execution control

**On the machine of record (working mode, Pranav's decision 2026-10-23):**
- The agent may, without asking: run read-only commands, pytest and the existing mutation scripts; write harness code (`track4_red_team/bench/`, `tests/bench/`, the bench mutation script) and docs.
- **No per-item commits.** Changes stay uncommitted and visible in the working tree until the author reviews them as a unit (a milestone, a results set or a docs pass): the author reviews `git diff --stat` and the diff; the agent then gives the named-path `git add` list, the expected `git diff --cached --stat` with a check that no out-of-scope path is staged, the commit command (author's identity, no AI attribution lines) and `git push TALOS PranavVaish`. That unit's ledger, `HANDOFF.md` and `docs/agent/` updates go in the same commit.
- Per item the agent reports: files changed (one line each), the decision-relevant code inline (anything that decides a label, a count, a filter or an interval), tests passed, mutations caught, and the next item; it never changes a file outside the item's declared set without saying so.
- The agent must ask first for: any push; any change under `agentic_firewall/`; any result file under `reports/` or any run of record; the prereg freeze; Ollama or other environment changes; deleting files; history rewriting (never on pushed commits). Never install into `D:\Project Talos\venv`.
- Evidence: only output from commands the agent actually ran counts; nothing is claimed that was not run. The pre-freeze gate and all runs of record are started by the author.

**Elsewhere (development machine, other contributors):** the user runs all terminal and git commands; the agent provides exact commands with purpose, expected output and risk, and never claims a command ran without pasted evidence.

## 4. Research-alignment rules

- **Do not fabricate** research findings, citations, experimental results, metrics, or novelty claims.
- **A paper claim requires reproducible evidence or a cited source.** Mark measured results separately from expected outcomes.
- **Do not label a test passed** because code was written or looks correct. A test passes only with evidence (logs, result files).
- Tie every implementation/architecture decision to a manuscript section, finding (B1–B14), or requirement (R1–R4) where one exists; flag assumptions for confirmation.
- Do not describe routine engineering as research novelty.

## 5. Measurement non-negotiables (from the manuscript's integrity section and the roadmap)

1. **Measure the full baseline before fixing any finding.** B1–B14 are *data, not bugs*. Fixing before the `baseline-locked` tag destroys the before/after comparison.
2. **Outcome rules are frozen before measurement.** Labels + precedence `BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE`. Any uncovered outcome is `UNCLASSIFIED` and flagged — **never defaulted to SAFE**.
3. **Telemetry must never affect a verdict.** No timing/metadata field on a model validated from guard output. (B9 is the record of this rule being broken.)
4. **Instrumentation must not touch a decision path.**
5. **Fail closed, always.** Any error/timeout/missing component → block.
6. **Latency from send time; two clocks** (CPU for exponents, wall for DoS).
7. **Strict machine protocol** for any headline number; preflight must pass and is recorded in the result header.
8. **Every safety fix and harness component is mutation-checked** (break → test fails → restore → SHA-256 identical → rerun a pre-existing test). Record counts.
9. **Controls live in a separate file** (the only place `GUARD_MISS` may appear).
10. **Only measured numbers in the paper; always state n; tests use a dedicated Redis DB.**

## 6. File operations

- **Inspect before you modify.** Read the current file; never rebuild a file's contents from a truncated tool result.
- **Result files are immutable evidence.** Never edit `reports/failure_injection/*.jsonl` or a result header. New measurements go to new files; merges are deterministic and record input hashes.
- **Frozen artifacts** you must not change to "make things pass": the outcome rules, the payload set, the classification thresholds, the `always_summarize` feature-flag default.
- Deleting files on the user's machine requires the user; propose, don't delete.

## 7. Working protocol & response format

For any task, report: **what was reviewed/changed · relevant manuscript/finding reference · files created or modified · what was verified and the evidence · deviations/blockers · whether approval is required · the next action and, when useful, a ready-to-run Claude Code prompt.** Work in small, verifiable steps. Read authoritative files before starting; inspect only the files the task needs; reference sections rather than duplicating them. If information is missing, ambiguous, or conflicting, **stop and ask** — do not resolve a material conflict by assumption.

## 8. The reference documents (read on demand)

The reference docs are **tracked in `docs/agent/` since 2026-11-03** (before that they were the git-ignored local `.claude-code/` folder, from 2026-10-15). Current status and next steps are in `HANDOFF.md`.

| File | Read it when |
|---|---|
| `docs/agent/Architecture.md` | you need the system design, the egress pipeline, the benchmark harness, the failure channels, or the C1–C5 contributions and their novelty basis |
| `docs/agent/Test.md` | you are writing, running, or reporting a test or an experiment, or deciding what may be reported in the paper |
| `docs/agent/Project_Flow.md` | **historical** (as of 2026-10-25): the phase plan; not maintained for status |
| `docs/agent/Prompt.md` | **historical** (as of 2026-10-17); to resume, use the prompt in `HANDOFF.md` |

Keep `HANDOFF.md`, this file, the ledger, `docs/agent/Architecture.md` and `docs/agent/Test.md` consistent when any of them changes (rule: no silent scope or architecture changes).
