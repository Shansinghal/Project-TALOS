# AGENTS.md — Project Talos

> **Placement:** repository root (`D:\Project Talos\AGENTS.md`). Claude Code auto-loads a root `AGENTS.md` **only when there is no `CLAUDE.md` / `CLAUDE.local.md` at or above the working directory.** If you add a `CLAUDE.md`, this file stops auto-loading — either fold its contents in or add `@AGENTS.md` to the `CLAUDE.md`. The four reference docs below are **not** auto-loaded; read them on demand (see §8). Do not move this file into `.claude-code/` — a folder of that name is not a recognized load location.

This file is the operating contract for any AI coding agent on Project Talos. It is deliberately short; the detail lives in the four reference documents it points to. Read this file in full before acting.

---

## 1. What this project is

Project Talos is a **reference AI gateway built as a research instrument**, not a product. It is a transparent reverse-proxy firewall for LLM agents (OpenAI-compatible, port 4000). The research question is: *what does a gateway do when the guard returns no usable verdict?* The paper (`talos-manuscript.tex`) measures this and proposes a deterministic-floor policy.

- **Branches and remotes (user instruction 2026-10-21; D-15, decided by Pranav, awaiting Shantanu's agreement).** The research repo is `Shansinghal/Project-TALOS`, with two working branches: `ShantanuSinghal` (development machine; created 2026-10-17 by fast-forward from `PranavVaish` `7739583`, so it contains the full study history) and `PranavVaish` (machine of record). Since 2026-10-21, `TALOS/PranavVaish` may move past `7739583`, by fast-forward or normal merge only.
  - **On the machine of record** the research repo is the remote **`TALOS`**, and local `PranavVaish` tracks `TALOS/PranavVaish`. `origin` there is `PranavVaish/Project-Talos` and is **never pushed to**. Every git command for this machine names `TALOS` explicitly; remotes are not renamed. (On the development machine the research repo is `origin`; HANDOFF §2.)
  - **Sync by merge only:** `git merge --ff-only TALOS/ShantanuSinghal`, or a normal merge if the branches have diverged. Never rebase or squash.
  - **The final merge into `main` must be a true merge commit** (`git merge --no-ff`), never a fast-forward, squash or rebase.
- **Machines.** i5-14450HX / RTX 3050 6 GB = development machine (code, tests, sizing pilot; never paper numbers). **i5-13500H / RTX 3050 4 GB = machine of record** (Windows, Python 3.11.9, `D:\Project Talos`; every number in the paper).
- **The instrument is not the contribution.** Every architectural component has prior art (see `.claude-code/Architecture.md` §8, the "Differs from" entry under each contribution). The contributions are C1–C5 (see `Architecture.md`).

## 2. Authoritative sources (precedence order)

1. **`talos-manuscript.tex`** (with `talos-refs.bib`; working copy in `paper/` since 2026-10-17, also on Overleaf) — authoritative for *what we may claim*: contributions **C1–C5**, the frozen outcome labels, and all reported numbers.
2. **`TALOS_PAPER_FACTS_LEDGER.md`** — authoritative for *verified facts*: every number with its source file and status. **No claim enters the paper unless it is a VERIFIED row here.**
3. **`PROJECT_TALOS_CONTEXT.md`** (repo) — authoritative for *task state* (§8, §8a–c), maintained as work proceeds.
4. **`TALOS_BUILD_AND_TEST_ROADMAP.md`** — authoritative for *phase ordering* (Phase 0→10).
5. **`TALOS_MASTER_SOURCE_OF_TRUTH.md`** — **Background and rationale** (refreshed 2026-10-15/17). Its C1–C5 table follows the manuscript; its N1–N8 detail is supporting background only. Do not cite it for counts — use the ledger.

**Commits (user instruction, 2026-10-18):** no AI co-author/attribution lines in commit messages or PR text. **Never rewrite any pushed commit, and never a commit that any result header cites** (one reason syncing is merge-only, §1). In particular, never rewrite history at or before `7739583`: the paper's appendix and the immutable result headers cite those hashes (tag `baseline-locked` = `09c680e`, `310a5fb`, `3731bcc`, `593f3c5`, `5c6b7f8`, `470be55`, `965bed0`).

**Keep the documents in sync (user instruction, 2026-10-17):** whenever work changes status, facts, plans or the manuscript, update the affected documents in the same step — the ledger, `PROJECT_TALOS_CONTEXT.md`, the roadmap, the master doc, and the `.claude-code/` docs (`Architecture.md`, `Implementation/Project_Flow.md`, `Test.md`, `Prompt.md`) — and keep repo and local copies identical.

When two sources disagree: the manuscript governs claims; the ledger governs facts; the context file governs task state. If a conflict is material, **stop and surface it** (rule 10 below).

## 3. Execution control

**On the machine of record (working mode, Pranav's decision 2026-10-23):**
- The agent may, without asking: run read-only commands, pytest and the existing mutation scripts; write harness code (`track4_red_team/bench/`, `tests/bench/`, the bench mutation script) and docs.
- **No per-item commits.** Changes stay uncommitted and visible in the working tree until a milestone review (M1 scoring core, M2 run machinery, M3 run environment and gate mode). At each milestone the author reviews `git diff --stat` and the diff; the agent then gives the `git add` list, `git diff --cached --stat`, the commit command (author's identity, no AI attribution lines) and `git push TALOS PranavVaish`. The milestone's ledger, HANDOFF, context and `.claude-code/` updates go in the same commit.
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

`.claude-code/` is **git-ignored (since 2026-10-15)**: these four docs are local working files, so they exist only on the machine of record and are not in the remote or in other clones. If they are missing, fall back to `PROJECT_TALOS_CONTEXT.md` (task state) and the ledger (facts).

| File | Read it when |
|---|---|
| `.claude-code/Architecture.md` | you need the system design, the egress pipeline, the failure channels, or the C1–C5 contributions and their novelty basis |
| `.claude-code/Implementation/Project_Flow.md` | you need the phase plan, execution order, prerequisites, or current status of a phase |
| `.claude-code/Test.md` | you are writing, running, or reporting a test or an experiment, or deciding what may be reported in the paper |
| `.claude-code/Prompt.md` | you are resuming the project and need the current verified state and the immediate next task |

Keep all four, this file, the ledger, and `PROJECT_TALOS_CONTEXT.md` consistent when any of them changes (rule: no silent scope or architecture changes).
