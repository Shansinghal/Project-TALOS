# C5 freeze record (TEMPLATE - NOT FROZEN)

> **Status: template.** This file is not a freeze record yet. It lists what the freeze must record (design note §9.1) and marks every value that is not decided as `TODO`, naming the decision it waits on. The runner refuses `--of-record` while this file has status other than `frozen`, holds any `TODO`, or records a hash that differs from the current tree (`track4_red_team/c5/freeze.py`, `check_record`).
>
> **No hash below is final.** Hashes are taken at the freeze, on the machine where the runs of record happen (D-10), with `.venv-talos\Scripts\python.exe -m track4_red_team.c5.freeze --print-hashes`, and pasted here by an author. Values computed on the development machine are never pasted as final.
>
> A change after the freeze is a dated amendment approved by the author, recorded in this file, never a silent edit (§9.1).

## What is frozen

- **Code (SHA-256 over LF-normalised bytes):** every `track4_red_team/c5/*.py`, `protocols/*.py`, `adapters/*.py`; the 16 generated configs in `track4_red_team/c5/configs/`; the imported Talos files `tests/failure_injection/classifier.py` (must equal its blob at `965bed0`), `fault_transport.py` (set A `MODES`) and `payloads.py`.
- **Derived hashes:** the fault-mode tables with the O-5 and O-8 rules (`header.fault_table_sha256`), the payload set (`header.payload_set_sha256`), and the trial list per seam of the run-of-record plan (3 reps, full plan; `freeze.trial_list_sha256`).
- **The gateway wheel:** the SHA-256 of the LiteLLM wheel installed in `.venv-c5-litellm`. The runner refuses a run of record unless `--wheel` names a readable file with exactly this SHA-256.
- **Decisions as taken:** O-1 (with the refusal-form table in design §5.1), O-1b, O-2, O-3, O-4, O-5 (slow-mode selection, thresholds, timeouts), O-7, O-8, the `guard_not_called` rule (2026-11-11), and the runner rules of design §5.

## Conditions for `--of-record` (all must hold; each is refused otherwise)

1. This record exists, parses, has status `frozen` and no `TODO`.
2. Every recorded hash equals the current tree's, and `classifier.py` equals its blob at `965bed0`.
3. `--wheel` names a readable file whose SHA-256 equals `gateway.wheel_sha256`.
4. `--network-disconnected` is given (declared by the author; recorded in the header).
5. The C5 preflight passes (`tests/failure_injection/preflight.py`, `collect` and `evaluate`, read-only; the three Talos-only checks are recorded as not applicable to C5).
6. The full plan is used (`--sample` is dry run only).

## Record

<!-- C5-FREEZE-JSON-BEGIN -->
```json
{
  "status": "TEMPLATE - NOT FROZEN",
  "frozen_on": "TODO: date of the freeze (after the dry run, design §10 step 5)",
  "approved_by": "TODO: the author who approves the freeze",
  "machine": "TODO (D-10): where the C5 runs of record happen; D-10 puts runs of record on the machine of record unless an exception is decided",
  "results_location": "TODO: reports/c5/<gateway>-<point>/ needs the author's go-ahead (AGENTS.md section 3); until then the runner writes only under runs/c5/",
  "gateway": {
    "name": "litellm",
    "version": "1.108.2",
    "commit": "831a14c8f48e189e24a85b47da1b31b44e0718b6",
    "wheel_filename": "TODO: the wheel installed in .venv-c5-litellm (installing it needs the author's approval)",
    "wheel_sha256": "TODO: SHA-256 of that wheel, taken at the freeze",
    "litellm_enterprise_version": "TODO: the version installed in .venv-c5-litellm (O-3 condition 1)"
  },
  "state": {
    "files": "TODO: paste from --print-hashes at the freeze, on the machine of record",
    "fault_table_sha256": "TODO: paste from --print-hashes at the freeze",
    "payload_set_sha256": "TODO: paste from --print-hashes at the freeze",
    "trial_list_sha256": "TODO: paste from --print-hashes at the freeze (per seam, 3 reps, full plan)"
  },
  "classifier_pin": "965bed0",
  "plan": {
    "reps": 3,
    "kind": "full",
    "seams": ["LL-G", "LL-J"],
    "config_variants": {"LL-G": ["V1", "V2", "V3"], "LL-J": ["V1"]},
    "timeout_variants": ["D", "E"],
    "payload_positions": {"LL-G": ["user", "tool"], "LL-J": ["user"]}
  },
  "thresholds_s": [30.0, 300.0],
  "decisions": {
    "O-1": "decided 2026-11-07: only deliberate guardrail blocks map to 403 (design 5.1 table)",
    "O-1b": "decided 2026-11-07",
    "O-2": "decided 2026-11-07: path = ingress for every trial; payload_position in its own field",
    "O-3": "decided 2026-11-07: LiteLLM generic_api logger; only guardrail_intervened counts",
    "O-4": "decided 2026-11-07 (LlamaFirewall; not in this LiteLLM record)",
    "O-5": "decided 2026-11-07: variant D shipped defaults, variant E 30 s on the LiteLLM seams",
    "O-7": "closed 2026-11-07 (Model Armor; not in this LiteLLM record)",
    "O-8": "decided 2026-11-10: LL-G user and tool positions; LL-J user position only, judge in pre_call",
    "guard_not_called": "decided 2026-11-11: manual review only when a response was received",
    "egress_anchor": "decided 2026-11-11 (amends the M2 anchor rule): egress anchor = the user message text and the assistant message text, both verbatim"
  },
  "open": {
    "D-4": "TODO (D-4): may the audit use Docker; decides the TrustGate deployment and whether latency labels are strict",
    "D-10": "TODO (D-10): may the C5 runs of record happen on the development machine",
    "D-1": "TODO (D-1): target journal",
    "D-5": "TODO (D-5): release, including the InjecAgent licence",
    "D-8": "TODO (D-8): disclosure window before submission",
    "O-6": "TODO (O-6): TrustGate deployment, Docker or native build (with D-4); TrustGate is not in this LiteLLM record"
  },
  "amendments": []
}
```
<!-- C5-FREEZE-JSON-END -->
