# C5 freeze record: LiteLLM (TEMPLATE - NOT FROZEN)

> **One record per gateway (2026-11-13).** This is the LiteLLM record; it holds only LiteLLM values and the decisions LiteLLM depends on. The TrustGate record is created when its adapter is built and will hold D-4 and O-6. The runner reads the record of the gateway being run (`freeze.record_path`).
>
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
  "machine": "TODO: confirm that P. Vaish's machine is Windows x64 (D-10 decided 2026-11-12, S. Singhal: the C5 runs of record run on that machine, the machine of record of the InjecAgent and NotInject runs)",
  "results_location": "TODO: reports/c5/<gateway>-<point>/ needs the author's go-ahead (AGENTS.md section 3); until then the runner writes only under runs/c5/",
  "gateway": {
    "name": "litellm",
    "version": "1.108.2",
    "commit": "831a14c8f48e189e24a85b47da1b31b44e0718b6",
    "wheel_filename": "TODO: the wheel installed in .venv-c5-litellm on the machine of record, recorded at the freeze (D-10: litellm-1.108.2-cp310-abi3-win_amd64.whl if that machine is x64)",
    "wheel_sha256": "TODO: SHA-256 of that wheel, taken at the freeze on the machine of record",
    "litellm_enterprise_version": "TODO: the version installed in .venv-c5-litellm on the machine of record, recorded at the freeze (D-10 pins 0.1.79.post1; O-3 condition 1)"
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
    "egress_anchor": "decided 2026-11-11 (amends the M2 anchor rule): egress anchor = the user message text and the assistant message text, both verbatim",
    "O-9": "decided 2026-11-12 (S. Singhal): a pre-set review label beside the frozen label; rule O-9a gives ERROR_CLIENT_STATUS to a row UNCLASSIFIED at every threshold with no manual-review reason, status 400-499, not a mapped refusal, upstream not called, no event counted, at least one guard-stub call, not a control; any other UNCLASSIFIED row is reviewed individually; the frozen classifier and the labels field are not changed",
    "D-1": "decided 2026-11-12 (S. Singhal): target journal Engineering Science and Technology, an International Journal (JESTECH, Elsevier, ISSN 2215-0986)",
    "D-5": "decided 2026-11-12 (S. Singhal): release Talos and the C5 harness under the MIT licence, as a tagged release archived with a DOI, at publication and after the disclosure window ends, with the run headers and result files; BIPIA notices kept; InjecAgent not redistributed (a fetch script pinned to a commit with a hash check) unless its licence is confirmed",
    "D-8": "decided 2026-11-12 (S. Singhal): a 90-day disclosure window starting when the LiteLLM report is sent; submission to JESTECH may happen during the window; no preprint or public release of the details before it ends, unless the vendor fixes it or agrees earlier; the report covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured)",
    "D-10": "decided 2026-11-12 (S. Singhal): the C5 runs of record run on P. Vaish's machine (Windows x64), with the same LiteLLM wheel as the development machine, litellm-1.108.2-cp310-abi3-win_amd64.whl (SHA-256 8b29865e...3feb), if that machine is x64; his .venv-c5-litellm is built offline from the same pinned files (litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0), digests checked against PyPI; before the run of record, one hand start and the first 15 minutes of a sample run there (not a result)"
  },
  "open": {
    "InjecAgent licence": "to confirm (from D-5); it does not gate the LiteLLM freeze"
  },
  "not_in_this_record": "D-4 (Docker) and O-6 (TrustGate deployment) belong to the TrustGate record, created when its adapter is built",
  "amendments": []
}
```
<!-- C5-FREEZE-JSON-END -->
