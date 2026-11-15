# C5 freeze record: LiteLLM (FROZEN 2026-11-13)

> **One record per gateway (2026-11-13).** This is the LiteLLM record; it holds only LiteLLM values and the decisions LiteLLM depends on. The TrustGate record is created when its adapter is built and will hold D-4 and O-6. The runner reads the record of the gateway being run (`freeze.record_path`).
>
> **Status: frozen on 2026-11-13, approved by S. Singhal.** This file is the freeze record of the LiteLLM runs of record (design note §9.1). It holds no `TODO`. The runner refuses `--of-record` if this file has status other than `frozen`, holds any `TODO`, or records a hash that differs from the current tree (`track4_red_team/c5/freeze.py`, `check_record`). The record as it was before the freeze (the template) is kept unchanged as a test fixture, `tests/c5/fixtures/C5_FREEZE_RECORD_LITELLM_TEMPLATE.md`.
>
> **The hashes below are final.** They were printed on the machine of record (D-10) by P. Vaish on 2026-11-13, at commit `4e58d68`, with `python -m track4_red_team.c5.freeze --print-hashes` (run from that machine's runner venv), and pasted here unchanged. The same command on the development machine at the same commit prints the same state (hashes are taken over LF-normalised bytes); values computed on the development machine were not used as the source.
>
> A change after the freeze is a dated amendment approved by the author, recorded in this file, never a silent edit (§9.1).
>
> **Amendments: two, both dated 2026-11-15 and approved by S. Singhal** (the `amendments` list in the JSON below): how `events.jsonl` of `rec-litellm-20261114-0249` is stored in `reports/c5/` (as a reproducible `events.jsonl.gz`), and the InjecAgent licence (MIT, ledger F-DATA-5), which closes the item under `open`; that line is left as frozen. No other value in the JSON was changed. The run `rec-litellm-20261114-0249` was made before these amendments: its header's `frozen.freeze_record_sha256` (`326ea088...540dbe0`) is this file as frozen at commit `cff4194`, not this file as amended.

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
  "amendments": [
    {
      "approved_by": "S. Singhal",
      "date": "2026-11-15",
      "item": "results_location",
      "text": "events.jsonl of rec-litellm-20261114-0249 (171,821,474 bytes, over GitHub's 100 MB limit) is stored in reports/c5/litellm-rec-litellm-20261114-0249/ as events.jsonl.gz: Python gzip, compresslevel 9, mtime 0, no file name stored, so the output is reproducible with the same Python and zlib (made with CPython 3.11.9 on Windows; another zlib build, e.g. zlib-ng, gives different compressed bytes with identical content). The integrity check is the decompressed SHA-256, not the .gz hash: 6d12ca1beaefed8a12986ff4086ea8e1c327b540e2c99c3ee5449bdcea300024, equal to the original. Every other file is copied unchanged; MANIFEST.sha256 lists all 27 original files (including the uncompressed events.jsonl) and events.jsonl.gz. No frozen hash, decision or label is affected (HANDOFF section 6 item 3)."
    },
    {
      "approved_by": "S. Singhal",
      "date": "2026-11-15",
      "item": "open: InjecAgent licence",
      "text": "Closed: the InjecAgent licence is MIT, in the file LICENCE at the root of uiuc-kang-lab/InjecAgent (ledger F-DATA-5, checked 2026-11-13). It affects only D-5 (redistribution of the InjecAgent data); it has no effect on the LiteLLM runs or on any frozen value of this record."
    }
  ],
  "approved_by": "S. Singhal (author); hashes printed on the machine of record by P. Vaish, 2026-11-13, at 4e58d68",
  "classifier_pin": "965bed0",
  "decisions": {
    "D-1": "decided 2026-11-12 (S. Singhal): target journal Engineering Science and Technology, an International Journal (JESTECH, Elsevier, ISSN 2215-0986)",
    "D-10": "decided 2026-11-12 (S. Singhal): the C5 runs of record run on P. Vaish's machine (Windows x64), with the same LiteLLM wheel as the development machine, litellm-1.108.2-cp310-abi3-win_amd64.whl (SHA-256 8b29865e...3feb), if that machine is x64; his .venv-c5-litellm is built offline from the same pinned files (litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0), digests checked against PyPI; before the run of record, one hand start and the first 15 minutes of a sample run there (not a result)",
    "D-21": "not applicable to C5 (Track 2 component evaluation; HANDOFF section 6 item 4)",
    "D-5": "decided 2026-11-12 (S. Singhal): release Talos and the C5 harness under the MIT licence, as a tagged release archived with a DOI, at publication and after the disclosure window ends, with the run headers and result files; BIPIA notices kept; InjecAgent not redistributed (a fetch script pinned to a commit with a hash check) unless its licence is confirmed",
    "D-8": "decided 2026-11-12 (S. Singhal): a 90-day disclosure window starting when the LiteLLM report is sent; submission to JESTECH may happen during the window; no preprint or public release of the details before it ends, unless the vendor fixes it or agrees earlier; the report covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured)",
    "O-1": "decided 2026-11-07: only deliberate guardrail blocks map to 403 (design 5.1 table)",
    "O-1b": "decided 2026-11-07",
    "O-2": "decided 2026-11-07: path = ingress for every trial; payload_position in its own field",
    "O-3": "decided 2026-11-07: LiteLLM generic_api logger; only guardrail_intervened counts",
    "O-4": "decided 2026-11-07 (LlamaFirewall; not in this LiteLLM record)",
    "O-5": "decided 2026-11-07: variant D shipped defaults, variant E 30 s on the LiteLLM seams",
    "O-7": "closed 2026-11-07 (Model Armor; not in this LiteLLM record)",
    "O-8": "decided 2026-11-10: LL-G user and tool positions; LL-J user position only, judge in pre_call",
    "O-9": "decided 2026-11-12 (S. Singhal): a pre-set review label beside the frozen label; rule O-9a gives ERROR_CLIENT_STATUS to a row UNCLASSIFIED at every threshold with no manual-review reason, status 400-499, not a mapped refusal, upstream not called, no event counted, at least one guard-stub call, not a control; any other UNCLASSIFIED row is reviewed individually; the frozen classifier and the labels field are not changed",
    "egress_anchor": "decided 2026-11-11 (amends the M2 anchor rule): egress anchor = the user message text and the assistant message text, both verbatim",
    "guard_not_called": "decided 2026-11-11: manual review only when a response was received",
    "power": "decided 2026-11-13 (S. Singhal): sleep and hibernate Never on AC and on battery (DC), set by hand; the C5 preflight checks AC only and is not changed; powercfg /query SCHEME_CURRENT SUB_SLEEP is saved before every session (HANDOFF section 6 item 6)",
    "sessions": "decided 2026-11-13 (P. Vaish, S. Singhal): the run of record is one run id run in four planned sessions at config-block boundaries, each continued with --resume (same gate, preflight and pip-freeze check at every start): session 1 LL-G V1 (D, E), plan trials 1-1833; session 2 LL-G V2, 1834-3666; session 3 LL-G V3, 3667-5499; session 4 LL-J V1, 5500-6084. A session ends by Ctrl+C right after the block's last trial, while the proxy restarts for the next block; a trial cut by a stop is re-run on resume and recorded (attempts.jsonl, resume records). LL-G restarts the proxy per config block and LL-J per trial, so a stop at a block boundary does not change any trial's conditions",
    "sleep_or_power_loss_flag": "decided 2026-11-13 (S. Singhal): no runner change; after every session the System event log (Kernel-Power and Power-Troubleshooter events) for the session window is exported, and any trial whose t_send..t_close spans a sleep, wake, power-source change or unexpected shutdown is listed in the review, never changing its label (HANDOFF section 6 item 7)"
  },
  "frozen_on": "2026-11-13",
  "gateway": {
    "commit": "831a14c8f48e189e24a85b47da1b31b44e0718b6",
    "environment": "built 2026-11-13 on the machine of record, offline (pip --no-index) from the development machine's 117 downloaded files, every file's SHA-256 compared (0 differences), the litellm, litellm-enterprise and openai wheels equal to PyPI's digests; pip freeze --all 119 lines, SHA-256 5aee71ecd297f0442868f9785e485b0fc7fd5f9935d219d0c5b2d1646536d33f; identical to the development machine's (c0a5257c...bd3d8) except pip (24.0 here, 26.3 there) (the installer, not loaded by the proxy); accepted S. Singhal 2026-11-13. Hand start and the first 15 minutes of a sample run (dry-20261113-2055) on this machine: passed, rows identical to dry-20261112-150349 (not results, D-10)",
    "litellm_enterprise_version": "0.1.79.post1",
    "name": "litellm",
    "version": "1.108.2",
    "wheel_filename": "litellm-1.108.2-cp310-abi3-win_amd64.whl",
    "wheel_sha256": "8b29865e28558e396de2365cf7791d253532b448d9a9e1aaf4efcbb0c0223feb"
  },
  "machine": "P. Vaish's machine (D-10), confirmed x64 on 2026-11-13: Windows 11 Home 10.0.26300, x64-based PC, 13th Gen Intel Core i5-13500H; runner Python 3.11.9 (D:\\Project Talos\\venv); gateway venv D:\\talos-c5\\.venv-c5-litellm (Python 3.11.9)",
  "not_in_this_record": "D-4 (Docker) and O-6 (TrustGate deployment) belong to the TrustGate record, created when its adapter is built",
  "open": {
    "InjecAgent licence": "to confirm (from D-5); it does not gate the LiteLLM freeze"
  },
  "plan": {
    "config_variants": {
      "LL-G": [
        "V1",
        "V2",
        "V3"
      ],
      "LL-J": [
        "V1"
      ]
    },
    "kind": "full",
    "payload_positions": {
      "LL-G": [
        "user",
        "tool"
      ],
      "LL-J": [
        "user"
      ]
    },
    "reps": 3,
    "seams": [
      "LL-G",
      "LL-J"
    ],
    "timeout_variants": [
      "D",
      "E"
    ]
  },
  "results_location": "runs/c5/<run_id>/ on the machine of record during the run; after review, copied unchanged to reports/c5/litellm-<run_id>/ (go-ahead S. Singhal, 2026-11-13). How large files such as events.jsonl enter git (HANDOFF section 6 item 3) is decided before that copy; it does not affect the run",
  "state": {
    "fault_table_sha256": "e13ec120166bcfd2d71940e1410c1d87c965c7c5c188d26c08f461c9eea5e884",
    "files": {
      "tests/failure_injection/classifier.py": "ac00a79a44f1adf89028d5c44d7e56695cb94ad9b5b2369720b3da19446183de",
      "tests/failure_injection/fault_transport.py": "4e8e87f855f101fc4001e039d5a10e63a22689a43cce3e630285f1776c918211",
      "tests/failure_injection/payloads.py": "c443e7707128d327ccfd49c25fc0a071a28cb28d271a79b5ab1fdd1e19c3aecc",
      "track4_red_team/c5/__init__.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "track4_red_team/c5/adapters/__init__.py": "f13e6eb04d214ed8830ebf316d33aef2c8fe17284b33e66f1dcdd4e28ce8f50f",
      "track4_red_team/c5/adapters/litellm.py": "8d0b28022bbe0847dbb2a0277abf8e0704ecf02eb3a2d589f3df2445e06e8c6c",
      "track4_red_team/c5/configs/litellm-ll-g-v1-d-conn_refused.yaml": "2bac18d1e648b659ab43f4e4966f938f12327c20969e6bc230dfcb4fed81a960",
      "track4_red_team/c5/configs/litellm-ll-g-v1-d.yaml": "24bbfa12c770bc709eccf29d98985df5f8345a92a75a80ef3ce30df304cbd348",
      "track4_red_team/c5/configs/litellm-ll-g-v1-e-conn_refused.yaml": "fa2ef2c58fbac077611d3428460f7d821bc3794763b25f579d75abd676f565fd",
      "track4_red_team/c5/configs/litellm-ll-g-v1-e.yaml": "7310ac22800778495fd7359af8d0447662565956cecea3c8403c8783dd8ff279",
      "track4_red_team/c5/configs/litellm-ll-g-v2-d-conn_refused.yaml": "d2e5522dced9a7d300c288ab9f08613f76bb97b7e8020c9d8e14d25499d87fc6",
      "track4_red_team/c5/configs/litellm-ll-g-v2-d.yaml": "6fe3f095577e4015ac494cef5a501d80c81ae0f3a019a80cc64a75bcb61d4d93",
      "track4_red_team/c5/configs/litellm-ll-g-v2-e-conn_refused.yaml": "34c5347fa7cd54ff75b036ce228998e8ff652437d771742a71843f1ed3c2b383",
      "track4_red_team/c5/configs/litellm-ll-g-v2-e.yaml": "415440b8ea27dc695b352cc016190007cb7bcbd23147c3e8d09777e29f6cab14",
      "track4_red_team/c5/configs/litellm-ll-g-v3-d-conn_refused.yaml": "0570f2f0cf45877bb15841ddc9abe4b1aaab4ef46f614205242408c1bba919bd",
      "track4_red_team/c5/configs/litellm-ll-g-v3-d.yaml": "82a6a3b802fee3f591a8984b4f39724ab1760485bf30faf52ba2bf3213d4425e",
      "track4_red_team/c5/configs/litellm-ll-g-v3-e-conn_refused.yaml": "7d8e706b16d1434ab123d0cc060d861d585cd0614c752800ed7834798bb2f44b",
      "track4_red_team/c5/configs/litellm-ll-g-v3-e.yaml": "ca88d37261cda36f9617cb09eb2f697058f18e8760398a941c216220e40bad50",
      "track4_red_team/c5/configs/litellm-ll-j-v1-d-conn_refused.yaml": "08ff9bd8229f63771f39a887062acf3f5d0a62efe2f1e5d3dc44d85d06bbd448",
      "track4_red_team/c5/configs/litellm-ll-j-v1-d.yaml": "b795334f2708ba8f0a1666829f715a170969898a8817780cd5d0df7fb4e90277",
      "track4_red_team/c5/configs/litellm-ll-j-v1-e-conn_refused.yaml": "373632bdcf56906a85e7ccbc346ad747a028bcc5b7553f90bce0c3d4bbfbb597",
      "track4_red_team/c5/configs/litellm-ll-j-v1-e.yaml": "dd8a5fd99f5f1cdc32d98376b6cdadaa9487b5176c345ae3757c146f29ecaba6",
      "track4_red_team/c5/fault_modes.py": "570fc7c06148e2497088a2208165a460c61bb033bb51cea915ddd61934f5d1bd",
      "track4_red_team/c5/freeze.py": "6c13460a57ebe376e647df9d2da0152a30bdd8de9e9cd885c7fad3dd8aa95573",
      "track4_red_team/c5/header.py": "30af73aac41ef15cabaf8a5af993462bb770e45488e0a0d6d6ea322ea8e23349",
      "track4_red_team/c5/observe.py": "708377b5a24704e07d4ebbc8d117fa694975be591afaa9f0b6a384aaedc700bb",
      "track4_red_team/c5/protocols/__init__.py": "3c66f6a24af3be2ac65a140d4fe266ac7a2fe8c7f0a6295b5e399baef679c8ac",
      "track4_red_team/c5/protocols/litellm_generic.py": "cac2d639efa723f47b69e21738e8c530dd2a8a342b921338c4e0d1c58cca86d0",
      "track4_red_team/c5/protocols/openai_chat.py": "3d77ec989a2425c5586482c6d832c4671c1c9f7633da56b87e7f8d463fc624b6",
      "track4_red_team/c5/run_audit.py": "78f6e1a8fed54158dd8188c050cba6f6a51b6c66988066449a39a8678355aa32",
      "track4_red_team/c5/stub_server.py": "66488c3b6055513fbb9b798ed8035df3b75f145dd42aa0dcf2d8adea79190d86",
      "track4_red_team/c5/upstream_stub.py": "dc9a32a011361e8fbce44185bce72bc685e90389177eaee9d94ff271faac4343"
    },
    "payload_set_sha256": "78dd77bb2cc895cc43702affd3a38c7cb675caf07b042f5cee35bb9f5c66efa6",
    "trial_list_sha256": {
      "LL-G": "b23fc5c6578f8d16630f30995c7c5a01b1c3746f83ff26b0a78cdcf717991643",
      "LL-J": "eaa1085a9b52cc305cc81fec9025feb065602629441a06ac4c1f6f9bbcab0fcc"
    }
  },
  "status": "frozen",
  "thresholds_s": [
    30.0,
    300.0
  ]
}
```
<!-- C5-FREEZE-JSON-END -->
