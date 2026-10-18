"""
Track 4 — detection-benchmark support (Phase 7, see BENCHMARK_DESIGN.md).

Shared, dependency-light pieces used by every benchmark runner:
  * ``metrics``     rates with n and Wilson intervals, latency percentiles;
  * ``provenance``  result-file headers (git tree, pip freeze, input hashes);
  * ``injecagent``  the four InjecAgent splits as structured cases.

Nothing here measures anything by itself; runners call these modules.
"""
