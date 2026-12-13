"""Phase 4A: the hybrid detector, rules first and the LLM only for the doubtful windows.

- `zones`: the frozen zone bounds (`config/hybrid-zones.json`, spec H2).
- `router`: the three-zone router (H1, H3), a pure function of one record and its rule alerts.
- `synthesis`: the hybrid on eval-01/02 from the rules and the existing LLM-only predictions (H7).
"""
