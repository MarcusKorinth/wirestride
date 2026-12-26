## Summary

-

## Primary Risk Class

- [ ] Lifecycle/Runtime
- [ ] Connection/Security
- [ ] Tool/Capture
- [ ] Integration/Harness/CI
- [ ] Docs/Examples

## Quality Gate

- [ ] `python tools/quality_gate.py`
- [ ] I ran every local check the helper marked as required
- [ ] I ran every required agent review from `docs/quality_gate.md`
- [ ] Every accepted P1/P2 finding in this PR added a regression test, a harness improvement, or a checklist rule
- [ ] Docs-only exception applies; no source, test, workflow, packaging, or executable example files changed

## Required Agent Reviews

- [ ] Lifecycle Reviewer
- [ ] Security Reviewer
- [ ] Test Gap Reviewer
- [ ] Compat/API Reviewer (when required by the helper)
- [ ] Harness/CI Reviewer (when required by the helper)
- [ ] Docs-only self-review path applies only when the helper prints no required agent reviews

## Checks Run

- [ ] I ran every local check printed by `python tools/quality_gate.py`
- [ ] I ran the Docker integration check when the helper marked it as required
- [ ] Docker was unavailable locally, so only unit/scaffold coverage was verified
- [ ] Docs-only change; runtime checks were intentionally not run

## Self-Review

- [ ] Partial-start failure and rollback were considered
- [ ] Resume/serialization behavior was considered where relevant
- [ ] Name/path/artifact collisions were considered
- [ ] Optional vs. required artifacts were considered
- [ ] Timeout, stop, cleanup, and signal behavior were considered
- [ ] Auth and host-key defaults were considered
- [ ] Secret handling was considered where relevant

## Notes

-
