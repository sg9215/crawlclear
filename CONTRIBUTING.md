# Contributing to crawlclear

Thanks for considering a contribution. The project optimizes for
correctness against RFC 9309, determinism, and the zero-dependency
property — in that order.

## Ground rules

1. **Tests required.** Every behavior change ships with a test that
   fails without the change. Adversarial cases are especially welcome.
2. **No new runtime dependencies.** The Python 3.10+ stdlib is the
   dependency list. Dev-only additions to `requirements-dev.txt` need
   a strong justification.
3. **Determinism.** Same input, same output bytes. No timestamps,
   locale-dependent formatting or unordered maps in reports.
4. **Untrusted stays data.** Anything parsed from a robots.txt file is
   evidence, quoted as `data:`, never executed or interpreted.
5. **RFC citations.** When implementing or changing protocol behavior,
   cite the RFC 9309 section in the docstring and in
   `references/rfc9309-notes.md`.

## Workflow

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
python -m crawlclear selfcheck
python demo/run_demo.py
```

Keep PRs small and focused. Describe the RFC section or the failure
mode the change addresses.
