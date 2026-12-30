# Contributing to evm-bounty-guard

Thanks for helping make this static analyzer better. The most useful
contributions are new detectors for real smart-contract bug classes, and
false-positive fixes for existing ones.

## Adding a detector

1. Pick a bug class that is not already covered (see the detector table in
   `README.md`, currently EBG-001 to EBG-041). Patterns grounded in a real
   incident, audit finding, or advisory are preferred over hypotheticals.
2. Implement the check in `evm_guard.py`, following the existing detector
   structure. Detectors are regex / file-level heuristics, not AST analysis,
   so keep the pattern narrow enough to avoid flagging safe code.
3. Add two fixtures under `tests/fixtures/`: one vulnerable contract the
   detector must flag, and one fixed version it must not flag.
4. Add a row to the detector table in `README.md` with the next EBG number,
   a severity, and a one-line description of the pattern and the fix.
5. Run the test suite before opening a pull request:

   ```
   python3 -m unittest discover -s tests
   ```

## Fixing a false positive

Open an issue with the smallest Solidity snippet that is incorrectly
flagged, then a pull request that narrows the pattern and adds that snippet
as a fixed fixture so it stays fixed.

## Pull requests

- One detector or one fix per pull request.
- No new dependencies: the tool is zero-dependency Python 3.9+.
- By contributing you agree your work is licensed under the MIT License
  in `LICENSE`.
