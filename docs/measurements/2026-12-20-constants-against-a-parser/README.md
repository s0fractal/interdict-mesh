# The numeric-contract checker's scan, held against a Rust parser

2026-12-20, macOS, tree-sitter 0.27.0 with tree-sitter-rust 0.24.2, Python 3.15. `scripts/check-numeric-contracts.py` finds constants in text; Codex found four forms it passed over, one at a time (391cdf5c, 81241612, 02e4ec01, 06b7fca3). Here a parser says which constants a file declares, and the scan must name each of them, or be wrong.

| files | comparisons | passed over, 5af0b19 (before) | passed over, now |
|---|---|---|---|
| 6978 from the local cargo registry | 306 661 | 0 | 0 |
| `programs.py 1 8000` | 44 253 | 1320 in all code, 699 in what ships | 0 |
| `programs.py 2..8 8000` | 303 597 | not run | 0 |

- A comparison is one declaration in one reading; what ships is read twice, with the test-only code left in and cut out.
- Published crates do not hold the odd forms: the version with the known defect passes them too. The generated files do.
- The last eight misses found here were new: a test-only tuple field of type `fn(u8)` was taken for a function, and the field after it left out with it.
- Files the parser itself cannot read are left out (41 of the registry's, 7 % of the generated).
- Not compared: constants inside macro calls, which the parser does not see; flags and settings; a constant the scan asks for although only tests build it (it may ask for too much); an array of words, `[&str; 16]`, which the checker does not count as a bound by decision.

```
python3 programs.py 1 8000 /tmp/programs
python3 compare.py ../../../scripts/check-numeric-contracts.py /tmp/programs
```
