#!/usr/bin/env python3
"""Unit tests for scripts/check-numeric-contracts.py (obligation 7a1a6196)."""
import importlib.util
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SPEC = importlib.util.spec_from_file_location("check_numeric_contracts", HERE / "check-numeric-contracts.py")
CNC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CNC)


class NumericContractsCheckerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def _minimal_repo(self, extra_rust: str = "", common_rust: str | None = None,
                      exemptions: list | None = None, nc_extra: str = "",
                      json_extra: list | None = None) -> pathlib.Path:
        r = self.tmp / "repo"
        if r.exists():
            shutil.rmtree(r)
        (r / "common/src").mkdir(parents=True)
        (r / "orchestrator/src").mkdir(parents=True)
        (r / "docs").mkdir(parents=True)
        (r / "common/src/lib.rs").write_text(
            common_rust if common_rust is not None else "pub const CAP: usize = 64;\n"
        )
        (r / "orchestrator/src/main.rs").write_text(
            "mod numeric_contracts_tests;\nconst INTERNAL: u32 = 7;\n" + extra_rust
        )
        (r / "orchestrator/src/numeric_contracts_tests.rs").write_text(
            'fn constants() {\n    nc!("NC-CAP", common::CAP);\n' + nc_extra + "}\n"
        )
        contracts = [
            {"id": "NC-CAP", "unit": "entries", "scope": "test", "source": "const",
             "promises": "p", "not": "n", "refs": ["ADR-0001"]}
        ] + (json_extra or [])
        (r / "docs/numeric-contracts.json").write_text(json.dumps({
            "format": CNC.CONTRACTS_FORMAT,
            "groups": [{"title": "g", "contracts": contracts}],
        }))
        ex = exemptions if exemptions is not None else [
            {"path": "orchestrator/src/main.rs", "const": "INTERNAL",
             "category": "internal-heuristic", "reason": "local test fixture"}
        ]
        (r / "docs/numeric-contract-exemptions.json").write_text(json.dumps({
            "format": CNC.EXEMPTIONS_FORMAT,
            "exemptions": ex,
        }))
        return r

    def test_real_repository_passes(self):
        problems, summary = CNC.check_repository(ROOT)
        self.assertEqual(problems, [], problems)
        self.assertIn("0 uncovered", summary)

    def test_minimal_repo_passes(self):
        r = self._minimal_repo()
        problems, summary = CNC.check_repository(r)
        self.assertEqual(problems, [], problems)
        self.assertIn("2 numeric constants checked (1 contracted, 1 exempted, 0 uncovered)", summary)

    def test_new_uncontracted_scalar_or_duration_const_fails(self):
        r = self._minimal_repo(extra_rust="pub const NEW_BOUND: usize = 128;\npub const WAIT: Duration = Duration::from_secs(5);\n")
        problems, _ = CNC.check_repository(r)
        joined = "\n".join(problems)
        self.assertIn("orchestrator/src/main.rs:NEW_BOUND", joined)
        self.assertIn("orchestrator/src/main.rs:WAIT", joined)

    def test_const_in_impl_or_fn_is_caught_while_byte_arrays_and_strs_ignored(self):
        r = self._minimal_repo(extra_rust=(
            'const MAGIC: &[u8; 4] = b"TEST";\n'
            'const MAGIC_ARR: [u8; 2] = [1, 2];\n'
            'const LABEL: &str = "ok";\n'
            "fn helper() {\n    const INNER_CAP: u64 = 99;\n}\n"
        ))
        problems, _ = CNC.check_repository(r)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("orchestrator/src/main.rs:INNER_CAP", problems[0])
        self.assertNotIn("MAGIC", problems[0])
        self.assertNotIn("LABEL", problems[0])

    def test_comments_strings_and_cfg_test_blocks_do_not_false_positive(self):
        r = self._minimal_repo(extra_rust=(
            '// const IN_LINE_COMMENT: usize = 1;\n'
            '/* nested /* const IN_BLOCK_COMMENT: u32 = 2; */ still comment */\n'
            'const RAW_TXT: &str = r#"const IN_RAW_STR: usize = 3;"#;\n'
            '#[cfg(test)]\nmod tests {\n    pub const TEST_ONLY: usize = 4;\n}\n'
            '#[cfg(kani)]\nmod proofs {\n    pub const KANI_ONLY: u64 = 5;\n}\n'
        ))
        problems, _ = CNC.check_repository(r)
        self.assertEqual(problems, [], problems)

    def test_overlap_between_contract_and_exemption_fails(self):
        r = self._minimal_repo(exemptions=[
            {"path": "common/src/lib.rs", "const": "CAP",
             "category": "internal-heuristic", "reason": "duplicate"},
            {"path": "orchestrator/src/main.rs", "const": "INTERNAL",
             "category": "internal-heuristic", "reason": "ok"},
        ])
        problems, _ = CNC.check_repository(r)
        self.assertTrue(any("both contracted" in p and "CAP" in p for p in problems), problems)

    def test_stale_empty_reason_bad_category_duplicate_and_unsorted_exemption_fail(self):
        r = self._minimal_repo(exemptions=[
            {"path": "orchestrator/src/main.rs", "const": "INTERNAL",
             "category": "bogus", "reason": "  "},
            {"path": "orchestrator/src/main.rs", "const": "INTERNAL",
             "category": "internal-heuristic", "reason": "dup"},
            {"path": "common/src/lib.rs", "const": "GONE_CONST",
             "category": "protocol-format", "reason": "stale"},
        ])
        problems, _ = CNC.check_repository(r)
        joined = "\n".join(problems)
        self.assertIn("invalid category", joined)
        self.assertIn("empty reason", joined)
        self.assertIn("duplicate exemption", joined)
        self.assertIn("stale exemption", joined)
        self.assertIn("must be sorted", joined)

    def test_empty_scope_and_cli_exit_status(self):
        empty = self.tmp / "empty"
        (empty / "common/src").mkdir(parents=True)
        problems, _ = CNC.check_repository(empty)
        self.assertTrue(any("no numeric constants discovered" in p for p in problems), problems)

        res_ok = subprocess.run(["python3", str(HERE / "check-numeric-contracts.py"), "--root", str(ROOT)],
                                capture_output=True, text=True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        bad_repo = self._minimal_repo(extra_rust="const OOPS: usize = 1;\n")
        res_bad = subprocess.run(["python3", str(HERE / "check-numeric-contracts.py"), "--root", str(bad_repo)],
                                 capture_output=True, text=True)
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("OOPS", res_bad.stderr)


if __name__ == "__main__":
    unittest.main()
