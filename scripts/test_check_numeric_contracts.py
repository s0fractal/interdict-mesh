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
                      json_extra: list | None = None,
                      flag_exemptions: list | None = None,
                      setting_exemptions: list | None = None,
                      readings: list | None = None,
                      scripts: dict[str, str] | None = None,
                      script_exemptions: list | None = None,
                      in_place: list | None = None) -> pathlib.Path:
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
            "#[cfg(test)]\nmod numeric_contracts_tests;\nconst INTERNAL: u32 = 7;\n" + extra_rust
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
             "value": "7", "category": "internal-heuristic", "past": "nothing", "reason": "local test fixture"}
        ]
        (r / "docs/numeric-contract-exemptions.json").write_text(json.dumps({
            "format": CNC.EXEMPTIONS_FORMAT,
            "exemptions": ex,
            "flag_exemptions": flag_exemptions or [],
            "setting_exemptions": setting_exemptions or [],
            "readings": readings or [],
            "script_exemptions": script_exemptions or [],
            "in_place": in_place or [],
        }))
        (r / "scripts").mkdir()
        for name, text in (scripts or {}).items():
            (r / "scripts" / name).write_text(text)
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

    def test_a_function_that_reads_a_number_from_text_is_asked_for(self):
        """The shadow gate's policy was typed on a command line no check read (Codex on 5b17924f8557)."""
        for call in ("args[1].parse::<u64>()", "args[1]\n        .parse()", "args[1].parse::<std::num::NonZeroU8>()",
                     "args.get(1).map(|a| str::parse::<u8>(a))", "u8::from_str_radix(&args[1], BASE)", "f64::from_str(&args[1])",
                     "<u8 as FromStr>::from_str(&args[1])", "value.as_u64()"):
            rust = "impl Cli {\n    fn before() {}\n    fn gate(args: &[String]) {\n        let n = " + call + ";\n    }\n}\n"
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=rust))
            self.assertEqual(len(problems), 1, (call, problems))
            self.assertIn("unlisted reading of a number orchestrator/src/main.rs:gate:", problems[0])
        for rust in ("fn f(a: &str) {\n    a.parse::<std::net::IpAddr>();\n    serde_json::from_str::<Config>(a);\n}\n",
                     "impl FromStr for X {\n    fn from_str(a: &str) {}\n}\n", "fn f() {\n    Args::parse();\n}\n",
                     "#[cfg(test)]\nmod tests {\n    fn f(a: &str) {\n        a.parse::<u8>();\n    }\n}\n",
                     "#[cfg(all(test, feature = \"std\"))]\nmod tests {\n    fn f(a: &str) {\n        a.parse::<u8>();\n    }\n}\n"):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=rust))
            self.assertEqual(problems, [], rust)
        for cfg in ("any(test, unix)", "not(test)", "all(unix, not(test))"):     # these ship
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=f"#[cfg({cfg})]\nfn f(a: &str) {{\n    a.parse::<u8>();\n}}\n"))
            self.assertEqual(len(problems), 1, (cfg, problems))

    def test_a_listed_reading_is_held_to_the_code_and_an_operators_to_its_contract(self):
        rust = "fn gate(a: &str) {\n    a.parse::<u8>();\n}\n"
        nc = '    argument!(\n        "NC-GATE",\n        common::Policy,\n        floor,\n        "--gate FLOOR"\n    );\n'
        contract = {"id": "NC-GATE", "unit": "blocks", "scope": "s", "source": "operator", "promises": "p", "not": "n", "refs": ["ADR-0001"]}
        entry = {"path": "orchestrator/src/main.rs", "fn": "gate", "value": "1 time", "category": CNC.OPERATOR,
                 "contracts": ["NC-GATE"], "reason": "the gate's floor"}

        def said(rust=rust, nc=nc, **change):
            repo = self._minimal_repo(extra_rust=rust, nc_extra=nc, json_extra=[contract] if nc else [],
                                      readings=[{k: v for k, v in {**entry, **change}.items() if v is not None}])
            return "\n".join(CNC.check_repository(repo)[0])

        self.assertEqual(said(), "")
        self.assertEqual(said(nc="", contracts=["NC-CAP"]), "")      # a flag's or a constant's contract will do
        self.assertIn("gate is '2 times' in the code", said(rust="fn gate(a: &str) {\n    a.parse::<u8>();\n    a.parse::<u8>();\n}\n"))
        self.assertIn("stale exemption orchestrator/src/main.rs:gate", said(rust=""))
        self.assertIn("names its `contracts`", said(contracts=None))
        self.assertIn("names its `contracts`", said(contracts=[]))
        self.assertIn("no contract 'NC-NONE'", said(contracts=["NC-GATE", "NC-NONE"]))
        self.assertIn("argument! NC-GATE: no reading", said(category="record-field"))
        self.assertIn("argument! NC-GATE: no reading", said(contracts=["NC-CAP"]))

    def test_a_number_in_the_code_is_asked_for_wherever_it_stands(self):
        """The hook's budget was exempted, and thirty limits had no name to list (Codex on 11ddf919eb20)."""
        for code, seen in (("sleep(Duration::from_secs(30));", "30"), ("let q = channel::<Vec<u8>>(1_000);", "1_000"),
                           ("if n > 0.6 && m & 0xFF != 0 {}", "0.6, 0xFF"), ("for _ in 0..4 {}", "4"), ("if (1..=64).contains(&n) {}", "64"),
                           ("let c = Config { pending: 512, streak: 3u8 };", "512, 3"), ("x << 20;", "20"), ("a.1 / 4;", "4"),
                           ("#[allow(a)]\n        wait(5);", "5"), ("let s = [9; N];", "9")):
            for where in ("fn gate(n: u8) {\n        " + code + "\n}\n", "impl X {\n    fn gate(n: u8) {\n        " + code + "\n    }\n}\n"):
                problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=where))
                self.assertEqual([p.split(";")[0] for p in problems], [f"numbers in the code of orchestrator/src/main.rs:gate: {seen}"], code)
        for code in ("let a = [0u8; 16];", "let b: &[u8; 32] = k;", "n + 1 - 1;", "v6(x1, y_32);", 'say("30 s"); // 30', "#[cfg(any(a, b = 5))] f();",
                     "const LATER: &str = x;\n        let n = t.0.1;", "matches!(x, 0 | 0);"):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust="fn gate(n: u8) {\n        " + code + "\n}\n"))
            self.assertEqual(problems, [], code)
        problems, _ = CNC.check_repository(self._minimal_repo(extra_rust="#[cfg(test)]\nmod tests {\n    fn f() {\n        g(30);\n    }\n}\n"))
        self.assertEqual(problems, [])

    def test_the_kernel_program_is_read_too(self):
        repo = self._minimal_repo()
        (repo / "ebpf/src").mkdir(parents=True)
        (repo / "ebpf/src/main.rs").write_text("static RING: Ring = Ring::with_size(4096);\nfn sample(n: u64) -> bool {\n    n & 0xFF == 0\n}\n")
        problems = " ".join(CNC.check_repository(repo)[0])
        self.assertIn("uncovered bound constant ebpf/src/main.rs:RING", problems)
        self.assertIn("numbers in the code of ebpf/src/main.rs:sample: 0xFF", problems)

    def test_numbers_explained_are_held_to_the_code(self):
        entry = {"path": "orchestrator/src/main.rs", "fn": "gate", "value": "30, 5", "category": "time-unit", "reason": "r"}

        def said(code):
            return CNC.check_repository(self._minimal_repo(extra_rust=f"fn gate() {{\n    {code}\n}}\n", in_place=[entry]))[0]

        self.assertEqual(said("wait(30, 5);"), [])
        for changed in ("wait(31, 5);", "wait(30, 5, 7);", "wait(5, 30);"):
            self.assertEqual(len(said(changed)), 1, changed)
        self.assertIn("stale exemption", " ".join(said("wait(0);")))

    def test_a_small_number_is_judged_by_its_place(self):
        """The wait for room on a peer's queue was two seconds and no check asked for it: 0, 1 and 2 were let pass
        wherever they stood (Codex's challenge of G5 on 2026-12-20)."""
        def asked(code):
            return CNC.check_repository(self._minimal_repo(extra_rust=f"fn gate() {{\n    {code}\n}}\n"))[0]

        for code, number in (("timeout(Duration::from_secs(2), tx.send(e));", "2"), ("sleep(Duration::from_millis(1));", "1"),
                             ("wait(Duration::from_secs(0));", "0"), ("wait(Duration::from_secs_f64(0.0));", "0.0"),
                             ("let (tx, rx) = channel(1);", "1"), ("let q = cap * 2;", "2"), ("for _ in 0..2 {}", "2"), ("n += 2;", "2"),
                             ("budget.take(1.0, now);", "1.0"), ("if n > 1 {}", "1"), ("let n: u8 = 0b10;", "0b10"), ("f(1_u64);", "1_"),
                             ("f(0o17);", "0o17"), ("f(1E5);", "1E5"), ("f(2e+3_f64);", "2e+3_"), ("f(0x1f32);", "0x1f32"), ("for _ in 0..0x10 {}", "0x10"),
                             ("if (1..=0b11).contains(&n) {}", "0b11"), ("f(1.5_0);", "1.5_0"), ("f(7parsecs);", "7parsecs")):
            self.assertIn(f"gate: {number}", " ".join(asked(code)), code)
        for code in ("n += 1;", "n - 1;", "n.saturating_sub(1);", "x.fetch_add(1, Relaxed);", "a[1];", "&a[1..];", "&a[..n - 1];", "a.get(1);",
                     "if n == 0 {}", "n.unwrap_or(0);", "let a = [0u8; 2];"):
            self.assertEqual(asked(code), [], code)

    def test_a_contract_that_quotes_the_code_covers_that_number_alone(self):
        rust = ("/// Tries for 3 s.\nconst BUDGET: Duration = Duration::from_secs(3);\nstruct Args {\n    #[arg(long, default_value = \"5\")]\n"
                "    poll_secs: u64,\n}\nfn run() {\n    wait(\n        30, 5);\n    hold(30);\n}\n"
                "#[cfg(test)]\nmod tests {\n    fn t() {\n        hold(30);\n    }\n}\n")
        budget = {"path": "orchestrator/src/main.rs", "const": "BUDGET", "value": "Duration::from_secs(3)", "category": "adapter-local", "past": "nothing", "reason": "r"}
        internal = {"path": "orchestrator/src/main.rs", "const": "INTERNAL", "value": "7", "category": "internal-heuristic", "past": "nothing", "reason": "r"}
        rest = {"path": "orchestrator/src/main.rs", "fn": "run", "value": "30, 5", "category": "time-unit", "reason": "r"}
        quotes = {"NC-HOOK": "const BUDGET: Duration = Duration::from_secs(3);", "NC-POLL": 'default_value = "5")] poll_secs: u64', "NC-HOLD": "hold(30)"}

        def said(quotes, *more, file="orchestrator/src/main.rs", in_place=(rest,)):
            new = [{"id": cid, "unit": "s", "scope": "s", "source": "c", "promises": "p", "not": "n", "quotes": {"file": file, "code": quote},
                    "refs": ["ADR-0001"]} for cid, quote in quotes.items()]
            return CNC.check_repository(self._minimal_repo(extra_rust=rust, json_extra=new, exemptions=[*more, internal],
                                                           in_place=list(in_place)))[0]

        self.assertEqual(said(quotes), [])
        self.assertIn("both contracted", " ".join(said(quotes, budget)))        # a contract ends the exemption
        for cid, left in (("NC-HOOK", "uncovered bound constant"), ("NC-POLL", "uncovered numeric flag"), ("NC-HOLD", "'30, 5, 30' in the code")):
            self.assertIn(left, " ".join(said({c: q for c, q in quotes.items() if c != cid})), cid)
        for quote, why in (("hold(31)", "stands 0 times"), ("wait(30, 6)", "stands 0 times"), ("30", "stands 2 times"), ("Tries for 3 s.", "stands 0 times")):
            self.assertIn(why, " ".join(said({**quotes, "NC-HOLD": quote})), quote)
        self.assertIn("no shipped file", " ".join(said({"NC-HOLD": "hold(30)"}, file="orchestrator/src/numeric_contracts_tests.rs")))
        self.assertIn("give `file` and `code`", " ".join(said({**quotes, "NC-HOLD": " "})))
        # the same number quoted where the declaration is one line: what follows the attribute is still read
        self.assertIn("numbers in the code", " ".join(said(quotes, in_place=())))

    def test_a_number_of_a_script_that_decides_a_mode_is_asked_for(self):
        """The age past which a verdict no longer lets a source drop stood in Python, which no check read."""
        for text, name in (("GAP = 2 * 3600\n", "GAP"), ("GAP: int = 7200\n", "GAP"), ("gap = -1\n", "gap"),
                           ("GAPS = (60, 3600)\n", "GAPS"), ("GAP = float('7200') + 1\n", "GAP"),
                           ("p.add_argument('--gap', type=int)\n", "--gap"), ("p.add_argument('--gap', type=seconds)\n", "--gap"),
                           ("def f(p):\n    p.add_argument('--gap', required=True, type=float)\n", "--gap")):
            problems, _ = CNC.check_repository(self._minimal_repo(scripts={"mode-compiler.py": text}))
            self.assertIn(f"uncovered number scripts/mode-compiler.py:{name}:", "\n".join(problems), text)
        problems, _ = CNC.check_repository(self._minimal_repo(scripts={"mode-compiler.py": "A = 5\nB = A\n"}))
        self.assertEqual([p.split(":")[1] for p in problems], ["A", "B"])
        problems, _ = CNC.check_repository(self._minimal_repo(scripts={"mode-compiler.py": "def f(a):\n    return int(a)\n"}))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("unlisted reading of a number scripts/mode-compiler.py:f:", problems[0])
        quiet = "NAME = 'x'\nQUIET = True\np.add_argument('--store', type=Path)\np.add_argument('--node')\ndef f():\n    return 5\n"
        self.assertEqual(CNC.check_repository(self._minimal_repo(scripts={"mode-compiler.py": quiet}))[0], [])
        other = {"new-judge.py": "SCHEMA = 'shadow-verdict@1'\n", "test_new_judge.py": "SCHEMA = 'shadow-verdict@1'\n"}
        problems, _ = CNC.check_repository(self._minimal_repo(scripts=other))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("scripts/new-judge.py: names the shadow verdicts", problems[0])

    def test_a_scripts_contract_names_one_number_and_a_copy_equals_what_it_copies(self):
        contract = {"id": "NC-GAP", "unit": "s", "scope": "s", "source": "script", "promises": "p", "not": "n", "refs": ["ADR-0001"]}
        nc = '    script!(\n        "NC-GAP",\n        "scripts/mode-compiler.py",\n        "GAP"\n    );\n'
        mirror = {"path": "scripts/mode-compiler.py", "name": "ROOM", "value": "8 * 8", "category": CNC.MIRROR, "contract": "NC-CAP",
                  "reason": "the node's own bound"}

        def said(text="GAP = 7200\nROOM = 8 * 8\n", **change):
            return "\n".join(CNC.check_repository(self._minimal_repo(
                nc_extra=nc, json_extra=[contract], scripts={"mode-compiler.py": text}, script_exemptions=[{**mirror, **change}]))[0])

        self.assertEqual(said(), "")                                # CAP is 64
        self.assertIn("is '8 * 9' in the code", said("GAP = 7200\nROOM = 8 * 9\n"))
        self.assertIn("'8 * 9' is not the number of 'NC-CAP', '64'", said("GAP = 7200\nROOM = 8 * 9\n", value="8 * 9"))
        self.assertIn("is not the number of 'NC-NONE'", said(contract="NC-NONE"))
        self.assertIn("script! NC-GAP: scripts/mode-compiler.py has no number GAP", said("ROOM = 8 * 8\n"))
        self.assertIn("script! NC-GAP", said("GAP = 7200\nGAP = 60\nROOM = 8 * 8\n"))
        self.assertEqual([CNC.product(t) for t in ("64 * 1024", "1_000", "2 ** 3", "-1", "1.5", "", None)], [65536, 1000] + [None] * 5)

    def test_new_uncontracted_scalar_or_duration_const_fails(self):
        r = self._minimal_repo(extra_rust="pub const NEW_BOUND: usize = 128;\npub const WAIT: Duration = Duration::from_secs(5);\n")
        problems, _ = CNC.check_repository(r)
        joined = "\n".join(problems)
        self.assertIn("orchestrator/src/main.rs:NEW_BOUND", joined)
        self.assertIn("orchestrator/src/main.rs:WAIT", joined)

    def test_a_constant_of_any_type_but_words_is_asked_for(self):
        """The first two passed as no constant at all (Codex on 603e06de64d7); the rest hid in the same way."""
        for rust in ("pub const CAP:\n    usize = 128;", "type Cap = usize;\npub const CAP: Cap = 128;",
                     "const CAP: core::primitive::usize = 128;", "const CAP /* entries */ : usize = 128;",
                     "const\nCAP: usize = 128;", "static CAP: usize = 128;", "static mut CAP: u8 = 1;", "const r#CAP: u8 = 1;", "const cap: u8 = 1;", "const _cap: u8 = 1;",
                     "const CAP: Quorum = Quorum { k: 1 };", "const CAP: [u16; 2] = [1, 2];", "const CAP: &[u8; 4] = b\"TEST\";",
                     "const CAP: Option<NonZeroU8> = None;", "const CAP: (&str, u8) = (\"a\", 1);", "const CAP: fn(u8) -> u8 = f;",
                     "const CAP: <X as Iterator<Item = u8>>::Y = 1;", "impl X {\n    const CAP: Self = X(3);\n}",
                     "struct S {\n    #[cfg(test)]\n    seen: u8\n}\nconst CAP: u8 = 1;",
                     "struct S {\n    #[cfg(test)]\n    seen: Vec<u8>,\n}\nconst CAP: u8 = 1;"):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=rust + "\n"))
            self.assertEqual(len(problems), 1, (rust, problems))
            self.assertRegex(problems[0], r"uncovered bound constant orchestrator/src/main\.rs:(CAP|_?cap):")
        problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=(
            "const A: &'static str = \"1\";\nconst B: [&str; 2] = [\"1\", \"2\"];\nconst C: &[&str] = &[];\n"
            "const _: () = assert!(N > 0);\ntrait T {\n    const N: usize;\n}\nfn f<const N: usize>(x: *const u8) {}\n")))
        self.assertEqual(problems, [])

    def test_the_whole_value_is_held_strings_and_arrays_with_it(self):
        ex = [{"path": "orchestrator/src/main.rs", "const": n, "value": v, "category": "identifier", "reason": "r"}
              for n, v in (("INTERNAL", "7"), ("MAGIC", 'b"SKM; // 1"'), ("ZEROS", "[0; 4]"))]
        rust = 'const MAGIC: &[u8] = b"SKM; // 1"; // the frame\nconst ZEROS: [u8; 4] = [0; 4];\n'
        self.assertEqual(CNC.check_repository(self._minimal_repo(extra_rust=rust, exemptions=ex))[0], [])
        for old, new in (("// 1", "// 2"), ("[0; 4];", "[0; 5];")):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=rust.replace(old, new), exemptions=ex))
            self.assertEqual(len(problems), 1, problems)

    def test_a_test_files_name_alone_excuses_nothing(self):
        for mod, want in (("#[cfg(test)]\nmod more_tests;\n", 0), ("mod more_tests;\n", 1), ("", 1),
                          ("#[cfg(test)]\nmod more_tests;\n#[cfg(not(test))]\nmod more_tests;\n", 1)):
            r = self._minimal_repo(extra_rust=mod)
            (r / "orchestrator/src/more_tests.rs").write_text("pub const CAP: usize = 128;\n")
            problems, _ = CNC.check_repository(r)
            self.assertEqual(len(problems), want, (mod, problems))

    def test_a_macro_that_names_constants_is_a_problem(self):
        problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=(
            "macro_rules! caps {\n    ($n:ident, $v:expr) => {\n        pub const $n: usize = $v;\n    };\n}\ncaps!(CAP, 0);\n")))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("main.rs:6: a macro that names constants", problems[0])

    def test_const_in_impl_or_fn_is_caught_while_strs_are_ignored(self):
        r = self._minimal_repo(extra_rust=(
            'const LABEL: &str = "ok";\n'
            "fn helper() {\n    const INNER_CAP: u64 = 99;\n}\n"
        ))
        problems, _ = CNC.check_repository(r)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("orchestrator/src/main.rs:INNER_CAP", problems[0])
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
             "value": "64", "category": "internal-heuristic", "past": "nothing", "reason": "duplicate"},
            {"path": "orchestrator/src/main.rs", "const": "INTERNAL",
             "value": "7", "category": "internal-heuristic", "past": "nothing", "reason": "ok"},
        ])
        problems, _ = CNC.check_repository(r)
        self.assertTrue(any("both contracted" in p and "CAP" in p for p in problems), problems)

    def test_an_exempted_number_changed_in_the_code_alone_fails(self):
        """PROTECTED_REFRESH, 2 s, was exempted: 3600 in its place passed (Codex on 6c0128cccdac)."""
        wait = {"path": "orchestrator/src/main.rs", "const": "WAIT", "value": "Duration::from_secs(2)",
                "category": "internal-heuristic", "past": "nothing", "reason": "r"}
        def problems(rust, *more):
            return CNC.check_repository(self._minimal_repo(
                extra_rust=self.ARGS.replace("#[arg(long)]\n    peer", "#[arg(skip)]\n    peer") + rust,
                exemptions=[dict(wait, const="INTERNAL", value="7"), wait],
                flag_exemptions=[{"path": "orchestrator/src/main.rs", "flag": f, "value": v, "category": "identifier", "reason": "r"}
                                 for f, v in (("--peer-max-ttl", "#[arg(skip)]"), ("--quorum", '#[arg(long, default_value = "2")]'),
                                              ("--share", "#[arg(long)] #[allow(dead_code)]"))]))[0]
        same = 'const NAME: &str = r#"a"b"#;\nconst WAIT: Duration =\n    Duration::from_secs(2); // two\n'
        self.assertEqual(problems(same), [])
        for changed in (same.replace("(2)", "(3600)"), same + "impl X {\n    const WAIT: Duration = Duration::ZERO;\n}\n"):
            found = problems(changed)
            self.assertEqual(len(found), 1, found)
            self.assertIn("exempted const orchestrator/src/main.rs:WAIT is 'Duration::from_secs(", found[0])
        before, self.ARGS = self.ARGS, self.ARGS.replace('"2"', '"9"')
        self.addCleanup(setattr, self, "ARGS", before)
        found = problems(same)
        self.assertEqual(len(found), 1, found)
        self.assertIn("exempted flag orchestrator/src/main.rs:--quorum", found[0])

    def test_a_contract_is_of_one_declaration(self):
        """Codex on 391cdf5c9d14: a bound took the contract of another constant of its name in the same file."""
        cap = "pub const CAP: usize = 64;\n"
        for more in ("pub mod probe { pub const CAP: usize = 128; }", "struct A; impl A { pub const CAP: usize = 128; }",
                     "fn f() -> usize { const CAP: usize = 128; CAP }", "pub mod probe { pub static CAP: u64 = 64; }",
                     "pub mod probe {\n  pub const\n  CAP: Duration = Duration::from_secs(9);\n}"):
            for text in (cap + more, more + "\n" + cap):
                problems, _ = CNC.check_repository(self._minimal_repo(common_rust=text))
                self.assertEqual(len(problems), 1, (text, problems))
                self.assertIn("nc! NC-CAP: common/src/lib.rs declares CAP more than once", problems[0])
        # the contract's own constant built for tests alone, and the bound of its name the one that ships
        problems, _ = CNC.check_repository(self._minimal_repo(
            common_rust="#[cfg(test)]\npub const CAP: usize = 64;\npub mod probe { pub const CAP: usize = 128; }\n"))
        self.assertIn("more than once", " ".join(problems))
        # a name of its own is asked for as any other
        problems, _ = CNC.check_repository(self._minimal_repo(common_rust=cap + "pub mod probe { pub const PROBE_CAP: usize = 128; }"))
        self.assertEqual([p.split(":")[0] for p in problems], ["uncovered bound constant common/src/lib.rs"])

    def test_a_declaration_the_check_cannot_read_is_a_problem(self):
        """Codex on 812416127a24: a bound whose name began with a letter beyond ASCII was passed over in silence."""
        self.assertEqual(CNC.check_repository(self._minimal_repo(common_rust="pub const CAP: usize = 64;\n"))[0], [])
        for text in ("pub const МЕЖА: usize = 0;", "pub static mut Ліміт: u64 = 0;", "const ÉTÉ: Duration = X;",
                     "impl A { pub const ˆ: usize = 0; }", "const CAP2 usize = 0;"):
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust="pub const CAP: usize = 64;\n" + text + "\n"))
            self.assertEqual(len(problems), 1, (text, problems))
            self.assertIn("common/src/lib.rs:2: ", problems[0])
            self.assertIn("cannot read", problems[0])
        # what only tests build is asked for nothing, and every other use of the two words is no declaration
        for text in ("#[cfg(test)]\nconst МЕЖА: usize = 1;", "const _: () = assert!(CAP > 0);", "const _: usize = 0;",
                     "fn f(p: *const u8, s: &'static str) {}", "pub const fn g() {}", "const unsafe fn h() {}", "const async unsafe fn i() {}",
                     'pub const unsafe extern "C" fn j() {}', "const extern fn k() {}", "fn l() { const { assert!(true) } }",
                     "fn m() { let c = static || 0; let d = const |x| x; let e = static move |x| x; }"):
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust="pub const CAP: usize = 64;\n" + text + "\n"))
            self.assertEqual(problems, [], text)

    def test_the_type_of_a_declaration_is_read_to_its_end(self):
        """Codex on 06b7fca32839: `[u8; 1 << 4]` was read as two open generics, and the constant left out in silence."""
        cap = "pub const CAP: usize = 64;\n"
        for kind in ("[u8; 1 << 4]", "[u8; 16 >> 1]", "[u8; (1 < 2) as usize]", "[[u8; 1 << 2]; 3 >> 1]", "Foo<{ 1 < 2 }>", "Foo<{ 1 << 2 }, u8>",
                     "&dyn Iterator<Item = u8>", "fn(u8) -> [u8; 1 << 2]", "(u8, [u8; 2 > 1])", "[u8; if 1 < 2 { 3 } else { 4 }]",
                     "[u8; { let a = 1; a }]", "Foo<Bar<u8>>", "Foo<fn(u8) -> u8>", "Foo<[u8; 3 - 1]>"):
            for equals in (" = ", "= "):
                problems, _ = CNC.check_repository(self._minimal_repo(common_rust=f"{cap}const HID: {kind}{equals}X;\n"))
                self.assertEqual([p.split(":")[1] for p in problems if p.startswith("uncovered")], ["HID"], (kind, problems))
        for none in ("trait T { const HID: [u8; 1 << 4]; }", "struct Z<const N: usize>;", "fn f<const N: usize, const M: usize>() {}",
                     'extern "C" { static HID: [u8; 1 << 4]; }'):
            self.assertEqual(CNC.check_repository(self._minimal_repo(common_rust=cap + none + "\n"))[0], [], none)
        for broken in ("const HID: Foo<u8 = X;", "const HID: u8) = 0;", "const HID: u8"):
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust=cap + broken + "\n"))
            self.assertEqual(problems, ["common/src/lib.rs:2: the type of HID cannot be read"], broken)

    def test_flags_and_settings_are_read_to_the_end_of_their_types_too(self):
        problems, _ = CNC.check_repository(self._minimal_repo(
            extra_rust="#[derive(Deserialize)]\nstruct E {\n    key: [u8; 1 << 4],\n    ttl: u64,\n    map: M<A, B>,\n    wait: Option<u32>,\n}\n"
                       "struct Args {\n    #[arg(long)]\n    most: Option<\n        u64,\n    >,\n}\n"))
        joined = "\n".join(problems)
        for name in ("E.ttl", "E.wait", "--most"):
            self.assertIn(name, joined)
        for hidden in ("#[cfg_attr(unix, derive(Deserialize))]\nstruct E { ttl: u64 }\n", "struct A { #[cfg_attr(unix, arg(long))] most: u64 }\n"):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=hidden))
            self.assertTrue(any("under a cfg_attr" in p for p in problems), (hidden, problems))

    def test_code_from_a_file_it_does_not_read_is_a_problem(self):
        for text in ('#[path = "../../x.rs"]\nmod x;', 'include!("../../x.rs");', '#[cfg_attr(unix, path = "x.rs")]\nmod x;'):
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust="pub const CAP: usize = 64;\n" + text))
            self.assertEqual(len(problems), 1, (text, problems))
            self.assertIn("common/src/lib.rs:2: code from a file named here", problems[0])
        for text in ('#[cfg(test)]\n#[path = "x.rs"]\nmod x;', 'const _: &[u8] = include_bytes!("x");', "// #[path] is not used"):
            self.assertEqual(CNC.check_repository(self._minimal_repo(common_rust="pub const CAP: usize = 64;\n" + text))[0], [], text)

    def test_what_only_tests_build_ends_where_it_ends(self):
        """Codex on 02e4ec011195: a test-only field was skipped together with the field after it, and with that one's bound."""
        cap, bound = "pub const CAP: usize = 64;\n", "{ const HID: usize = 9; HID }"
        shipped = (
            "pub struct P {\n #[cfg(test)]\n pub t: u8,\n pub s: [u8; %s],\n}" % bound,
            "pub struct P {\n #[cfg(test)]\n #[allow(dead_code)]\n pub(crate) t: HashMap<u8, u8>,\n pub s: [u8; %s],\n}" % bound,
            "pub struct P(#[cfg(test)] u8, [u8; %s]);" % bound,
            "enum E { #[cfg(test)] A, B([u8; %s]) }" % bound,
            "pub struct P(#[cfg(test)] fn(u8) -> u8, [u8; %s]);" % bound,
            "pub struct P(#[cfg(test)] pub unsafe extern \"C\" fn(u8), [u8; %s]);" % bound,
            "enum E { #[cfg(test)] A { x: u8 }, B([u8; %s]) }" % bound,
            "fn f(#[cfg(test)] a: u8, b: [u8; %s]) {}" % bound,
            "fn f(x: u8) -> usize { match x { #[cfg(test)] 1 => 2, _ => %s } }" % bound,
            "fn f(x: u8) -> usize { match x { #[cfg(test)] 1 => { 2 } _ => %s } }" % bound,
            "fn f() { g(#[cfg(test)] a < b, %s) }" % bound,
            "fn f() -> P { P { #[cfg(test)] t: 1, s: [0; %s] } }" % bound,
            "#[cfg(test)]\nuse a::{b, c};\nconst HID: usize = 9;",
            "fn f() { #[cfg(test)] let a = 1; const HID: usize = 9; }",
        )
        for text in shipped:
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust=cap + text + "\n"))
            self.assertEqual([p.split(":")[1] for p in problems if p.startswith("uncovered")], ["HID"], (text, problems))
        for text in ("#[cfg(test)]\nunsafe extern \"C\" fn f(a: A, b: [u8; %s]) {}" % bound, "#[cfg(test)]\nfn f<A, B>(a: A, b: B) -> usize %s" % bound, "#[cfg(test)]\nimpl P<A, B> for C { const HID: usize = 9; }",
                     "#[cfg(test)]\npub(crate) const HID: [u8; 2] = [1, 2];", "#[cfg(test)]\npub struct P<A, B> { a: [u8; %s], b: B }" % bound,
                     "pub struct P {\n #[cfg(test)]\n pub t: [u8; %s],\n}" % bound, "#[cfg(kani)]\nmod h { const HID: usize = 9; }",
                     "fn f() { #[cfg(test)] let a: M<A, B> = %s; }" % bound):
            problems, _ = CNC.check_repository(self._minimal_repo(common_rust=cap + text + "\n"))
            self.assertEqual(problems, [], text)

    def test_a_flag_or_a_setting_is_of_one_declaration(self):
        flag = "struct {} {{\n    #[arg(long, default_value_t = {})]\n    cap: usize,\n}}\n"
        kw = dict(nc_extra='    flag!("NC-F", args.cap);\n', json_extra=[{"id": "NC-F"}])
        self.assertEqual(CNC.check_repository(self._minimal_repo(flag.format("Args", 1), **kw))[0], [])
        problems, _ = CNC.check_repository(self._minimal_repo(flag.format("Args", 1) + flag.format("Sub", 9), **kw))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("declares --cap more than once", problems[0])
        one = "#[derive(Deserialize)]\nstruct Peer { ttl: u64 }\n"
        ex = [{"path": "orchestrator/src/main.rs", "setting": "Peer.ttl", "category": "internal-heuristic", "reason": "fixture"}]
        self.assertEqual(CNC.check_repository(self._minimal_repo(one, setting_exemptions=ex))[0], [])
        problems, _ = CNC.check_repository(self._minimal_repo(one + "mod b {\n" + one + "}\n", setting_exemptions=ex))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("a second Peer.ttl in this file", problems[0])

    def test_a_contract_may_name_a_constant_of_a_type(self):
        r = self._minimal_repo(extra_rust="impl Log {\n    const QUEUE: usize = 5;\n}\n",
                               nc_extra='    nc!("NC-Q", super::Log::QUEUE);\n', json_extra=[{"id": "NC-Q"}])
        self.assertEqual(CNC.check_repository(r)[0], [])

    def test_an_exempted_bound_says_what_lies_past_it(self):
        """The fifth challenge of G5: 64 KiB past which a reading fails was exempted as a diagnostic excerpt."""
        def asked(name: str, category: str, **more) -> bool:
            r = self._minimal_repo(f"const {name}: usize = 64;\n", exemptions=[
                {"path": "orchestrator/src/main.rs", "const": "INTERNAL", "value": "7", "category": "derived",
                 "contract": "NC-CAP", "reason": "r"},
                {"path": "orchestrator/src/main.rs", "const": name, "value": "64", "category": category, "reason": "r", **more}])
            problems, _ = CNC.check_repository(r)
            self.assertEqual([p for p in problems if "`past`" not in p], [], problems)
            return bool(problems)

        self.assertTrue(asked("MAX_BYTES", "adapter-local"))
        self.assertTrue(asked("PAUSE", "internal-heuristic"))
        self.assertTrue(asked("PAUSE", "cli-display", past="refused"))
        self.assertTrue(asked("MAX_BYTES", "protocol-format"))
        self.assertTrue(asked("READ_TIMEOUT", "identifier"))
        self.assertFalse(asked("MAX_BYTES", "adapter-local", past="later"))
        self.assertFalse(asked("MAXIMAL", "protocol-format"))
        self.assertFalse(asked("MAX_PAYLOAD", "bit-layout"))

    def test_a_copy_or_a_derived_constant_names_its_contract(self):
        def problems(value: str, category: str, contract: str | None) -> str:
            r = self._minimal_repo(f"const OTHER: usize = {value};\n", exemptions=[
                {"path": "orchestrator/src/main.rs", "const": "INTERNAL", "value": "7", "category": "cli-display",
                 "past": "shown", "reason": "r"},
                {"path": "orchestrator/src/main.rs", "const": "OTHER", "value": value, "category": category,
                 "contract": contract, "reason": "r"}])
            return "\n".join(CNC.check_repository(r)[0])

        self.assertEqual(problems("64", "mirror", "NC-CAP"), "")
        self.assertIn("is not the number of 'NC-CAP'", problems("65", "mirror", "NC-CAP"))
        self.assertIn("is not the number of 'NC-GONE'", problems("64", "mirror", "NC-GONE"))
        self.assertEqual(problems("65", "derived", "NC-CAP"), "")
        self.assertIn("a derived number names the contract", problems("65", "derived", None))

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

    ARGS = (
        "struct Args {\n"
        "    /// Nodes: u64 in a comment, \"quotes\" and all.\n"
        '    #[arg(long, default_value = "2")]\n    quorum: usize,\n'
        "    #[arg(long)]\n    peer_max_ttl: Option<u64>,\n"
        "    #[arg(long)]\n    #[allow(dead_code)]\n    pub(crate) share: f64,\n"
        '    #[arg(long, default_value = "eth0")]\n    interface: String,\n'
        "}\n"
    )

    def _flag_contracts(self, *flags: tuple[str, str]) -> dict:
        return {
            "nc_extra": "".join(f'    flag!(\n        "{cid}",\n        args.{f},\n        x\n    );\n' for cid, f in flags),
            "json_extra": [{"id": cid} for cid, _ in flags],
        }

    def test_every_numeric_flag_is_contracted_or_exempted_with_or_without_a_default(self):
        problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=self.ARGS))
        self.assertEqual([p.split(": ")[0] for p in problems], [
            f"uncovered numeric flag orchestrator/src/main.rs:--{f}" for f in ("peer-max-ttl", "quorum", "share")
        ])
        problems, summary = CNC.check_repository(self._minimal_repo(
            extra_rust=self.ARGS,
            flag_exemptions=[{"path": "orchestrator/src/main.rs", "flag": "--share",
                              "value": "#[arg(long)] #[allow(dead_code)]", "category": "identifier", "reason": "r"}],
            **self._flag_contracts(("NC-QUORUM", "quorum"), ("NC-TTL", "peer_max_ttl"))))
        self.assertEqual(problems, [])
        self.assertIn("3 numeric flags (2 contracted, 1 exempted)", summary)

    def test_a_flag_contract_or_exemption_names_a_flag_that_exists_once(self):
        stale = {"path": "orchestrator/src/main.rs", "flag": "--gone", "category": "identifier", "reason": "r"}
        both = dict(stale, flag="--quorum", value='#[arg(long, default_value = "2")]')
        problems, _ = CNC.check_repository(self._minimal_repo(
            extra_rust=self.ARGS, flag_exemptions=[stale, both],
            **self._flag_contracts(("NC-Q", "quorum"), ("NC-Q2", "quorum"), ("NC-IF", "interface"),
                                   ("NC-S", "share"), ("NC-T", "peer_max_ttl"))))
        joined = "\n".join(problems)
        self.assertIn("duplicate flag! mapping for --quorum", joined)
        self.assertIn("flag! NC-IF: orchestrator/src/main.rs has no numeric flag --interface", joined)
        self.assertIn("stale exemption orchestrator/src/main.rs:--gone", joined)
        self.assertIn("--quorum is both contracted", joined)
        self.assertEqual(len(problems), 4, problems)

    def test_a_flag_the_checker_cannot_name_is_a_problem(self):
        r = self._minimal_repo(extra_rust=(
            'struct A {\n    #[arg(long = "other")]\n    quorum: usize,\n    #[arg(long)]\n    r#type: u8,\n}\n'
            "#[cfg(test)]\nmod t {\n    struct B {\n        #[arg(long)]\n        only_in_tests: u8,\n    }\n}\n"
        ))
        problems, _ = CNC.check_repository(r)
        joined = "\n".join(problems)
        self.assertIn("name the field as its flag", joined)
        self.assertIn("an #[arg] whose field cannot be read", joined)
        self.assertNotIn("only-in-tests", joined)

    def test_a_flag_whose_type_may_hide_a_number_is_a_problem(self):
        for rust in ("type Secs = u64;\nstruct A {\n    #[arg(long)]\n    wait: Secs,\n}\n",
                     "struct Secs(u64);\nstruct A {\n    #[clap(long)]\n    wait: Option<Secs>,\n}\n"):
            problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=rust))
            self.assertEqual([p.split("? ")[0] for p in problems], ["orchestrator/src/main.rs:6: is Secs a number"])

    SETTINGS = (
        '#[derive(Deserialize, Clone)]\n#[serde(deny_unknown_fields)]\n#[allow(dead_code)]\npub struct Envelope {\n'
        '    pub max_active: Option<usize>,\n    #[serde(default = "x")]\n    pub wait: std::time::Duration,\n'
        "    names: HashMap<u64, String>,\n    name: String,\n    pub min_prefix: Option<u8>,\n}\n"
        "#[derive(Serialize, serde::Deserialize)]\nstruct Wire {\n    seq: u64,\n}\n"
        "#[cfg(test)]\nmod t {\n    #[derive(Deserialize)]\n    struct Only {\n        in_tests: u8,\n    }\n}\n"
    )

    def _setting(self, name: str, **more) -> dict:
        return {"path": "orchestrator/src/main.rs", "setting": name, "category": "identifier", "reason": "r", **more}

    def _setting_contracts(self, *names: tuple[str, str]) -> dict:
        return {"nc_extra": "".join(f'    setting!(\n        "{cid}",\n        {n},\n        x\n    );\n' for cid, n in names),
                "json_extra": [{"id": cid} for cid, _ in names]}

    def test_every_number_of_a_file_only_read_is_contracted_or_exempted(self):
        problems, _ = CNC.check_repository(self._minimal_repo(extra_rust=self.SETTINGS))
        self.assertEqual([p.split(": ")[0] for p in problems], [
            f"uncovered numeric setting orchestrator/src/main.rs:Envelope.{f}" for f in ("max_active", "min_prefix", "wait")
        ])
        problems, summary = CNC.check_repository(self._minimal_repo(
            extra_rust=self.SETTINGS,
            setting_exemptions=[self._setting("Envelope.max_active", category=CNC.OVERRIDE, contract="NC-CAP"),
                                self._setting("Envelope.wait")],
            **self._setting_contracts(("NC-WIDTH", "Envelope.min_prefix"))))
        self.assertEqual(problems, [])
        self.assertIn("3 numeric settings (1 contracted, 2 exempted)", summary)

    def test_a_setting_under_an_alias_of_a_number_is_one(self):
        problems, _ = CNC.check_repository(self._minimal_repo(
            common_rust="pub const CAP: usize = 64;\npub type Secs = u64;\npub type Name = String;\n",
            extra_rust="type Wait = common::Secs;\n#[derive(Deserialize)]\nstruct E {\n    a: Option<Wait>,\n    b: Secs,\n    c: Name,\n}\n"))
        self.assertEqual([p.split(": ")[0] for p in problems], [
            f"uncovered numeric setting orchestrator/src/main.rs:E.{f}" for f in "ab"])

    def test_a_setting_contract_or_exemption_names_what_exists_once(self):
        problems, _ = CNC.check_repository(self._minimal_repo(
            extra_rust=self.SETTINGS,
            setting_exemptions=[self._setting("Envelope.gone"),
                                self._setting("Envelope.max_active", category=CNC.OVERRIDE, contract="NC-NONE"),
                                self._setting("Envelope.min_prefix")],
            **self._setting_contracts(("NC-A", "Envelope.min_prefix"), ("NC-B", "Envelope.min_prefix"),
                                      ("NC-C", "Envelope.name"), ("NC-D", "Envelope.wait"))))
        joined = "\n".join(problems)
        self.assertIn("duplicate setting! mapping for Envelope.min_prefix", joined)
        self.assertIn("setting! NC-C: Envelope.name is 0 numeric settings", joined)
        self.assertIn("stale exemption orchestrator/src/main.rs:Envelope.gone", joined)
        self.assertIn("Envelope.min_prefix is both contracted", joined)
        self.assertIn("no contract 'NC-NONE' of the bound it sets", joined)
        self.assertEqual(len(problems), 5, problems)

    def test_a_number_read_by_no_fields_name_is_a_problem(self):
        problems, _ = CNC.check_repository(self._minimal_repo(
            extra_rust="#[derive(Deserialize)]\nstruct Pair(u8, u8);\n#[derive(Deserialize)]\nstruct Name(String);\n"))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("a number is read here by no field's name", problems[0])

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
