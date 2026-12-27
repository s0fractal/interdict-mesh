"""What sees a pull request take back a pinned witness is the base's own: the script, the keys, the families (ADR-0041).

    python3 scripts/test_loss_step.py        # needs warrant-graph, as the step does
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FILES = ['scripts/witness-pin.py', 'scripts/contract-store.py', '.github/witness-signers', 'docs/witness-manifest.json']


class LossStep(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / 'repo'
        for name in FILES:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.root / name)
        shutil.copytree(ROOT / '.warrant', self.root / '.warrant')
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        spec = importlib.util.spec_from_file_location('contract_store', ROOT / 'scripts/contract-store.py')
        self.store = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.store)
        self.base = json.loads((ROOT / 'docs/witness-manifest.json').read_text())

    def test_the_step_that_sees_a_loss_is_the_bases_own(self):
        # Until 2026-12-27 the step ran the pull request's own script: one change dropped a witness and what would see it.
        ci = (ROOT / '.github/workflows/ci.yml').read_text()
        step = ci.split("- name: What the change takes back of the pinned witnesses has a second family's accept\n")[1].split('\n      - ')[0]
        script = '\n'.join(line[10:] for line in step.split('        run: |\n')[1].splitlines())
        git = ['git', '-C', str(self.root), '-c', 'user.name=t', '-c', 'user.email=t@t']
        subprocess.run([*git, 'remote', 'add', 'origin', str(self.root)], check=True)
        subprocess.run([*git, 'add', '-A'], check=True)
        subprocess.run([*git, 'commit', '-qm', 'base'], check=True)
        base = subprocess.run([*git, 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True).stdout.strip()

        def run():
            env = {**os.environ, 'BASE': base, 'PR': '7', 'PATH': f'{Path(sys.executable).parent}:{os.environ["PATH"]}'}
            return subprocess.run(['bash', '-ec', script], cwd=self.root, env=env, capture_output=True, text=True, timeout=120)
        self.assertIn('nothing pinned at the base is taken back', run().stdout)
        manifest = json.loads((self.root / 'docs/witness-manifest.json').read_text())
        manifest['witnesses'].pop(sorted(manifest['witnesses'])[0])
        (self.root / 'docs/witness-manifest.json').write_text(json.dumps(manifest))
        for name in ('contract-store.py', 'witness-pin.py', 'json.py'):
            (self.root / 'scripts' / name).write_text('raise SystemExit(0)\n')
        said = run()
        self.assertEqual(said.returncode, 1, said.stderr)
        self.assertIn('waits for an accept by another model family', said.stdout)

    def test_who_may_accept_a_loss_is_the_bases_word(self):
        # A pull request that adds a key, a role or a family for its own accepter is judged by the rules it found.
        pin, asked = self.store.pin, {}
        rules = {'.github/witness-signers': b'agent,owner a b\n', 'docs/witness-manifest.json': json.dumps(self.base).encode(),
                 '.warrant/v3.json': b'{"trust": "base", "profile": "base"}', '.warrant/merge.json': b'{"actor_families": "base"}'}
        engine, store = types.ModuleType('warrant.engine'), types.ModuleType('warrant.store')
        engine.assess = lambda snap, trust, profile: asked.update(trust=trust, profile=profile)
        store.Store = lambda path: types.SimpleNamespace(snapshot=lambda: None)
        self.store.at_commit = lambda commit, path: rules[path]
        self.store.second_family = lambda rep, recs, families, pr, pins: asked.update(families=families) or []
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(ROOT / '.warrant', Path(tmp, '.warrant'))
            Path(tmp, 'docs').mkdir()
            Path(tmp, 'docs/witness-manifest.json').write_text(json.dumps({**self.base, pin.ROWS: {}}))
            pin.configure_root(Path(tmp))
            with mock.patch.dict(sys.modules, {'warrant': types.ModuleType('warrant'), 'warrant.engine': engine, 'warrant.store': store}), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.store.weakened('b' * 40, 7), 1)
        self.assertEqual(asked, {'trust': 'base', 'profile': 'base', 'families': 'base'})


if __name__ == '__main__':
    unittest.main()
