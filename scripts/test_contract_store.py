"""scripts/contract-store.py: the store agrees with the tiers' signatures (ADR-0033).

An acceptance `carry` files is a record anyone can write: it counts only when the manifest and the
SSH signature it names verify and pin exactly the version it accepts. The two refusals below are the
witnesses of a contract and run on the base gate, so they use the standard library and ssh-keygen
only; `test_the_migrated_store_passes` needs warrant-graph (CI).

    python3 scripts/test_contract_store.py
"""
import contextlib
import hashlib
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
FILES = ['scripts/witness-pin.py', 'scripts/contract-store.py', '.github/witness-signers',
         'docs/witness-manifest.json', 'docs/witness-manifest.json.sig', 'docs/INVARIANTS.md']
NOT_A_SIGNATURE = b'-----BEGIN SSH SIGNATURE-----\nnot one\n-----END SSH SIGNATURE-----\n'


class ContractStore(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name).resolve()
        self.root = base / 'repo'
        for name in FILES:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.root / name)
        shutil.copytree(ROOT / '.warrant', self.root / '.warrant')
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        # An owner key of this fixture's own, trusted by a signers file of its own: the real keys
        # never enter a test, and what the fixture signs is all that can verify.
        self.key = base / 'owner'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'fixture owner', '-f', str(self.key)],
                       check=True, stdin=subprocess.DEVNULL)
        self.signers = base / 'signers'
        self.signers.write_text('owner namespaces="sokol-witness" ' + (base / 'owner.pub').read_text())

    def tearDown(self):
        self.temp.cleanup()

    def run_store(self, *args):
        return subprocess.run([sys.executable, 'scripts/contract-store.py', *args], cwd=self.root,
                              capture_output=True, text=True, timeout=120)

    def store(self):
        spec = importlib.util.spec_from_file_location('contract_store', self.root / 'scripts/contract-store.py')
        store = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(store)
        store.pin.configure_root(self.root)
        return store

    def sign(self, manifest):
        """The fixture owner's SSH signature over these manifest bytes."""
        path = self.key.with_name('manifest')
        path.write_bytes(manifest)
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', str(self.key), '-n', 'sokol-witness', str(path)],
                       check=True, stdin=subprocess.DEVNULL)
        signature = path.with_name('manifest.sig')
        data = signature.read_bytes()
        signature.unlink()
        return data

    def carry(self, target, manifest, signature):
        """An owner acceptance of `target` as `carry` files it: the attest line and its two blobs. Its id."""
        store = self.store()
        names = []
        for data in (manifest, signature):
            name = hashlib.sha256(data).hexdigest()
            (self.root / '.warrant/blobs' / name).write_bytes(data)
            names.append(name)
        body = {'target': target, 'verdict': 'accept', 'tier': 'owner', 'carried': True,
                'manifest': names[0], 'signature': names[1]}
        record = {'warrant': '3', 'kind': 'attest', 'actor': 's0fractal', 'at': 1800000000, 'prev': None,
                  'schema': None, 'lineage': None, 'refs': [names[0], names[1], target], 'guard': None, 'body': body}
        with (self.root / '.warrant/records.jsonl').open('a') as lines:
            lines.write(json.dumps({'record': record, 'sig': None}, sort_keys=True) + '\n')
        return store.pin.record_id(record)

    def refusals(self, acceptance):
        """What carried_problems says about one acceptance, under the fixture's signers."""
        return [p for p in self.store().carried_problems(self.signers) if p.startswith('acceptance ' + acceptance[:12])]

    def refused(self, acceptance):
        return [f'acceptance {acceptance[:12]} by s0fractal: no owner signature under {self.signers.name} pins its version']

    def test_the_migrated_store_passes(self):
        r = self.run_store('check')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'{len(self.store().pin.load_contracts(self.root))} contract lineages', r.stdout)

    def test_a_carried_acceptance_without_a_verifying_signature_is_refused(self):
        # One manifest pinning the leaf, carried twice: only the signature tells the two apart.
        leaf = self.store().pin.load_contracts(self.root)['IPC-A1']['version']
        manifest = json.dumps({'contracts_v2': {'IPC-A1': leaf}}).encode()
        signed = self.carry(leaf, manifest, self.sign(manifest))
        forged = self.carry(leaf, manifest, NOT_A_SIGNATURE)
        self.assertEqual(self.refusals(signed), [])
        self.assertEqual(self.refusals(forged), self.refused(forged))

    def test_a_real_signature_over_a_manifest_that_pins_another_version_is_refused(self):
        # A verifying signature over a manifest that pins a contract's leaf accepts that leaf, and not
        # the earlier version some later version replaced: a signature accepts nothing it does not name.
        store = self.store()
        records = store.pin.store_records(self.root)
        earlier = sorted(r['lineage'] for r in records.values() if r.get('schema') == store.pin.SCHEMA and r['lineage'])[0]
        rid = records[earlier]['body']['id']
        leaf = store.pin.load_contracts(self.root)[rid]['version']
        manifest = json.dumps({'contracts_v2': {rid: leaf}}).encode()
        signature = self.sign(manifest)
        named = self.carry(leaf, manifest, signature)
        other = self.carry(earlier, manifest, signature)
        self.assertEqual(self.refusals(named), [])
        self.assertEqual(self.refusals(other), self.refused(other))

    def test_an_acceptance_is_filed_by_whoever_signed(self):
        # The agents' key signs the active tier too (ADR-0041): what it signed is never the owner's word.
        store = self.store()
        leaf = store.pin.load_contracts(self.root)['IPC-A1']['version']
        manifest = json.dumps({'contracts_v2': {'IPC-A1': leaf}}).encode()
        by_s0fractal = self.carry(leaf, manifest, self.sign(manifest))
        key = (self.key.with_name('owner.pub')).read_text()
        self.assertEqual(self.refusals(by_s0fractal), [])
        self.signers.write_text('agent,owner namespaces="sokol-witness" ' + key)
        self.assertEqual(self.refusals(by_s0fractal), self.refused(by_s0fractal))
        manifest_file, signature_file = self.key.with_name('m'), self.key.with_name('s')
        manifest_file.write_bytes(manifest)
        signature_file.write_bytes(self.sign(manifest))
        self.assertEqual(store.signer(manifest_file, signature_file, self.signers, 'owner'), 'agent')
        self.signers.write_text('agent namespaces="sokol-witness" ' + key)
        self.assertIsNone(store.signer(manifest_file, signature_file, self.signers, 'owner'))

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


class TakenBack(unittest.TestCase):
    """What a pull request takes back of the active pins waits for another model family (ADR-0041)."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location('contract_store', ROOT / 'scripts/contract-store.py')
        self.store = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.store)
        self.base = json.loads((ROOT / 'docs/witness-manifest.json').read_text())

    def test_every_kind_of_loss_is_seen_and_an_addition_is_none(self):
        pin = self.store.pin
        rid = sorted(self.base[pin.ROWS])[0]
        w = self.base[pin.ROWS][rid]['witnesses'][0]

        def after(change):
            head = json.loads(json.dumps(self.base))
            change(head)
            return self.store.taken_back(self.base, head)
        self.assertEqual(after(lambda h: None), [])
        self.assertEqual(after(lambda h: (h[pin.ROWS].update({'NEW-1': {'statement': 'x', 'witnesses': ['Some.test_new']}}),
                                          h['witnesses'].update({'Some.test_new': ['x']}),
                                          h[pin.CONTRACTS].update({'NEW-1': 'x'}))), [])
        for change in (lambda h: h[pin.ROWS].pop(rid), lambda h: h[pin.ROWS][rid].update(statement='x'),
                       lambda h: h[pin.ROWS][rid].update(witnesses=[]), lambda h: h['witnesses'].update({w: ['x']}),
                       lambda h: h['witnesses'].pop(w), lambda h: h[pin.CLOSURES].update({w: ['x']}),
                       lambda h: h[pin.CONTRACTS].update({rid: 'x'}), lambda h: h[pin.TRUST].update({'scripts/witness-pin.py': None}),
                       lambda h: h[pin.BUILD].pop('Cargo.toml')):
            self.assertNotEqual(after(change), [])

    def test_no_pin_of_the_manifest_can_be_dropped_or_changed_unseen(self):
        # Every member of every field, taken out and given another value: a list of the losses thought of missed the
        # closures (2026-12-24: a dropped closure, and the weakened helper behind it, went by as nothing taken back).
        def seen(field, key, value):
            head = {**self.base, field: {k: v for k, v in self.base[field].items() if k != key}}
            if value is not None:
                head[field][key] = value
            return self.store.taken_back(self.base, head)
        for field, pins in self.base.items():
            self.assertTrue(pins, field)
            self.assertNotEqual(self.store.taken_back(self.base, {k: v for k, v in self.base.items() if k != field}), [], field)
            self.assertNotEqual(self.store.taken_back(self.base, {**self.base, field: {}}), [], field)
            for key in pins:
                self.assertNotEqual(seen(field, key, None), [], (field, key))
                other = {'statement': 'x', 'witnesses': []} if field == self.store.pin.ROWS else ['x']
                self.assertNotEqual(seen(field, key, other), [], (field, key))

    def test_only_another_family_that_read_these_pins_counts(self):
        recs = {'root': {'actor': 'claude', 'body': {'pr': 7}},
                'one': {'actor': 'claude', 'body': {'commit': 'c1'}}, 'two': {'actor': 'claude', 'body': {'commit': 'c2'}}}
        families = {'claude': 'anthropic', 'claude-2': 'anthropic', 'codex': 'openai'}
        self.store.at_commit = lambda commit, path: {'c1': b'old pins', 'c2': b'pins'}[commit]

        def count(pr=7, **accepted):
            rep = {'lineages': {'root': {'schema': 'pr-head@1', 'path': ['root', 'one', 'two']}},
                   'versions': {v: {'accepted_by': a} for v, a in accepted.items()}}
            return self.store.second_family(rep, recs, families, pr, b'pins')
        self.assertEqual(count(two=['codex']), ['codex'])
        self.assertEqual(count(one=['codex']), [])
        self.assertEqual(count(two=['claude-2', 'stranger']), [])
        self.assertEqual(count(two=[]), [])
        self.assertEqual(count(pr=8, two=['codex']), [])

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

    def test_the_owner_alone_is_told_from_the_agents(self):
        self.assertTrue(self.store.owner_only('# x\nowner a b\nagent a b\n'))
        self.assertFalse(self.store.owner_only('owner a b\nagent,owner a b\n'))


if __name__ == '__main__':
    unittest.main()
