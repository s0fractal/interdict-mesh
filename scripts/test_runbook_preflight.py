"""runbook-rehearsal.sh refuses a host it does not own, and the refusal changes nothing.

Review of #153 (b48c098): the refusal of unmarked state ran after the EXIT cleanup trap was
armed, so it stopped interdictd and deleted the pilot0 link and the remote namespace
on the way out. Only file bytes were preserved. Here systemctl and ip are recording stubs and
the state paths are relocated (REHEARSAL_ROOT); only the refusal path is run (it exits before
any real change, so the stubs are never asked to do one).

    python3 scripts/test_runbook_preflight.py
"""
import base64
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock

SCRIPT = Path(__file__).resolve().parent / 'runbook-rehearsal.sh'
_spec = importlib.util.spec_from_file_location('holds_key', SCRIPT.parent / 'holds-key.py')
HOLDS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(HOLDS)
MUTATING = ('systemctl stop', 'systemctl start', 'ip link del', 'ip link add', 'ip netns del',
            'ip netns add', 'ip addr', 'ip link set')


class Preflight(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root, self.stubs = self.tmp / 'root', self.tmp / 'stubs'
        self.stubs.mkdir()
        self.calls = self.tmp / 'calls.log'
        for build in ('a', 'b'):
            (self.tmp / build).mkdir()

    def stub(self, name, body):
        path = self.stubs / name
        path.write_text('#!/bin/sh\necho "%s $*" >> %s\n%s\n' % (name, self.calls, body))
        path.chmod(0o755)

    def run_rehearsal(self, link_exists=False, netns=''):
        self.stub('systemctl', 'exit 0')
        self.stub('ip', 'case "$1 $2" in\n'
                        '  "link show") exit %d ;;\n'
                        '  "netns list") printf "%s" ;;\n'
                        'esac\nexit 0' % (0 if link_exists else 1, netns))
        env = dict(os.environ, REHEARSAL_ROOT=str(self.root),
                   PATH=str(self.stubs) + os.pathsep + os.environ['PATH'])
        result = subprocess.run([str(SCRIPT), str(self.tmp / 'a'), str(self.tmp / 'b')],
                                capture_output=True, text=True, env=env, timeout=30)
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return result, calls

    def assert_refused_untouched(self, result, calls):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('nothing changed', result.stdout)
        changed = [c for c in calls if c.startswith(MUTATING)]
        self.assertEqual(changed, [], 'a refusal stopped or removed something')

    def test_unmarked_state_is_refused_and_nothing_is_stopped_or_removed(self):
        data = self.root / 'var/lib/interdict/audit.log'
        data.parent.mkdir(parents=True)
        data.write_bytes(b'operator evidence')
        result, calls = self.run_rehearsal()
        self.assert_refused_untouched(result, calls)
        self.assertEqual(data.read_bytes(), b'operator evidence')

    def test_an_installed_unit_without_the_marker_is_refused(self):
        unit = self.root / 'etc/systemd/system/interdictd.service'
        unit.parent.mkdir(parents=True)
        unit.write_text('[Service]\n')
        self.assert_refused_untouched(*self.run_rehearsal())

    def test_an_existing_interface_or_namespace_is_refused(self):
        with self.subTest('pilot0'):
            self.assert_refused_untouched(*self.run_rehearsal(link_exists=True))
        self.calls.unlink(missing_ok=True)
        with self.subTest('remote'):
            self.assert_refused_untouched(*self.run_rehearsal(netns='remote (id: 0)\\n'))


class CurrentJournal(unittest.TestCase):
    def test_restore_failure_requires_current_invocation_and_drains_the_producer(self):
        source = SCRIPT.read_text()
        if 'restore_failure_in_current_journal()' in source:
            function = source.split('restore_failure_in_current_journal() {', 1)[1].split('\n}', 1)[0]
            predicate = 'restore_failure_in_current_journal() {' + function + '\n}\nrestore_failure_in_current_journal'
        else:
            predicate = next(line.split(' && pass', 1)[0] for line in source.splitlines()
                             if line.startswith('journalctl ') and 'Restore failed' in line)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / 'payload'
            payload.write_text('filler\n' * 100000)
            invocation = 'a' * 32
            for mode, expected in [('large-current', 0), ('stale-only', 1), ('unreadable', 1), ('partial-current', 1), ('bad-id', 1)]:
                (root / 'systemctl').write_text('#!/bin/sh\nprintf "%s\\n" "' + ('bad' if mode == 'bad-id' else invocation) + '"\n')
                (root / 'systemctl').chmod(0o755)
                journal = '#!/bin/sh\n'
                if mode == 'unreadable':
                    journal += 'exit 1\n'
                elif mode == 'partial-current':
                    journal += 'printf "Restore failed in this run\\n"\nexit 1\n'
                elif mode == 'stale-only':
                    journal += 'case "$*" in *"_SYSTEMD_INVOCATION_ID="*) exit 0 ;; esac\nprintf "Restore failed from a previous run\\n"\n'
                else:
                    journal += 'printf "Restore failed in this run\\n"\nexec cat "' + str(payload) + '"\n'
                (root / 'journalctl').write_text(journal)
                (root / 'journalctl').chmod(0o755)
                result = subprocess.run(['bash', '-c', 'set -o pipefail\n' + predicate],
                    capture_output=True, env=dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH']), timeout=10)
                self.assertEqual(result.returncode, expected, mode + ': ' + result.stderr.decode())


class HoldsKey(unittest.TestCase):
    """The rehearsal's search of the support bundle for the node key. It was two greps over shell strings: a key with a
    newline byte first was reported in a clean bundle (the red run of #154), and a key with zero bytes was not seen."""

    def look(self, key, data, name='sub/file', link=None):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as tar:
            if data is not None:
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
            if link is not None:
                entry = tarfile.TarInfo('link')
                entry.type, entry.linkname = tarfile.SYMTYPE, link
                tar.addfile(entry)
        return HOLDS.search(key, out.getvalue())

    def test_keys_a_shell_string_cannot_hold(self):
        keys = (b'\n' + bytes(range(65, 96)), bytes(range(65, 77)) + b'\nab\n' + bytes(range(100, 116)),
                b'\0\x91' * 16, bytes(range(224, 256)), b'abc*[.^$' * 4)
        clean = b'build="48ee525dd3aa"\n\nnothing of a key here\n' * 40
        for key in keys:
            self.assertEqual(self.look(key, clean), (0, ''), key)
            for lead in (b'', b'x', b'xy', b'xyz'):
                whole = base64.b64encode(lead + key + b'tail')
                for name, data in (('raw', lead + key), ('raw', key[7:23]), ('hex', lead + key.hex().encode()),
                                   ('hex', key.hex().upper().encode()), ('base64', whole),
                                   ('base64', base64.urlsafe_b64encode(lead + key + b'tail')), ('base64', base64.b64encode(key))):
                    code, out = self.look(key, clean + data + clean)
                    self.assertEqual(code, 1, (key, lead, name, out))
                    self.assertIn(name, out)
            self.assertEqual(self.look(key, clean + key[:15] + clean)[0], 0)

    def test_nothing_looked_for_is_not_a_clean_bundle(self):
        self.assertEqual(self.look(b'', b'data')[0], 2)
        self.assertEqual(self.look(bytes(range(15)), b'data')[0], 2)
        self.assertEqual(self.look(bytes(range(32)), None)[0], 2)
        self.assertEqual(HOLDS.search(bytes(range(32)), b'')[0], 2)
        self.assertEqual(HOLDS.search(bytes(range(32)), b'not an archive')[0], 2)
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(HOLDS, 'KEY', Path(tmp) / 'none'), \
                unittest.mock.patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(b''))), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(HOLDS.main(), 2)

    def test_a_name_is_searched_and_a_link_is_not_followed(self):
        key = bytes(range(32))
        self.assertEqual(self.look(key, b'data', name=key.hex())[0], 1)
        self.assertEqual(self.look(key, b'data', link='/x/' + key.hex())[0], 1)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'k').write_bytes(key)
            self.assertEqual(self.look(key, b'data', link=str(Path(tmp) / 'k')), (0, ''))

    def test_the_rehearsal_tells_the_three_answers_apart(self):
        text = SCRIPT.read_text()
        block = text[text.index('    held=0; where='):text.index('    esac\n', text.index('    held=0; where=')) + len('    esac\n')]
        for code, said in ((0, 'PASS the bundle holds no key bytes'), (1, 'FAIL the bundle contains key bytes: f: raw'),
                           (2, 'FAIL the bundle was not searched for key bytes: f: raw')):
            stubs = f'set -euo pipefail\npass() {{ echo "PASS $1"; }}\nfail() {{ echo "FAIL $1"; }}\nsudo() {{ echo "f: raw"; return {code}; }}\n'
            r = subprocess.run(['bash', '-c', stubs + 'REPO=r; bundle=/dev/null\n' + block], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.stdout.strip(), said, r.stderr)


if __name__ == '__main__':
    unittest.main()
