"""scripts/campaign.py: the VM's own maintenance is stopped before a campaign (ADR-0031 rule 5).

The 2026-10-20 campaign on candidate 776861e was cut at 6.47 h by apt-daily-upgrade.timer
restarting the node under test (needrestart). Each case replaces systemctl with a recorder.

    python3 scripts/test_campaign.py
"""
import importlib.util
from pathlib import Path
import re
import subprocess
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('campaign', HERE / 'campaign.py')
campaign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(campaign)
MESH = (HERE.parent / 'bench/mesh.sh').read_text()


def rust_constants():
    """The bounds as the code states them: `pub const NAME: usize = <expr>;` in block_table.rs,
    with BLOCKLIST_CAPACITY from common and FORGET_GRACE in seconds."""
    common = (HERE.parent / 'common/src/lib.rs').read_text()
    table = (HERE.parent / 'orchestrator/src/block_table.rs').read_text()
    names = {'BLOCKLIST_CAPACITY': int(re.search(r'pub const BLOCKLIST_CAPACITY: u32 = ([\d_]+);', common).group(1))}
    # Every usize constant, not only MAX_*: a bound may be stated through another (OWN_RESERVE),
    # also one declared further down (MAX_SUPPORT_TARGETS = MAX_KNOWN_CLAIMS): evaluated in passes.
    pending = re.findall(r'^pub const ([A-Z][A-Z0-9_]*): usize = ([^;]+);', table, re.M)
    while pending:
        left = []
        for name, expr in pending:
            try:
                # Literals (Python reads 65_536 too), names of other constants and products only,
                # and BLAKE3's digest length, 32 bytes by its specification.
                names[name] = eval(expr.replace('common::', '').replace('blake3::OUT_LEN', '32').replace(' as usize', ''), {'__builtins__': {}}, dict(names))
            except NameError:
                left.append((name, expr))
        if len(left) == len(pending):
            raise NameError(f'constants that name no constant: {[n for n, _ in left]}')
        pending = left
    names['FORGET_GRACE_SECS'] = int(re.search(r'pub const FORGET_GRACE: Duration = Duration::from_secs\((\d+)\);', table).group(1))
    return names


class Systemctl:
    """Answers `systemctl cat|stop|mask|is-enabled UNIT` for a set of known units."""

    def __init__(self, known, failing=()):
        self.known, self.failing, self.calls = set(known), set(failing), []

    def __call__(self, argv, **_):
        verb, unit = argv[1], argv[2]
        self.calls.append((verb, unit))
        code = 0 if unit in self.known and (verb, unit) not in self.failing else 1
        out = 'masked\n' if verb == 'is-enabled' and ('mask', unit) in self.calls else ''
        return subprocess.CompletedProcess(argv, code, stdout=out, stderr='')


class QuietHost(unittest.TestCase):
    def test_every_known_maintenance_unit_is_stopped_and_masked(self):
        fake = Systemctl(campaign.QUIET)
        with mock.patch.object(campaign.subprocess, 'run', fake):
            done = campaign.quiet_host()
        self.assertEqual(done, {unit: 'masked' for unit in campaign.QUIET})
        for unit in campaign.QUIET:
            self.assertLess(fake.calls.index(('stop', unit)), fake.calls.index(('mask', unit)))

    def test_an_absent_unit_is_recorded_not_touched(self):
        fake = Systemctl({'apt-daily.timer'})
        with mock.patch.object(campaign.subprocess, 'run', fake):
            done = campaign.quiet_host()
        self.assertEqual(done['unattended-upgrades.service'], 'absent')
        self.assertNotIn(('mask', 'unattended-upgrades.service'), fake.calls)

    def test_a_unit_that_cannot_be_masked_refuses_the_campaign(self):
        fake = Systemctl(campaign.QUIET, failing={('mask', 'apt-daily-upgrade.timer')})
        with mock.patch.object(campaign.subprocess, 'run', fake):
            with self.assertRaises(SystemExit):
                campaign.quiet_host()


class Profiles(unittest.TestCase):
    def test_rc1_judges_a_plateau_only_in_a_phase_without_restarts(self):
        chaos, plateau = campaign.PROFILES['rc1']
        self.assertNotIn('SOAK_PLATEAU', chaos['env'])
        self.assertEqual(plateau['env']['SOAK_PLATEAU'], '1')
        self.assertGreater(int(plateau['env']['RESTART_EVERY']), plateau['minutes'] * 60)

    def test_rc1_blocks_outlive_the_settle_so_the_final_agreement_is_not_on_an_empty_table(self):
        # bench/mesh.sh soak settles 90 s, then looks for agreement for up to 30 s.
        for phase in campaign.PROFILES['rc1']:
            self.assertGreater(int(phase['env']['TTL']), 90 + 30, phase['name'])

    def test_the_plateau_drives_the_event_memory_past_its_bound(self):
        # The event memory keeps every new event id 24 h, up to MAX_EVENTS: at the soak's 5
        # signals/s on 3 nodes it fills in about 11 h, so the plateau saturates it first, and the
        # bench checks every node evicted.
        env = campaign.PROFILES['rc1'][1]['env']
        self.assertGreater(int(env['SOAK_SATURATE']), rust_constants()['MAX_EVENTS'])

    def test_the_plateau_is_judged_after_every_record_can_be_forgotten_with_six_samples_a_third(self):
        # bench/mesh.sh judges from max(TTL, TTL_MAX) + FORGET_GRACE on, one sample a minute.
        plateau = campaign.PROFILES['rc1'][1]
        env = plateau['env']
        self.assertEqual(int(re.search(r'FORGET_GRACE_S=(\d+)', MESH).group(1)), rust_constants()['FORGET_GRACE_SECS'])
        settled = max(int(env['TTL']), int(env['TTL_MAX'])) + rust_constants()['FORGET_GRACE_SECS']
        self.assertGreaterEqual((plateau['minutes'] * 60 - settled) // 60, 3 * 6)
        # The cycled targets are all signalled several times before the judged window begins.
        self.assertLess(int(env['SOAK_DISTINCT']) / 5 * 3, settled)

    def test_the_measurement_was_taken_at_the_bounds_the_code_has(self):
        self.assertEqual(campaign.MEMORY['bounds'], {k: rust_constants()[k] for k in campaign.MEMORY['bounds']})

    def test_the_plateau_ceilings_are_the_measured_bounds_plus_each_peers_replay_memory(self):
        env, memory = campaign.PROFILES['rc1'][1]['env'], campaign.MEMORY
        peers = campaign.NODES - 1
        self.assertGreaterEqual(int(env['SOAK_RSS_BOUND_KB']) * 1024,
                                memory['all_bounds']['rss_kb'] * 1024 + peers * memory['replay_guard_bytes_per_peer'])
        self.assertLess(int(env['SOAK_RSS_BOUND_KB']) - 1, memory['all_bounds']['rss_kb'] + peers * memory['replay_guard_bytes_per_peer'] / 1024)
        floors = memory['bounds']['MAX_MESH_FLOORS'] * memory['state_bytes_per_entry']['mesh floor']
        self.assertEqual(int(env['SOAK_STATE_CEILING_BYTES']), memory['all_bounds']['state_bytes'] + floors)

    def test_long_keeps_the_24_and_72_hour_phases(self):
        self.assertEqual([p['minutes'] for p in campaign.PROFILES['long']], [24 * 60, 72 * 60])

    def test_every_judged_plateau_lives_through_its_phase_without_a_restart(self):
        judged = [(name, p) for name, plan in campaign.PROFILES.items() for p in plan if p['env'].get('SOAK_PLATEAU') == '1']
        self.assertEqual([(name, p['name']) for name, p in judged], [('rc1', 'plateau'), ('long', '24h')])
        for name, phase in judged:
            # The bench restarts at the due time even in the loop's last turn, so equal is not enough.
            self.assertGreater(int(phase['env']['RESTART_EVERY']), phase['minutes'] * 60 + 3600, (name, phase['name']))

    def test_long_also_wears_the_nodes_with_the_benchs_own_restarts_and_cuts(self):
        # 72 h with a restart every 10 min and 300 s blocks: what the 24 h without restarts leaves out.
        wear = campaign.PROFILES['long'][1]
        self.assertEqual((wear['name'], wear['env']), ('72h', {}))


class Plan(unittest.TestCase):
    def test_the_worker_runs_the_profile_the_receipt_names(self):
        receipt = {'campaign': 'rc1', 'plan': campaign.PROFILES['rc1']}
        self.assertIs(campaign.plan_of(receipt), campaign.PROFILES['rc1'])

    def test_an_edited_plan_in_the_receipt_is_refused_not_run(self):
        edited = [dict(step, env={**step['env'], 'BENCH_OUT': '/elsewhere'}) for step in campaign.PROFILES['rc1']]
        self.assertIsNone(campaign.plan_of({'campaign': 'rc1', 'plan': edited}))
        self.assertIsNone(campaign.plan_of({'campaign': 'other', 'plan': campaign.PROFILES['rc1']}))


class WorkerRestart(unittest.TestCase):
    """Issue #65: a restarted --worker (e.g. needrestart) must record REFUSED_RESTARTED, never crash leaving RUNNING."""

    def _run_worker(self, initial_status='RUNNING', create_phase_dir=True):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_p = root / 'orchestrator'; bin_p.write_bytes(b'bin')
            mon_p = root / 'monitor'; mon_p.write_bytes(b'mon')
            out_p = root / 'out'; out_p.mkdir()
            if create_phase_dir:
                (out_p / 'chaos').mkdir(mode=0o700)
            receipt = {
                'profile': 'sokol.vm-campaign.v2',
                'campaign': 'rc1',
                'status': initial_status,
                'source_commit': 'deadbeef',
                'bench_sha256': campaign.digest(campaign.ROOT / 'bench/mesh.sh'),
                'binary_sha256': campaign.digest(bin_p),
                'monitor_sha256': campaign.digest(mon_p),
                'plan': campaign.PROFILES['rc1'],
                'phases': [{'name': 'chaos', 'minutes': 60, 'status': 'RUNNING'}],
            }
            (out_p / 'report.json').write_text(json.dumps(receipt))
            argv = ['campaign.py', '--worker', '--binary', str(bin_p), '--monitor', str(mon_p), '--output', str(out_p)]
            vm_ok = subprocess.CompletedProcess(['systemd-detect-virt', '--vm'], 0, stdout='kvm\n', stderr='')
            with mock.patch.object(campaign.sys, 'argv', argv), \
                 mock.patch.object(campaign.platform, 'system', return_value='Linux'), \
                 mock.patch.object(campaign.os, 'geteuid', return_value=0), \
                 mock.patch.object(campaign.subprocess, 'run', return_value=vm_ok), \
                 mock.patch.object(campaign, 'git', return_value='deadbeef'):
                rc = campaign.main()
            return rc, json.loads((out_p / 'report.json').read_text())

    def test_restarted_worker_with_running_receipt_writes_refused_restarted(self):
        rc, saved = self._run_worker(initial_status='RUNNING', create_phase_dir=True)
        self.assertEqual(rc, 1)
        self.assertEqual(saved['status'], 'REFUSED_RESTARTED')
        self.assertEqual(saved['previous_status'], 'RUNNING')

    def test_worker_finding_existing_phase_dir_writes_refused_restarted_not_file_exists_error(self):
        rc, saved = self._run_worker(initial_status='LAUNCHING', create_phase_dir=True)
        self.assertEqual(rc, 1)
        self.assertEqual(saved['status'], 'REFUSED_RESTARTED')
        self.assertEqual(saved['restarted_phase'], 'chaos')


if __name__ == '__main__':
    unittest.main()
