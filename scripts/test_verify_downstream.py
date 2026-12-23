"""Exercise the release gate and the notification command without a live consumer."""
import os
from pathlib import Path
import shutil
import subprocess
import textwrap
import unittest

from verify_downstream import verify


WORKFLOW = (Path(__file__).resolve().parents[1] / '.github/workflows/notify-downstream.yml').read_text()
REPO = 'example/sandcrab'
SHA = 'a' * 40
RUN = 'actions/runs/123'
JOBS = RUN + '/jobs?filter=latest&per_page=100'


def fixture():
    return {
        RUN: dict(head_branch='v1.0.0', head_sha=SHA, event='push', status='completed',
                  conclusion='success', path='.github/workflows/publish-sdks.yml',
                  head_repository={'full_name': REPO}),
        JOBS: {'jobs': [dict(name=n, conclusion='success')
                        for n in ('build', 'service / publish', 'installed-release')]},
        'releases/latest': dict(tag_name='v1.0.0', published_at='2026-12-21T00:53:09Z',
                                draft=False, prerelease=False),
        'commits/refs/tags/v1.0.0': {'sha': SHA},
        'commits/refs/tags/sdk/go/v1.0.0': {'sha': SHA},
    }


class NotificationTests(unittest.TestCase):
    def test_stable_tag_and_matching_sdk(self):
        self.assertEqual(verify(REPO, '123', fixture().__getitem__), ('v1.0.0', SHA))

    def test_tag_run_and_releases_must_agree(self):
        for path, change in [
            (RUN, dict(event='workflow_dispatch')), (RUN, dict(event='pull_request')),
            (RUN, dict(conclusion='failure')), (RUN, dict(head_repository={'full_name': 'other/fork'})),
            (RUN, dict(path='other.yml')), (RUN, dict(head_branch='v1.0.0-preview')),
            ('releases/latest', dict(tag_name='v1.0.1')), ('releases/latest', dict(draft=True)),
            ('releases/latest', dict(prerelease=True)), ('releases/latest', dict(published_at=None)),
            ('commits/refs/tags/v1.0.0', dict(sha='b' * 40)),
            ('commits/refs/tags/sdk/go/v1.0.0', dict(sha='b' * 40)),
        ]:
            data = fixture()
            data[path].update(change)
            with self.subTest(change=change, path=path), self.assertRaises(ValueError):
                verify(REPO, '123', data.__getitem__)
        for i in range(3):
            data = fixture()
            data[JOBS]['jobs'][i]['conclusion'] = 'skipped'
            with self.subTest(job=i), self.assertRaises(ValueError):
                verify(REPO, '123', data.__getitem__)
        with self.assertRaises(ValueError):
            verify(REPO, '../runs', self.fail)

    def test_secrets_are_isolated_from_verification(self):
        gate, notify = WORKFLOW.split('\n  notify:\n')
        self.assertIn("github.ref == 'refs/heads/main'", gate)
        self.assertIn("vars.DOWNSTREAM_DEPLOY_ENABLED == 'true'", gate)
        self.assertIn('run: python3 scripts/verify_downstream.py', gate)
        self.assertNotIn('secrets.', gate)
        self.assertIn('needs: verify', notify)
        self.assertIn('environment: downstream', notify)
        self.assertIn('timeout-minutes: 40', notify)
        self.assertIn('timeout-minutes: 38', notify)
        self.assertNotIn('uses:', notify)
        self.assertNotIn('continue-on-error', WORKFLOW)

    def test_one_fixed_command_no_remote_output_or_retry(self):
        script = textwrap.dedent(WORKFLOW.split('run: |\n', 1)[1])
        stub = r'''
ssh() {
    [[ ${!#} == check-release && ${@: -2:1} == notify@example.org ]] || exit 19
    [[ "$*" == *StrictHostKeyChecking=yes* && "$*" == *ConnectionAttempts=1* ]] || exit 20
    [[ "$*" == *ServerAliveInterval=30* && "$*" == *ServerAliveCountMax=10* ]] || exit 22
    [[ $(cat "$dir/hosts") == pin && $(cat "$dir/id") == key ]] || exit 21
    echo called >&3
    echo hidden
    echo hidden >&2
    return "$RESULT"
}
exec 3>&1
'''
        for code, key, target, called in [(0, 'key', 'notify@example.org', True),
                                         (7, 'key', 'notify@example.org', True),
                                         (1, '', 'notify@example.org', False),
                                         (1, 'key', '-oProxyCommand=bad', False)]:
            env = dict(os.environ, DEPLOY_TARGET=target, DEPLOY_SSH_KEY=key,
                       DEPLOY_HOST_KEY='pin', RESULT=str(code))
            process = subprocess.run([shutil.which('bash') or 'bash', '-c', stub + script], capture_output=True,
                                     env=env, text=True)
            self.assertEqual(process.returncode, code, process.stderr)
            self.assertEqual(process.stdout, 'called\n' if called else '')
            self.assertEqual(process.stderr, '')


if __name__ == '__main__':
    unittest.main()
