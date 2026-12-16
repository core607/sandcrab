"""Run the optional image client as an ordinary user against disposable native storage."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'crates/sandcrab'))
from sandcrab_conformance import native
from sandcrab_conformance.rootfs import RootfsProbe


def verify(p, inputs):
    helper = p.root / 'sandcrab-image'
    shutil.copyfile(inputs / helper.name, helper)
    helper.chmod(0o755)
    token = p.root / 'client.token'
    token.write_bytes((p.root / 'token').read_bytes())
    token.chmod(0o600)
    uid, gid = native.CLIENT
    assert uid != 0
    os.chown(token, uid, gid)

    def prepare(*args, tcp=False, fail=False):
        flags = (['--endpoint', f'http://127.0.0.1:{p.port}', '--token-file', token]
                 if tcp else ['--socket', p.socket])
        result = subprocess.run([helper, '--sandcrab', p.binary, *flags, *args],
                                user=uid, group=gid, extra_groups=[], cwd=p.root,
                                env={'PATH': '/usr/bin:/bin'}, timeout=100, capture_output=True, text=True)
        if fail:
            assert result.returncode != 0, result
            return
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    roots = []
    for name in ('build.tar', 'local.tar'):
        source = p.root / name
        shutil.copyfile(inputs / name, source)
        source.chmod(0o644)
        tree = prepare('--profile', 'python', 'archive', source)
        prepare('--profile', 'python', '--expected-id', '0' * 64, 'archive', source, fail=True)
        assert prepare('--profile', 'python', '--expected-id', tree['id'], 'archive', source, tcp=True) == tree
        roots.append(tree['id'])

    tree = p.root / 'root'
    shutil.copytree(inputs / 'context/root', tree)
    roots.append(prepare('--profile', 'python', 'root', tree)['id'])
    bundle = p.root / 'tools'
    bundle.mkdir()
    tool = bundle / 'tool'
    tool.write_text('#!/bin/bash\nprintf tool-ok\n')
    tool.chmod(0o755)
    prepare('--profile', 'python', 'root', bundle, fail=True)
    layer = prepare('--profile', 'python', 'tools', bundle)['id']
    for base in roots:
        recipe = prepare('compose', base, layer)
        assert recipe['layers'] == [base, layer]
        first = p.session_open(templateId=recipe['id'], rootfs=True)
        other = p.session_open(templateId=recipe['id'], rootfs=True)
        assert p.execute(first, 'test -z "${INHERITED+x}" && /tool') == 'tool-ok'
        assert p.execute(first, 'printf dirty > /tool; cat /tool') == 'dirty'
        assert p.execute(other, '/tool') == 'tool-ok'
        assert native.http(p.socket, 'DELETE', '/v1/templates/' + recipe['id'])[0] == 409
        for session in (first, other):
            p.session_close(session)
            p.session_forget(session)
    invalid = p.session_open(templateId=layer, rootfs=True, wait=False)
    assert p.session_wait(invalid, terminal=True)['state'] == 'failed'
    p.session_forget(invalid)
    print('Verified local image, Dockerfile and directory roots with a shared tool tree.')


def main(binary, tools, inputs):
    probe = RootfsProbe(binary, tools, None)
    probe.config.write_text(probe.config.read_text().replace('max_templates = 2', 'max_templates = 16'))
    try:
        probe.setup()
        verify(probe, inputs)
    finally:
        probe.cleanup()


if __name__ == '__main__':
    main(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
