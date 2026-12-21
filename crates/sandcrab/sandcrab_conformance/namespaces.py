"""Observe namespace isolation and host metadata policy in real workloads."""
import base64
import json
import os
import secrets
import shlex
import uuid


OBSERVE = """import json, os, socket, subprocess
from pathlib import Path
names = ('mnt', 'user', 'net', 'ipc', 'pid', 'uts', 'cgroup')
child = subprocess.run(['unshare', '-U', 'true'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
print(json.dumps({'uid': os.geteuid(), 'hostname': socket.gethostname(), 'nestedExit': child.returncode,
                  'cgroup': Path('/proc/self/cgroup').read_text().strip(),
                  'ns': {name: os.readlink('/proc/self/ns/' + name) for name in names}}))
"""
LIBC = 'import ctypes, json\nlibc = ctypes.CDLL(None, use_errno=True)\n'

REDUCED = LIBC + """import errno, os, subprocess
from pathlib import Path
assert os.listdir('/proc') == []
assert os.statvfs('/proc').f_flag & os.ST_RDONLY
for call in (libc.uname, libc.sysinfo):
    assert call(ctypes.create_string_buffer(1024)) == -1 and ctypes.get_errno() == errno.EPERM, call
result = subprocess.run(['uname', '-r'], capture_output=True)
assert result.returncode != 0 and not result.stdout
"""


def check_metadata(probe):
    from .host_calls import Calls
    from .native import http

    assert probe.info['profiles']['python']['reduceHostMetadata'] is False
    assert probe.info['profiles']['reduced']['reduceHostMetadata'] is True
    run = probe.submit(LIBC + """import os
assert os.uname().nodename == 'sandcrab'
assert libc.sysinfo(ctypes.create_string_buffer(1024)) == 0
assert open('/proc/meminfo').readline().startswith('MemTotal:')
""")
    value = probe.wait(run)
    assert value['state'] == 'succeeded', value
    probe.forget(run)
    run = probe.submit(REDUCED, profile='reduced')
    value = probe.wait(run)
    assert value['state'] == 'succeeded', value
    probe.forget(run)
    for path in ('runs', 'sessions'):
        request = {**run, 'id': str(uuid.uuid4()), 'reduceHostMetadata': False}
        if path == 'sessions':
            request.pop('command')
        status, value = http(probe.socket, 'POST', '/v1/' + path, request)
        assert status == 400 and value['error']['code'] == 'INVALID_REQUEST', value
        assert http(probe.socket, 'GET', f'/v1/{path}/{request["id"]}')[0] == 404
    probe.done('finite-metadata-policy-default-opt-in-and-override-refusal')

    session = probe.session_open(profile='reduced')
    try:
        program = REDUCED + """Path('.sb').mkdir()
Path('.sb/commands.json').write_text(json.dumps({'version':1,'commands':[{'name':'ping','host':True}]}))
assert subprocess.check_output(['sb','ping']) == b'pong'
"""
        run, _ = probe.session_exec(session, 'python3 -c ' + shlex.quote(program), wait=False)
        with Calls(probe.socket, run) as events:
            call = events.until('call')
            assert json.loads(base64.b64decode(call['base64'])) == {'command': 'ping', 'args': {}}
            path = f'/v1/runs/{run["id"]}/calls/{call["id"]}/reply'
            assert http(probe.socket, 'POST', path, {'base64': base64.b64encode(b'pong').decode()})[0] == 200
            assert events.until('result')['run']['state'] == 'succeeded'
        probe.forget(run)
    finally:
        probe.session_close(session)
        probe.session_forget(session)
    probe.done('reduced-shell-runs-python-and-sb-host-call')


def check_namespaces(probe):
    def guest(session, program):
        run, value = probe.session_exec(session, 'python3 -c ' + shlex.quote(program))
        assert value['state'] == 'succeeded', value
        probe.forget(run)
        return json.loads(value['result']['stdout'])

    sessions = []
    try:
        for _ in range(2):
            sessions.append(probe.session_open())
        first, second = (guest(shell, OBSERVE) for shell in sessions)
        assert first['uid'] == second['uid'] == probe.uid
        for name, namespace in first['ns'].items():
            assert len({namespace, second['ns'][name], os.readlink('/proc/self/ns/' + name)}) == 3, (name, first, second)
        assert first['nestedExit'] != 0 and second['nestedExit'] != 0
        probe.done('two-same-uid-shells-own-private-namespaces-and-refuse-nested-unshare-user')
        assert first['hostname'] == second['hostname'] == 'sandcrab'
        assert first['cgroup'] == second['cgroup'] == '0::/'
        probe.done('private-uts-hostname-and-cgroup-root-hide-host-unit-names')

        key = secrets.randbelow(0x7ffffffe) + 1
        segment = guest(sessions[0], LIBC + f'print(libc.shmget({key}, 4096, 0o3600))')
        assert segment >= 0, 'Could not create the SysV shared memory segment'
        try:
            assert guest(sessions[0], LIBC + f'print(libc.shmget({key}, 0, 0))') == segment
            lookup = LIBC + f'import errno\nvalue = libc.shmget({key}, 0, 0)\nprint(json.dumps([value, ctypes.get_errno() == errno.ENOENT]))'
            assert guest(sessions[1], lookup) == [-1, True]
        finally:
            assert guest(sessions[0], LIBC + f'print(libc.shmctl({segment}, 0, None))') == 0
        probe.done('sysv-shared-memory-remains-visible-only-to-its-owning-session')
    finally:
        for session in sessions:
            probe.session_close(session)
            probe.session_forget(session)
