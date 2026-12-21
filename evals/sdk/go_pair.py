"""Run TestNativePair over two pinned loopback links to disposable services."""
from contextlib import ExitStack
from http.client import HTTPException
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'crates/sandcrab'))
from sandcrab_conformance import native
from sandcrab_conformance.host_calls import HostCallsProbe


def executable(source, target):
    shutil.copyfile(source, target)
    target.chmod(0o755)
    return target


def private(directory):
    directory.mkdir(mode=0o700)
    os.chown(directory, *native.CLIENT)
    return directory


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        raise


def connect(stack, probe, link):
    uid, gid = native.CLIENT
    assert uid != 0
    directory = private(probe.root / 'relay')
    options = dict(cwd=directory, user=uid, group=gid, extra_groups=[], env={})
    for role in ('node', 'client'):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes',
                        '-days', '1', '-subj', '/CN=sandcrab-' + role,
                        '-addext', 'subjectAltName=DNS:sandcrab-' + role,
                        '-addext', 'basicConstraints=CA:FALSE',
                        '-keyout', role + '.key', '-out', role + '.pem'],
                       check=True, timeout=10, umask=0o077, **options)
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        address = '127.0.0.1:' + str(reserved.getsockname()[1])
    endpoint = directory / 'api'
    processes = []
    for role, peer, path in [('node', 'client', probe.socket), ('client', 'node', endpoint)]:
        process = subprocess.Popen([link, role, '-address', address, '-socket', path,
                                    '-cert', directory / (role + '.pem'),
                                    '-key', directory / (role + '.key'),
                                    '-peer', directory / (peer + '.pem')], **options)
        stack.callback(stop, process)
        processes.append(process)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            raise RuntimeError('link process stopped')
        try:
            status, data = native.http(endpoint, 'GET', '/v1/info')
            assert status == 200 and data['serverId'] == probe.info['serverId']
            return str(endpoint)
        except (OSError, HTTPException):
            time.sleep(.05)
    raise TimeoutError('link startup')


def run(binary, tools, consumer, link):
    with ExitStack() as stack:
        probes = []
        for _ in range(2):
            probe = HostCallsProbe(binary, tools, None, ROOT / 'examples/sandcrab-host-calls.py')
            stack.callback(probe.cleanup)
            storage = probe.root / 'storage'
            storage.mkdir(mode=0o755)
            (storage / 'data').mkdir(mode=0o711)
            with probe.config.open('a') as config:
                config.write(f'''
[storage]
root = {json.dumps(str(storage))}
pool_bytes = 67108864
max_volume_bytes = 8388608
max_volume_inodes = 256
max_volumes = 4
max_records = 12
''')
            probe.setup()
            probes.append(probe)
        root = probes[0].root
        client = executable(consumer, root / 'go-consumer')
        relay = executable(link, root / 'sandcrab-link')
        a, b = [connect(stack, p, relay) for p in probes]
        uid, gid = native.CLIENT
        test = subprocess.run([client, '-test.run=^TestNativePair$', '-test.v'], cwd=root,
                              env={'SANDCRAB_PAIR_A': a, 'SANDCRAB_PAIR_B': b,
                                   'SANDCRAB_PAIR_STATE': str(private(root / 'state'))},
                              user=uid, group=gid, extra_groups=[], timeout=60,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(test.stdout)
        test.check_returncode()
        assert '--- PASS: TestNativePair (' in test.stdout
        for probe in probes:
            for kind in ('runs', 'sessions', 'volumes'):
                deadline = time.monotonic() + 5
                while True:
                    status, data = native.http(probe.socket, 'GET', '/v1/' + kind)
                    assert status == 200
                    if data['volumes' if kind == 'volumes' else 'ids'] == []:
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f'{kind} remained after cleanup')
                    time.sleep(.05)


if __name__ == '__main__':
    run(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
