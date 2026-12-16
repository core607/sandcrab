"""Exercise the independent Go module as the disposable service's client UID."""
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'crates/sandcrab'))
from sandcrab_conformance import native
from sandcrab_conformance.host_calls import HostCallsProbe


def run(binary, tools, consumer):
    probe = HostCallsProbe(binary, tools, None, ROOT / 'examples/sandcrab-host-calls.py')
    try:
        probe.setup()
        client = probe.root / 'go-consumer'
        shutil.copyfile(consumer, client)
        client.chmod(0o755)
        uid, gid = native.CLIENT
        assert uid != 0
        test = subprocess.run([client, '-test.run=^TestNative$', '-test.v'], cwd=probe.root,
                              env={'SANDCRAB_GO_TEST_SOCKET': str(probe.socket)},
                              user=uid, group=gid, extra_groups=[], timeout=45,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(test.stdout)
        test.check_returncode()
        assert '--- PASS: TestNative (' in test.stdout
        for kind in ('runs', 'sessions'):
            status, data = native.http(probe.socket, 'GET', '/v1/' + kind)
            assert status == 200 and data['ids'] == []
    finally:
        probe.cleanup()


if __name__ == '__main__':
    run(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
