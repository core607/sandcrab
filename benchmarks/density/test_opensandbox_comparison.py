"""Exercise the measurement protocol without running a density checkpoint."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load_client():
    path = Path(__file__).parent / 'opensandbox/client.py'
    spec = importlib.util.spec_from_file_location('comparison', path)
    client = importlib.util.module_from_spec(spec)
    # The controller suite does not install the measured SDK.
    with patch.dict(sys.modules, {
        'opensandbox': SimpleNamespace(Sandbox=None),
        'opensandbox.config': SimpleNamespace(ConnectionConfig=None),
    }):
        spec.loader.exec_module(client)
    return client


class ComparisonTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_worker_keeps_refusal_and_position_but_no_latency_samples(self):
        client = load_client()
        probe = client.Client()
        probe.boxes = [0, 1]
        counts = [0, 0]

        async def execute(box, argv):
            counts[box] += 1
            if box == 1 and counts[box] == 2:
                error = RuntimeError('secret')
                error.error = SimpleNamespace(code='EVENT_CAPACITY', message='secret')
                error.status_code = 429
                error.response_body = b'secret'
                raise error

        with patch.object(client, 'execute', execute):
            result = await probe.dispatch({'op': 'exercise', 'operations': 3, 'files': 64})
        self.assertEqual(counts, [3, 2])
        self.assertEqual(len(result['samples']), 1)
        self.assertEqual(sum(map(len, result['samples'][0].values())), 3)
        self.assertEqual(result['errors'], ['RuntimeError'])
        task = client.AgentWorkload(probe.seed, 1, files=64)
        task.next()
        self.assertEqual(result['failures'], [
            {'workerIndex': 1, 'commandIndex': 1, 'kind': task.next()['kind'],
             'error': 'RuntimeError', 'status': 429, 'code': 'EVENT_CAPACITY'},
        ])
        self.assertNotIn('secret', json.dumps(result))

    def test_unrecognized_provider_fields_are_not_retained(self):
        client = load_client()
        error = RuntimeError('secret')
        error.error = SimpleNamespace(code='UNKNOWN_PRIVATE_VALUE')
        error.status_code = 'secret'
        self.assertEqual(client.failure(error), {'error': 'RuntimeError', 'status': None, 'code': None})


if __name__ == '__main__':
    unittest.main()
