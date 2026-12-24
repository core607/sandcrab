"""Run identical, validated commands against both services using one upstream SDK."""
import asyncio
from datetime import timedelta
from importlib.metadata import version
import json
from pathlib import Path
import sys
import time

from opensandbox import Sandbox
from opensandbox.config import ConnectionConfig
from protocol import load
from workload import AgentWorkload


# Never serialize the SDK exception, response body or service credentials.
ADMISSION_CODES = frozenset({
    "EVENT_CAPACITY", "COMMAND_HISTORY_CAPACITY", "CONTEXT_CAPACITY", "QUEUE_CAPACITY",
    "SESSION_CAPACITY", "RESULT_CAPACITY", "SANDBOX_CAPACITY", "NATIVE_OPERATION_FAILED",
    "FILE_CAPACITY", "STORAGE_CAPACITY", "RATE_LIMIT",
})


def failure(error):
    status = getattr(error, "status_code", None)
    code = getattr(getattr(error, "error", None), "code", None)
    return {"error": type(error).__name__,
            "status": int(status) if isinstance(status, int) and 100 <= status < 600 else None,
            "code": code if isinstance(code, str) and code in ADMISSION_CODES else None}


def elapsed(start):
    return (time.perf_counter_ns() - start) / 1_000_000


async def execute(box, argv):
    result = await box.commands.run(argv)
    if result.exit_code != 0 or result.error is not None or result.complete is None:
        raise RuntimeError("Command did not complete successfully")
    return "".join(chunk.text for chunk in result.logs.stdout)


class Client:
    def __init__(self):
        self.connection = None
        self.image = None
        self.boxes = []
        self.seed = load()["seed"]

    async def create(self, ttl):
        start = time.perf_counter_ns()
        box = await Sandbox.create(self.image, connection_config=self.connection, timeout=timedelta(seconds=ttl),
                                   resource={"cpu": "0.25", "memory": "64Mi"})
        self.boxes.append(box)
        create = elapsed(start)
        output = await execute(box, ["python3", "-c", "print(6 * 7)"])
        if output.strip() != "42":
            raise RuntimeError("Incorrect first command output")
        return {"createMs": create, "createAndFirstCommandMs": elapsed(start)}

    async def seed_latest(self, files):
        box = self.boxes[-1]
        script = Path(__file__).with_name("workload.py").read_text()
        await box.files.write_file("/workspace/generator.py", script)
        # Both services use the same corpus generator and validate its returned digest.
        out = await execute(box, ["bash", "-ec", "mkdir -p /workspace/case && python3 /workspace/generator.py --root "
                            f"/workspace/case --seed {self.seed} --files {files}"])
        return json.loads(out.strip().splitlines()[-1])

    async def dispatch(self, request):
        op = request["op"]
        if op == "connect":
            self.connection = ConnectionConfig(domain=request["endpoint"], protocol="http", api_key=request["key"])
            self.image = request["image"]
            return {"sdk": version("opensandbox")}
        if op == "create":
            return await self.create(request["ttl"])
        if op == "seed":
            return await self.seed_latest(request["files"])
        if op == "exercise":
            async def validate(i, box):
                workload = AgentWorkload(self.seed, i, files=request["files"])
                row = {}
                for index in range(request["operations"]):
                    task = workload.next()
                    started = time.perf_counter_ns()
                    try:
                        await execute(box, ["bash", "-ec", "cd /workspace/case && " + task["command"]])
                    except Exception as error:
                        return None, {**failure(error), "workerIndex": i, "commandIndex": index,
                                      "kind": task["kind"]}
                    row.setdefault(task["kind"], []).append(elapsed(started))
                return row, None
            results = await asyncio.gather(*(validate(i, box) for i, box in enumerate(self.boxes)))
            failures = [detail for _, detail in results if detail is not None]
            return {"samples": [row for row, _ in results if row is not None],
                    "errors": [detail["error"] for detail in failures], "failures": failures}
        if op == "close":
            while self.boxes:
                box = self.boxes[-1]
                try:
                    await box.kill()
                finally:
                    await box.close()
                self.boxes.pop()
            return {"closed": True}
        raise ValueError("Unknown measurement operation")


async def main():
    client = Client()
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        try:
            value = await client.dispatch(json.loads(line))
        except Exception as error:
            value = failure(error)
        print(json.dumps(value), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
