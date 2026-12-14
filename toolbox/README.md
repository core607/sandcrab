# Optional Python toolbox

An application can supply guest commands as Python functions. The toolbox uses the Python 3.10+ standard library and ships as source here. The daemon, binary release and SDKs have no dependency on it.

## Try discovery

From the repository root, inspect the [dice example](tools/dice/roll.py). Help parses source without importing it. Direct discovery reads all files in the supplied tree. Select files before giving a guest access.

```sh
python3 toolbox/sb.py --help
python3 toolbox/sb.py dice --help
python3 toolbox/sb.py dice roll --help
```

## Prepare on the caller

Use a stable source tree and a private, trusted output parent. Neither may be writable by guest processes. [package.py](package.py) requires a fresh destination outside the source. Use the returned directory only after preparation succeeds. Discard any partial output after an I/O error.

```sh
python3 toolbox/package.py --source toolbox/tools --output ./build/sample-tools --state '{"dice_enabled":true}'
```

Each [manifest.json](tools/dice/manifest.json) has the single key `when`. Conditions accept booleans, `{"flag":"name"}`, `{"not":condition}`, `{"all":[conditions]}` or `{"any":[conditions]}`. Conditions allow 64 nodes and 16 levels. A directory is selected only when its condition and every parent condition hold. The caller supplies boolean flags. Invalid state, unknown flags, malformed manifests even in hidden subtrees, links, ambiguous commands and unsupported selected signatures fail preparation.

The result contains [sb.py](sb.py) and selected Python files under `tools/`. Manifests stay on the host. A versioned SHA-256 digest binds sorted relative paths, lengths and content hashes. Keep the expected digest outside the guest. A Python caller can also use the API directly.

```python
from pathlib import Path
from toolbox.package import prepare_snapshot, verify_snapshot

snapshot = prepare_snapshot(Path("toolbox/tools"), Path("build/other-tools"),
                            {"dice_enabled": True})
assert verify_snapshot(snapshot.root, snapshot.digest)
```

## Run in a guest

Mount the prepared directory read-only in a fresh sandbox, for example at `/tools`. Run this command **inside that sandbox**.

```sh
SANDCRAB_TOOLBOX_GUEST=1 python3 /tools/sb.py dice roll --sides 20 --count 2 --seed 7
```

The marker prevents accidental calls during inspection. It grants no authority. Only the caller and the [sandbox boundary](../THREAT-MODEL.md) control execution. A tool module can run arbitrary code when imported, including top-level statements. Keep secrets out of snapshots. Recreate the workspace to withdraw files. A previously admitted process can retain copies.

## Write a command

- Directories beneath `tools/` are namespaces. Each public, synchronous, undecorated top-level function becomes a command in its directory. The module name adds no extra command segment. Private functions and underscore-prefixed files stay out of help.
- Type each parameter as `str`, `int` or `bool`. Use matching literal defaults. Required regular parameters accept positional input. Named flags use hyphens. Boolean flags also accept a `--no-` form. Run the command with `--help` to see its exact syntax. Modules cannot assume that `tools/` is on the import path.
- Discovery allows eight directory levels and 256 Python files of up to 256 KiB each. Help shows at most 64 entries per level, 120 characters of the first docstring line and 8 KiB total. The wrapper caps captured standard output at 16 KiB and diagnostics at 4 KiB. Enforce process and output limits in the sandbox even when using the wrapper.

## Verify

```sh
python3 -m unittest discover -s toolbox -p 'test_*.py' -v
```
