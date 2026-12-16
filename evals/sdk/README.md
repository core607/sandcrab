# Published SDK conformance

The [Go consumer](../../sdk/go/example/native_test.go) uses a separate module
against the candidate checkout. [Evaluation preflight](../../.github/workflows/evals.yml)
runs it as an unprivileged client in a [disposable fixture](go_native.py)
and verifies that no session or run remains. The [Go SDK workflow](../../.github/workflows/go-sdk.yml)
runs the guest program with the native launcher.

[Native SDK quickstarts](native_quickstart.py) replay the Python and TypeScript
READMEs in empty projects against the installed service. Pass an SDK README to
exercise its registry install, or add `--package FILE` for a candidate wheel or
npm tarball. The [package workflow](../../.github/workflows/publish-sdks.yml)
checks both candidates before publication.

These independent consumers call OpenSandbox 1.1.0 through Sandcrab's
[optional adapter](../../crates/sandcrab/opensandbox.md).
[python_client.py](python_client.py) uses the published Python SDK;
[SdkConformance.java](jvm/src/main/java/example/sandcrab/SdkConformance.java)
calls the published Kotlin SDK from Java. Both consumers exercise the documented
adapter operations against the running service.

The [Evaluation preflight](../../.github/workflows/evals.yml) runs both consumers
on code changes and scripted manual runs, before Inspect. It uses a separate
Python environment and retains the JSON SDK receipt with the evaluation artifact.
Paid model runs skip SDK conformance and keep their model evidence separate.

Install [requirements.txt](requirements.txt) in a dedicated Python environment.
Also install the [template extension](../../sdk/python/README.md) from `./sdk/python`
in that environment for the rootfs publication workflow.
Build the JVM client from the repository root:

```sh
./gradlew -p evals/sdk/jvm spotlessCheck installDist checkstyleMain
```

The JVM project locks its dependencies. The controller verifies these published
artifacts before running the JVM client:

| Artifact | SHA-256 |
|---|---|
| `sandbox-1.1.0.jar` | `cb96348a273124a899586e23abe9b5aeafcc98b1d6055532a62ecc8a2a22a392` |
| `sandbox-api-1.1.0.jar` | `4cc5236a3c69d4328a8e80754fe0ccf47bddea10a0eaecd5dd01ba299bb87e45` |

On a prepared Linux host, select `--suite sdk` in the
[conformance runner](../../crates/sandcrab/conformance.py).
Pass `--binary`, `--tools`, `--python`, `--java`, `--jvm-libs` and a fresh
`--output` directory. Use absolute paths; `--jvm-libs` selects the generated
`evals/sdk/jvm/build/install/sandcrab-sdk-conformance/lib` directory. Keep the
Python environment readable and executable by the fixture's ordinary client.
The controller creates bounded units and temporary credentials, runs both
clients without root, checks effective kernel limits and native record cleanup,
and confirms containment before removing its fixture.

`--suite rootfs` uses the same arguments to package a minimal template and run
[rootfs_client.py](rootfs_client.py) and
[SdkRootfs.java](jvm/src/main/java/example/sandcrab/SdkRootfs.java). Both select
`PROFILE@sha256:TEMPLATE_ID`, execute template programs, round-trip files and
release native records. `--sdk-clients` selects the directory containing these
consumers, defaulting to this repository's `evals/sdk`. The raw receipts remain
in the CI artifact.

The receipt pins the [specification revision](https://github.com/opensandbox-group/OpenSandbox/tree/b1a29cf93a823a95913f7943010febb3f29de05c/specs)
and records binary, probe and Python-client hashes, JVM artifact hashes, client
checks and cleanup. Failed attempts keep their receipts and separate
operator diagnostics. Use a fresh output directory for every attempt. The `sdk` suite requires both
client environments; missing JVM coverage fails its preflight.
The harness also exercises credential scope, reused native identities,
disconnects, timeout, cancellation, named shell state and generation binding,
parent expiry, directory management, literal replacement,
glob search, byte and line selections,
and file refusal paths against the same
service. Receipts retain known SDK limitations separately from wire conformance.
No result establishes production adoption or model usability.
