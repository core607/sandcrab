# Guest Agent

Build the Linux command driver with `cargo build --locked --bin sandcrab-agent`.
A supervisor establishes containment and opens three pipes before starting
`sandcrab-agent shell-v1 ABSOLUTE_DIRECTORY` inside the guest. The directory must
exist. The guest needs Bash at `/bin/bash`, writable temporary storage, FIFOs,
`/dev/urandom` and pidfd support. The agent inherits the guest environment and
privileges. Running it directly on a host runs the input there.

## shell-v1

The agent reads newline-delimited UTF-8 JSON on stdin and writes it on stdout.
Stderr carries diagnostics. Wait for exactly `{"kind":"ready","protocol":"shell-v1"}`
before sending a command. Use a fresh lowercase UUID per execution, one request
at a time. Source must be nonempty, free of NUL and at most 65,536 bytes. The
encoded request including newline must fit in 394,240 bytes.

```json
{"executionId":"11111111-1111-1111-1111-111111111111","command":"printf hello"}
```

Bash retains its state. Each command sees its ID in `SANDBOX_EXECUTION_ID` and
reads stdin from `/dev/null`. Zero or more output records precede completion.

```json
{"kind":"output","executionId":"11111111-1111-1111-1111-111111111111","stream":"stdout","data":"aGVsbG8="}
{"kind":"complete","executionId":"11111111-1111-1111-1111-111111111111","exitCode":0,"shellExited":false}
```

`stream` is `stdout` or `stderr`, and `data` carries standard Base64 for at most
8,192 bytes. `exitCode` ranges from 0 to 255. Submit another command only after
completion with `shellExited:false`. Background work can survive completion.
Later bytes from a prior command do not belong to the next execution.

The [host channel](../sandcrab-core/src/command.rs) limits response lines to
65,536 bytes before newline and counts diagnostics against the output budget.
A protocol error, unexpected EOF, timeout, cancellation or excess output ends
the session. The supervisor owns deadlines and containment of all descendants.
Guest reports and execution IDs grant no authority.
