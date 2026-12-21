# Optional Toolbox and Isolation Backends

Date: 2026-11-10

## Problem

An application exposing many tools must teach a model their discovery, invocation
and changing availability. A large static tool schema consumes context even when
most tools are irrelevant. Applications using models with unreliable structured
tool calling also need an explicit invocation format without moving application
state, credentials or authorization into the sandbox service.

## Proposal

The [native guest CLI](../implemented/2026-12-17-native-toolbox.md) provides
command discovery, invocation and host-call forwarding. Callers select the
commands and files visible in each workspace. The
[provider decision](../implemented/2026-11-02-sandcrab-lightweight-service.md)
still governs the small-host default. The sections below propose caller-side
state binding, optional text invocation and a possible isolation backend.

### Caller-owned state and visibility

The visibility decision binds a state version, package digest, caller identity
and execution. State reads and writes use host calls. The caller validates request
and reply schemas, rechecks current grants and state preconditions, and owns
transactions and durable deduplication. Schemas describe shapes; they do not grant
permission. Guest-supplied identities, tool names and manifest conditions cannot
authorize an effect. Calls made directly through `sandcrab call` receive the same
checks as calls made through `sb`.

Visibility describes a newly prepared workspace. Once disclosed, tool bytes may
have been copied into its upper layer or retained by a process; changing a mount
does not erase that disclosure. A state change that requires stopping local work
closes affected sessions and descendants before admitting replacement work.
Recreate the workspace from an authorized base instead of reusing an upper or
checkpoint containing revoked tool material. Caller-side host operations recheck
authorization even while cancellation is in progress. The integration must state
whether a change applies on the next invocation or requires immediate cancellation;
it must never claim that hiding filenames alone supplies revocation.

### Invocation and effects

Use native tool calling when available. The optional text fallback belongs to
the caller: accept exactly one explicitly framed command block under a documented
grammar, validate it and route it through the same `sb` invocation path. A proposed
minimal grammar is one `sb` fence containing a JSON argument array for the fixed
`sb` executable. Ordinary prose, quoted examples, extra command blocks and malformed output are not execution
requests. Streaming output is buffered until the complete frame is validated.

The caller supplies the invocation identity and binds it to the conversation turn,
current grants, timeout, output limits and budget before execution. Repeated model
output or a lost reply cannot silently repeat an outside effect. Native and text
paths share cancellation, outcome reconciliation and caller-owned idempotency.
An untrusted tool's output cannot enqueue another command merely by containing a
fenced block. The exact framing and retry contract must be reviewed before enabling
the fallback for a model.

Secrets stay outside read mounts, tool packages, environment variables and guest
checkpoints. Prefer existing host calls to a caller-owned request adapter for
credentialed services; add a separate injecting proxy only when an integration
requires HTTP compatibility. That adapter restricts destination, method, credential
scope, redirects, request/reply size and time, and returns only authorized response
data. It rechecks caller grants and keeps credentials out of guest replies and
diagnostics. The daemon's ordinary egress proxy does not acquire application keys.

### Independent caller example

A small standalone caller example uses the existing Unix socket API and host
calls to demonstrate conditional discovery and authorized state changes. Its
state schemas, tool policy and credentialed handlers remain caller-owned and do
not become daemon configuration concepts.

Unix peer credentials authenticate a caller process, not each application user.
Applications serving multiple users authorize each request using the authenticated
user's grants and context, then bind the sandbox and host-call observer accordingly.

### Optional future isolation backend

The [bundled Native plugin](../../crates/sandcrab-native/README.md) provides the
default namespace backend. A KVM microVM backend is a
future optional extension, not an implemented capability or a new installation
requirement. It would extend the present same-kernel scope for explicitly opted-in
hosts while leaving the no-KVM reference workload and default unchanged.

Before prototyping Firecracker on a Linux node, run
[`python3 scripts/check_kvm.py`](../../scripts/check_kvm.py) as the intended VM
operator. It must open the KVM device and obtain [API version 12](https://docs.kernel.org/virt/kvm/api.html).
A failed probe excludes that host from VM trials. Success proves only API
access. A prototype still needs its own kernel, a disk image, a vsock
channel to the guest agent and the lifecycle checks below. Keep KVM
availability separate from the isolation capabilities the service advertises.

Wait for a concrete second-backend workload and prototype before designing a
shared interface. First identify genuine differences in availability, trust,
resource accounting, file transfer, networking, checkpoint semantics, cancellation
and recovery. Do not force VM process snapshots into the existing filesystem-only
checkpoint contract or advertise namespace and VM isolation as equivalent.

Explicitly requesting an unavailable backend must fail rather than fall back to
a weaker boundary. The default install must retain three commands, under five
minutes on its supported reference hosts, no KVM or container runtime requirement,
and no additional resident controller. Optional components must be separately
selected and measured; an abstract backend layer alone supplies no performance gain.

## Alternatives

- Put every tool and state condition into the daemon. This makes other consumers
  inherit application policy and expands the privileged service's trusted surface.
- Send the full catalog in the model's initial schema. This avoids a CLI discovery
  step but retains the context and visibility-management cost motivating this design.
- Hide tool names only in help. This leaves executable files available and fails
  the proposed workspace visibility contract.
- Treat filesystem hiding as authorization. Copies and surviving processes can
  retain code, while host calls remain reachable independently of the wrapper.
- Interpret arbitrary fenced model output. Examples, streaming fragments and
  retries would become unintended executions without a caller-owned frame contract.
- Require a microVM or implement a general backend framework first. This changes
  the reference host or adds abstraction before a second backend establishes its needs.

## Consequences

The caller owns more policy, state and recovery work, while the daemon remains a
generic execution and transport service. Progressive discovery adds help calls;
repreparing workspaces after revocation has a cost. Tool confidentiality cannot be
recovered after disclosure, and pure local computations remain possible within
the authority of an already admitted sandbox until it is terminated.

Each caller must select a frame grammar, state binding, effect and revocation
contract before enabling the proposed extensions. A microVM prototype and cross-backend interface require
their own workload evidence and implementation decision.

## Verification

Before accepting an implementation, exercise the standalone caller example
through the public API. Verify hierarchical help and command discovery,
absence of hidden files and metadata in fresh workspaces, state validation,
cross-user denial, revoked direct host calls, retained tool copies, session teardown,
duplicate effects and uncertain outcomes. Use malformed, quoted, multiple and
streamed frames to test the text fallback without granting authority to model output.

Check that credentialed handlers refuse unauthorized destinations and redirects
and keep keys out of sandbox-visible files, replies and logs. Compare discovery
cost, task success, help calls, time and token usage with a fixed task corpus;
scripted boundary checks and optional paid-model evals retain separate evidence.
Use affected tests and targeted measurements, with aggregate summaries in Git and
raw attempts in CI artifacts under the existing measurement policy.

Re-run the documented installation only when packaging or first-use behavior
changes. A future backend must demonstrate its stated trust and resource boundary,
failure on unsupported hosts, cleanup and recovery, and unchanged default readiness.
