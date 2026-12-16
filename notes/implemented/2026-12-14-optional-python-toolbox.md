# Optional Python toolbox

Date: 2026-12-14

## Problem

An application needs to offer a changing set of local commands without teaching the daemon its domain rules or sending an entire tool schema with every task. Listing a function must never import its module on the service host.

## Decision

The [native manifest decision](2026-12-17-native-toolbox.md) supersedes source discovery for the shared guest CLI.

An opt-in [source package](../../toolbox/README.md) supplies a Python standard-library guest entry point and a separate caller helper. Directory names supply command namespaces. Function signatures and docstrings supply the command interface. Both selection and discovery use static parsing. Only the guest invokes the selected function.

The caller owns a stable source tree, a fresh private destination and a boolean state map. It validates conditions before copying selected bytes. Missing flags and invalid manifests fail preparation. A digest binds names and contents. The caller binds that digest to its authorization decision and controls the mount. A running guest may retain anything it has already seen.

## Alternatives

Loading plugins to discover signatures would execute guest code on the caller. Hiding commands only in help leaves their files in reach. A built-in daemon catalog would require privileged service changes for each new application policy.

## Consequences

A guest needs Python to use this package. Applications can still use the [workspace tools](2026-11-18-agent-workspace-tools.md) without installing it. A guest flag prevents accidental invocation during inspection. Any process can set the flag, so the caller must enforce isolation and resource limits. Directory selection cannot authorize external effects or revoke a running process. The [remaining proposal](../proposed/2026-11-10-optional-toolbox-and-isolation-backends.md) covers caller-mediated effects and future integration choices.

## Verification

[Packaging tests](../../toolbox/test_package.py) and [command tests](../../toolbox/test_sb.py) exercise the source package. They use controlled local fixtures and do not establish sandbox containment.
