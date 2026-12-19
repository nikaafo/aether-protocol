# Release provenance

This repository is a **filtered export** of the private development repository. It
contains only the parts that are public by design (see `docs/OPEN_CORE.md`): the
specification, its conformance vectors, the reference verifier and the language
SDKs.

| Field | Value |
|---|---|
| Source commit | `6f1a8d34578e9e1cae5c02d87f025d24d035ced5` |
| Export method | `git filter-repo` over an explicit path allow-list |
| Paths included | `spec/`, `evidence-core/`, `sdk/`, `examples/`, `scripts/`, `conformance/`, `docs/{OPEN_CORE,standards,adr,ARCHITECTURE,DEVELOPER,CONNECTOR,DEMO_AGENT_CHAIN,SDK}`, root project files |
| Paths excluded | the hosted control plane, connectors, the web application and every commercial crate |
| History | preserved for the included paths (see `git log`) |

## Verify the build

```bash
cargo test -p evidence-core
bash scripts/conformance/run.sh
```

## Verify the export

The export is reproducible: running `git filter-repo` with the same path list on
the same source commit produces the same tree. Secret scanning runs before every
export (`gitleaks`, configuration in `.gitleaks.toml`).

## What is not here

Product code, billing, the web application and any customer data. If a component
is missing, it is not part of the open core — see `docs/OPEN_CORE.md` for the
boundary.
