# Agent-DMV

Agent DMV is a prototype for assessing, authorizing and monitoring agents. Its
local registry persists the DMV triage workload, its authorization status and
its OpenShell-backed run history. The policy drill and alert feed are synthetic;
the separate audit feed is in memory.

## Run locally

The dashboard requires Node.js 24 or newer for its built-in SQLite support.
To use the real OpenShell features, first complete the gateway setup below.

```bash
npm start
```

Open `http://localhost:3000`. The server binds to loopback. Its request checks
reduce browser cross-origin access but are not authentication: other local
users and processes can access it. Use only on a trusted single-user machine.
On the original Mac, the default `node` link is broken after a Homebrew library
upgrade. Until that is repaired, prefix commands with
`PATH=/opt/homebrew/opt/node@24/bin:$PATH` to use the working Node 24.
Restart any older server process to pick up the current code.

## Authenticated OpenShell gateway

The demo uses a dedicated OpenShell gateway, `agent-dmv-secure`, at
`https://127.0.0.1:17672`. It requires an mTLS client identity for user
requests. Before starting a DMV triage or live proof, the app verifies that its
client authenticates and that an unauthenticated `CreateSandbox` request returns
gRPC `UNAUTHENTICATED`. **Verify gateway access** runs the same check in the
dashboard. A failure prevents those operations; they do not fall back to the
old gateway.

With OpenShell 0.1.13 and its gateway, sandbox and Docker driver executables on
`PATH`, Docker running, and the workload image built as described below:

```bash
npm run gateway:setup          # once; refuses to overwrite an existing setup
npm run gateway:serve          # keep running in a separate terminal
npm run gateway:verify         # in another terminal
npm run gateway:prepare-proof  # once, to create the separate proof sandbox
npm run gateway:prepare-resource # once, to create the resource-demo sandboxes
```

Setup creates a private CA, client credentials, an isolated OpenShell profile,
configuration and gateway database under ignored `data/secure-gateway/`.
Protect and back up this directory as secret material. A failed setup leaves
its directory for inspection and will not overwrite it on retry. Port 17672
must be free. `gateway:prepare-proof` creates a sandbox with a fixed name and
`gateway:prepare-resource` creates two more fixed-name sandboxes. These are not
reset commands; they fail if a named sandbox already exists. If resource setup
fails partway through, inspect and remove only the demo sandbox it created
before retrying. The gateway uses the local Docker backend and versioned
OpenShell 0.1.13 images.

**Boundary:** this authenticates the DMV client, not individual agents.
Registry suspension blocks only new runs admitted by DMV. The dashboard has no
local-user authentication, and processes running as the same OS user may read
the gateway credentials, modify the registry, call OpenShell or use Docker
directly. Other gateways, including the previous plaintext gateway if left
running, and agents on other hosts remain outside this control. The synthetic
protected service below is not a gateway to any real target service. Preventing
those bypasses requires separate service identities and OS/network access
controls; this local demo does not establish that boundary.

## Local registry and suspension

The registry starts with one registered workload, `agent-triage`, representing
the OpenClaw triage configuration. Its license ID is a local registry identifier,
not a cryptographic identity or external attestation. State is stored in
`data/registry.sqlite` and survives app restarts. Set `AGENT_DMV_DB_PATH` to an
absolute SQLite path to use a different local registry; the dashboard and CLI
must use the same path.

Suspend or reinstate the workload from the registry. Suspension atomically
blocks admission of **new DMV-managed triage runs**, including `npm run triage`.
It also revokes credentials for the synthetic protected service. A run
admitted before suspension can continue and finish, but its resource credential
is rejected. The separate live network proof, direct OpenClaw/OpenShell CLI
usage, existing sandboxes, and other applications are not controlled by this
registry. It is not a security boundary against local users who can access the
database or gateway.

The run history records admission time, completion status, and, for verified
runs, the OpenShell sandbox, alert, denial target and generated handoff. Failed
runs record an error. If the process stops mid-run, its record can remain
`running`; that means completion is unknown, not that the sandbox is active.

## OpenClaw triage with OpenShell

The **Run agent triage** button, or `npm run triage`, runs a separate OpenClaw
profile against local Ollama. OpenClaw reads a synthetic alert through its
OpenShell-backed `exec` tool and produces a handoff. It also attempts to connect
to the reserved test address `192.0.2.254:443`. The run is reported as verified
only when an effective default-deny network policy and a matching OpenShell
denial log are found for that agent's sandbox. The handoff is model-generated
and should be reviewed; it does not automatically suspend an agent.

OpenClaw and model inference run on the host. **Tool execution**, not the whole
OpenClaw process, runs inside the OpenShell sandbox. Docker is the OpenShell
compute backend, not a substitute for OpenShell's policy enforcement.

Prerequisites for this demo:

- The authenticated NVIDIA OpenShell gateway configured above.
- OpenClaw with the official `@openclaw/openshell-sandbox` plugin installed.
  The plugin defaults to `~/.openclaw/extensions/openshell`; set
  `AGENT_DMV_OPENSHELL_PLUGIN` if it is installed elsewhere. The isolated demo
  profile may warn that it has no installation provenance record for that
  plugin; only point it at a trusted official installation.
- Ollama running locally with `granite4.2:8b` available. Model output and tool
  calling are nondeterministic; failed checks are reported as failures.
- The workload image built locally:

  ```bash
  docker build -t agent-dmv-sandbox:0.1 config/openshell/demo
  ```

The isolated profile uses the default-deny policy in
`config/openshell/triage-policy.yaml`, no automatically attached providers, and
an empty synthetic workspace. Each run leaves its sandbox and temporary profile
in place for inspection; the result displays their names. Delete a specific
demo sandbox when no longer needed using the isolated gateway profile:

```bash
env -i PATH="$PATH" HOME="$PWD/data/secure-gateway/home" OPENSHELL_WORKSPACE=default \
  openshell --gateway agent-dmv-secure sandbox delete <sandbox-name>
```

Remove that run's displayed temporary directory separately. Do not delete other
users' sandboxes or files.

## Protected resource demo

After running `npm run gateway:prepare-resource`, start the dashboard and use
**Test protected access**:

1. While DMV Triage is authorized, a client in `dmv-resource` uses a
   short-lived credential to read a synthetic record from a real local HTTP
   service. A client without a credential in `dmv-shadow` gets HTTP 401.
2. Suspend DMV Triage, then run the test again. New credential issuance is
   denied and the previously issued credential receives HTTP 401. Run the
   authorized test first, without restarting the dashboard, to demonstrate
   revocation of that same credential before it expires.
3. Reinstate DMV Triage and run the test to issue a fresh credential.

The service starts on `127.0.0.1:17674` when the test first runs. Both
OpenShell sandboxes have network policy permitting their curl client to reach
it. Credentials are random bearer tokens valid for at most five minutes; only
their hashes are stored in the registry. The resource checks the registry on
every request, and suspension removes existing tokens atomically with the
status change. Tokens are sent to the demo sandbox over OpenShell exec stdin,
not in the host CLI arguments. The dashboard does not display them.

This is a **sandbox-client test**, not the OpenClaw triage workflow. DMV
assigns the credential to a local registry label; it does not authenticate or
attest an individual agent. A stolen bearer token can be replayed. The
dashboard, token issuer, registry and HTTP service run under the same OS user,
and traffic to the demo service is plaintext within the local Docker path.
They do not provide isolation against that user, Docker administrators, other
gateways, or alternate paths to real services. A stronger deployment needs
separate OS/service identities, authenticated credential issuance, protected
transport, and target-side network and identity enforcement.

## Separate live network proof

**Run live proof** checks the existing `agent-dmv-proof` sandbox separately
from the agent workflow. It requires the `github_api` policy below: an allowed
GET to `https://api.github.com/zen` must return HTTP 200, and OpenShell must
log a denied connection to a reserved test address. The GET contacts GitHub;
the test no longer attempts to create an issue or send an external POST. A
connection failure without a matching OpenShell denial is not a verified proof.

Use `npm run gateway:prepare-proof` after setting up the authenticated gateway.
The older example gateway configuration under `config/openshell/` permits
unauthenticated plaintext access and is not used by the new demo path.

## Tests

```bash
npm test
openshell policy lint config/openshell/triage-policy.yaml
```

The tests do not replace the live demo and do not require OpenShell or Ollama.
