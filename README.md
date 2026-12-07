# cube-advisor-agent

The on-cluster agent for the CubeCOS AI Advisor, and the wire protocol it speaks.

## Why this repository is public

The agent runs on customer clusters and holds console access. A component with
that reach should be readable by the people whose clusters it runs on — "open
source" and "shipped in the vendor's image" are independent properties, and this
one is the former without being the latter.

The split is deliberate ([ADR 0003](https://github.com/bigstack-oss/bigstack-handbook/blob/develop/kb/cube-ai-advisor/adrs/0003-signed-agent-artifact-enrolled-by-the-os.md)):

| Repo | Visibility | Owns |
|---|---|---|
| `cubecos` | public | the operator enroll command, **the verifier**, and the release public key baked into the OS image |
| **`cube-advisor-agent`** | **public** | **the agent and `pkg/tunnelproto`; released as signed per-arch artifacts** |
| `cube-ai-advisor` | private | the SaaS — agent loop, prompts, knowledge, tenancy. Imports `pkg/tunnelproto` |

Two consequences worth stating plainly:

- **The verifier lives in `cubecos`, not here.** A verifier must not share a
  build pipeline with the artifact it verifies, or one compromised pipeline
  defeats both.
- **Dependency direction is private → public, never the reverse.** The SaaS
  imports this module. Nothing here may import anything private.

## `pkg/tunnelproto`

The agent dials **outbound only** (wss over 443) and the SaaS multiplexes
channels back over the single stream. No inbound rules, no VPN.

The protocol's central guarantee is what it *cannot* express:

> A channel-open names a **symbolic target** — `ssh:sky141`, `web:dashboard`,
> `tool:shell_read` — never an address. `Target.Validate` rejects ports, IP
> literals, URLs, credentials, paths and shell metacharacters.

So a compromised or prompt-injected SaaS cannot use the tunnel to reach an
arbitrary host on the customer's network: the request is unrepresentable, not
merely refused. The agent additionally resolves every symbolic target against
its own local allowlist, because the SaaS is never trusted.

The two planes are separated at the protocol layer as well — a `tool` channel
may only target a tool, and a `console` channel may never target one. That is
what makes "the AI has no path to a shell" a structural claim rather than a
convention in the agent's code.

## Enrolling

Identity is **per node**, not per cluster: every node of a cluster enrols with
its own pairing token and holds its own certificate and its own tunnel session,
so the cluster keeps a tunnel when one node goes down.

```sh
cube-advisor-agent enroll \
  -server https://advisor.bigstack.co \
  -cluster ky3haclust01 \
  -node sky142 \
  -token-file /run/advisor-token
```

- `-cluster` — the cluster this node belongs to. Read from the CubeCOS driver
  when omitted, and the hostname as a last resort.
- `-node` — this node's id. Defaults to the hostname, which is what an
  operator wants on a CubeCOS node; pass it explicitly only when the hostname
  is not the id the SaaS issued the token for.

The token names one `(cluster, node)` pair and is single-use, so a three-node
cluster needs three tokens. The certificate that comes back carries the node in
its `CommonName` and the cluster in its single `OrganizationalUnit`;
`cube-advisor-agent status` prints both.

### Action level and consent

The Advisor's own record is the only source of a cluster's action level. The
agent reads no `action-level` or `consent` file, writes none at enrolment and
reports none when it connects. Files an older agent left in
`/etc/cube/advisor-agent/` are ignored and not removed.

### Unenrolling

```sh
cube-advisor-agent unenroll [-timeout 10s] [-reason <text>]
```

The customer's kill switch. CubeCOS runs it on each node before it stops the
service and deletes the node's identity. It connects as `run` does (same
identity, same egress proxy), tells the Advisor the customer cut this cluster
off, and exits. It deletes no file and stops nothing.

It is best effort and makes one attempt: exit `0` when the Advisor was told,
exit `7` when it could not be (unreachable, no identity, identity revoked,
timeout). On `7` stderr has two lines, the cause and:

```text
The Advisor could not be told. An admin can press the kill switch on Cluster settings to revoke the cluster there too.
```

Nothing tries again later. The caller carries on either way.

### Upgrading from a per-cluster identity

Agents enrolled before per-node identity **must re-enrol**. Their certificates
carry no `OrganizationalUnit`, so the tunnel refuses them, and the SaaS
migration revokes those identities outright (`revoked_reason = "superseded by
per-node identity; re-enrol this node"`) rather than pretending they still
work. There is no compatibility path: get a fresh per-node token for each node
and run

```sh
cube-advisor-agent enroll -server <url> -cluster <cluster> -node <node> \
  -token-file <file> -force
```

`-force` is needed because the node already holds an identity on disk. Until
that happens `run` fails at load with an error naming re-enrolment, rather than
connecting with an empty cluster id.

## Releases and verification

`mkrelease` builds one binary per architecture and writes `manifest.txt` beside
them — deliberately **unsigned**. The release signing key lives in the SaaS
repository's CI, not in this public one (ADR 0003): a build pipeline that could
also sign is a pipeline that can mint releases.

```sh
go run ./cmd/mkrelease -out dist -version 0.2.0
```

The manifest is sha256sum's own format, with metadata in comment lines that
`sha256sum -c` ignores. That is not incidental — the verifier lives in
**cubecos**, is plain shell, and must be short enough for a reviewer to read in
full:

```sh
openssl dgst -sha384 -verify release.pub -signature manifest.txt.sig manifest.txt
openssl pkeyutl -verify -rawin -pubin -inkey release-mldsa87.pub \
    -in manifest.txt -sigfile manifest.txt.mldsa87.sig
sha256sum -c manifest.txt
```

A release carries two signatures and a node requires both: ECDSA P-384 and
ML-DSA-87 (post-quantum). No bespoke parser on the verifying side, because a bespoke parser
written in shell is where the bugs would be. The public key is baked into the
CubeCOS image; this repository is not its source.

The verifier itself is **not** in this repository, and must not be: a verifier
that shares a build pipeline with the artifact it verifies means one compromised
pipeline defeats both.

## Running as a service

`contrib/systemd/cube-advisor-agent.service` runs `cube-advisor-agent run` with
no arguments — enrolment persists the tunnel address, so the unit does not need
one — and restarts it on failure. The OS image installs the unit but enables it
only after `enroll` succeeds; an un-enrolled node has nothing to connect with.
The agent already reconnects with backoff on its own, so the unit's only job is
to keep the process alive.

### Behind an egress proxy

The tunnel dials through an HTTP `CONNECT` proxy when one is configured:

1. `/etc/cube/advisor-agent/proxy` — one line, e.g. `http://proxy.example:3128`
   (`user:pass@` allowed). It sits with the identity, so a CubeCOS upgrade
   carries it across. Write it on every enrolled node.
2. Otherwise `HTTPS_PROXY` / `NO_PROXY` in the agent's environment.
3. Otherwise direct, as without a proxy.

`run` logs which one it uses as `egress proxy: …` at startup. Enrolment
(`enroll`) follows `HTTPS_PROXY` / `NO_PROXY` only.

The tunnel is mutual TLS end to end, so a TLS-inspecting proxy cannot carry it:
it cannot present the node's client certificate. Exempt the Advisor from
inspection, or use a pass-through proxy.

## Status

Early, but no longer only a protocol. Built and tested: the wire protocol and
its target validation, the multiplexed transport with flow control and
reconnect, the sandboxed read plane and its brokers, the serve loop joining
the two, the enrolled per-node identity, and the release manifest.

Not built: the console plane, the daemon that wires the pieces into a running
agent (`cmd/agent` is a stub), and the OS-side verifier — which belongs in
cubecos, not here. Tracked in the private SaaS repo's issues #6 and #7.

## Licence

Apache-2.0.
