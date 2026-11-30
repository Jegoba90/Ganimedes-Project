<p align="center">
  <img src="assets/ganimedes-logo.svg" alt="" height="56" align="middle">
  &nbsp;
  <img src="assets/ganimedes-title.svg" alt="Ganimedes" width="384" align="middle">
</p>

<p align="center">
  <a href="https://github.com/Jegoba90/Ganimedes-Project/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Jegoba90/Ganimedes-Project/ci.yml?branch=main&amp;event=push&amp;style=flat-square&amp;label=CI" alt="CI status on main"></a>
  <a href="https://github.com/Jegoba90/Ganimedes-Project/releases/latest"><img src="https://img.shields.io/github/v/release/Jegoba90/Ganimedes-Project?style=flat-square&amp;color=8b5cf6" alt="Latest release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Jegoba90/Ganimedes-Project?style=flat-square&amp;logo=go&amp;logoColor=white" alt="Required Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Jegoba90/Ganimedes-Project?style=flat-square&amp;color=8b5cf6" alt="Apache-2.0 license"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/dependencies-stdlib%20only-8b5cf6?style=flat-square" alt="Dependencies: Go standard library only"></a>
</p>

<p align="center">
  <a href="#install">Install</a> &middot;
  <a href="#see-it-in-thirty-seconds">Demo</a> &middot;
  <a href="docs/DESIGN.md">Design</a> &middot;
  <a href="SECURITY.md">Security</a>
</p>

> The governance and security layer for autonomous AI agents.
> Control and prove what AI agents **do**, not just what they know.

AI agents can now read data, call APIs, move money, deploy code, and take real
actions inside company systems. They are getting autonomy faster than anyone can
control it. Traditional security protects data, endpoints, and human identities.
Ganimedes protects a new entity: the autonomous agent that has an identity,
permissions, tools, and the power to execute actions.

Ganimedes sits between your agents and your systems, and answers four questions
about every action an agent takes:

- **WHO** is the agent? (identity)
- What **CAN** it do? (capabilities)
- What **SHOULD** it do right now? (policy and risk)
- Can we **PROVE** what it did? (verifiable audit)

Today that is one small gateway wrapping a single MCP server: allowed calls are
forwarded, denied ones are blocked with an error, flagged ones pause for human
approval on a local page. Completed calls and blocked attempts are written to a
tamper-evident log; unanswered calls and failed appends are not complete records.

<p align="center">
  <img src="assets/architecture.svg" width="820"
       alt="Ganimedes sits inline as an MCP gateway between the agent and the real MCP server. On the agent side every tools/call is inspected and then allowed, denied, or held for human approval; a denied call turns back at the gateway with a JSON-RPC -32000 error and never reaches the server, and that error is the one message Ganimedes composes rather than forwards. Human approval sits outside the binary, on a localhost page, joined to the policy step by a dashed link because the person may not be there when the call is held. On the server side traffic is watched and recorded rather than policed. The log opens with the rules in force, and completed calls and blocked attempts are signed into it.">
</p>

## See it in thirty seconds

Wrap a server, let an agent write one file through it, and ask whether the record
of that can still be trusted. The first command does not return: it is the gateway
holding the session open, and an agent pointed at it works exactly as before.

```console
$ ganimedes run -- npx -y @modelcontextprotocol/server-filesystem ./data
run: generated a new signing key at "ganimedes-signing.key" (public key at "ganimedes-signing.pub")
```

Point your client at that line ([how](#point-your-client-at-it)), let the agent
write one file, then stop the gateway and ask:

```console
$ ganimedes verify
audit log OK: 2 entries, chain intact and signatures valid (ganimedes-audit.jsonl)
```

Two entries for one tool call, because the run's own header is the first of them.
Now open the log and change that call's `content` from `hello` to `oops` — the
single edit someone would make to cover a track — and ask the same question again:

```console
$ ganimedes verify
audit log TAMPERED: entry 2: content was modified (hash mismatch: stored 13f1ca9f8be6…, recomputed bbfd6ef358d3…) (ganimedes-audit.jsonl)
verification stopped at the first break; entries after it were not checked
```

`verify` exits `0` on the first and `1` on the second, so a pipeline can gate on
it. Nothing was consulted but the file and the public key: no server, no account,
no network. That is the whole product in two commands, and the rest of this page
is the detail behind them.

## Governance for agents, not a sandbox

Ganimedes is **governance for AI agents**: know and prove what your agents did,
and block the calls they should not make. The tamper-evident audit log is the
core, and you can verify it offline; the deny-list and human approval are
lightweight, deterministic guardrails on top.

It sits at the MCP tool-call boundary. It is **not a sandbox**: it does not
isolate processes, patch vulnerabilities, or stop an attacker who already
controls the machine. It makes what an agent does **accountable and
controllable**, and it never claims a guarantee it does not enforce.

One boundary is worth naming, because testing found it the hard way: the gateway
does not decide what a wrapped server may touch. A server can negotiate its own
scope with the client after it starts, which is what
`@modelcontextprotocol/server-filesystem` does whenever the client supports MCP
Roots. It asks the client for them and prefers them over the directory on its own
command line. Ganimedes forwards that exchange like everything else and records
tool calls only, so the log tells you what was called and not the territory it
was called inside.

## What you get

One line per completed tool call or blocked attempt, and one line at the
start of every run stating what the gateway was and which rules it was holding.
That second job is the whole product by default: configure nothing and Ganimedes
blocks no valid call by tool name and records completed calls, which makes it
less a doorman than a notary. It does not tell you who may enter. It tells you
who did.

This is a real log, wrapped here to fit the page (in the file each entry is a
single line). The header opens the run:

```json
{"seq":1,"ts":"2026-11-02T23:13:58.7048549Z","session":"2823f1fdfa36f55a",
 "kind":"session",
 "session_info":{"version":"v1.0.0","command":"npx",
   "args":["-y","@modelcontextprotocol/server-filesystem@2026.8.31","./data"],
   "deny":["move_file"],"approve":[]},
 "prev_hash":"",
 "hash":"3d28425e7bb2ff661cf9651b6b43563c40607a42490455a514052c07506377a3",
 "sig":"2MwpHlKEN+Ba08rKmD5wvwPnBzg0lONLg68+DzbgXDODez+J7liold2FxG1eOpywD561JswMwPRGTVHmHrkvDA=="}
```

Then the agent asks that server to write a file:

```json
{"seq":2,"ts":"2026-11-02T23:14:01.5494576Z","session":"2823f1fdfa36f55a",
 "tool":"write_file","args":{"path":"notes.md","content":"hello"},
 "result":{"content":[{"type":"text","text":"Successfully wrote to notes.md"}],
   "structuredContent":{"content":"Successfully wrote to notes.md"}},
 "content_hash":"9b3315a2949dcf786ddb8b97e4a4a75eadf02879707257bb1f7e900a6cb938dc",
 "decision":"allow",
 "prev_hash":"3d28425e7bb2ff661cf9651b6b43563c40607a42490455a514052c07506377a3",
 "hash":"13f1ca9f8be6b82cc7b3a4a952c91efb7af5c2432439ee936a92c83ca4c7d88a",
 "sig":"r9eP+B+RpfjzyCNtiQr5gtCtChthETP/M2oPome5hJPHFbzOw6xt5Ngeu+iZTLyDQNVfo7f5L55YfUNbBFiJDQ=="}
```

`tool`, `args` and `result` hold the observed JSON values, in the order the
client sent them. The log encoder may compact whitespace or escape HTML;
forwarded wire bytes stay unchanged. `decision` is what Ganimedes did about it:
`allow`, `deny`, `approved`, `rejected`, or `timeout` when nobody answered in
time. `content_hash` commits to `args`, `result` and `error` exactly as
encoded, numbers included, so even an edit that canonical JSON would round away
breaks the seal. `prev_hash` and `hash` chain each entry to the one before it,
and `sig` signs it, which is what makes an edit to past history detectable
instead of merely discouraged.

The header sits in that same chain, and that is the point of it. Without it a
`decision` of `allow` is identical bytes whether a policy examined the call and
permitted it or no policy was ever loaded, and a log of nothing but `allow`
cannot tell an attentive gatekeeper from an open door. An empty rule list is
written as `[]` rather than left out, because "nothing was denied" is exactly the
fact an absent field would hide.

What it does not record: the agent's prompts or its reasoning, and anything that
never crossed MCP. It logs actions on tools, not thoughts, and only for the
server it wraps.

That last clause carries more weight than its size. A client brings tools of its
own and will prefer them: asked in plain language to read a file, Claude Code
used its own reader and never consulted the wrapped filesystem server, which left
the log empty while the agent worked normally. An empty log is not evidence of an
idle agent or proof that no request reached this server: unanswered calls and
append failures can also leave gaps. Naming the wrapped server's tool
explicitly is what routes a call through the gateway, and it is also how to check
that yours is working.

What it does record deserves saying just as plainly: full argument and result
values. If the agent reads a file holding a token, that token is now in the
log, which makes the log as sensitive as the traffic that produced it. Ganimedes
creates it `0600`, which POSIX honours and Windows does not, so on Windows what
protects the file is the directory you keep it in. Redaction is a later feature
and not one Ganimedes has yet. [SECURITY.md](SECURITY.md) holds the rest of the
limits that are known rather than waiting to be found.

## Status

Stable, and small on purpose. From 1.0.0 the CLI, its exit codes, the config
format and the ability to verify existing logs break only in a new major
version; [Stability](#stability-1x) lists exactly what that covers. Every
release is published from a tagged commit, with checksums and a build provenance
attestation on every binary, and the [latest
one](https://github.com/Jegoba90/Ganimedes-Project/releases/latest) is always the
one to take. Ganimedes does **one thing well** instead of ten things badly, and
everything it does is listed below alongside what it deliberately does not do.

Each release so far has been shaped by checking the thing that shipped rather
than the thing that was written. `v0.2.0` came from auditing the published
binaries and finding four places where the tool described itself inaccurately.
`v0.3.0` came from running the gateway under a real MCP client for the first
time, which showed that the log recorded what an agent did without recording the
rules it was judged under. `v0.3.1` came from walking the install and the first
run as a stranger would, which found the gateway falling silent in the one place
it most needed to speak: a call held for approval that nobody answered told the
agent only that it had timed out, never where a human had been asked.

`v0.3.2` and `v0.3.3` came from a different exercise: reading the code against
[SECURITY.md](SECURITY.md)'s own list of what counts as a vulnerability here,
instead of against the limitations already written beside it. Two lines on that
list turned out to describe the code as it stood. A page from any other site
could approve a held call through your browser without you ever seeing it,
because `/decision` asked for no proof the click came from the page Ganimedes
rendered (`v0.3.2`). And a `tools/call` wrapped in a JSON-RPC batch — a legal
wire form under the MCP protocol versions before `2025-06-18` — reached the
server with no policy check and no audit entry, deny-list and approval-list both
bypassed (`v0.3.3`).

A third problem surfaced beside them that the list does not name, and the
omission is the interesting part: two calls reusing one request id could leave
one of them logged under the other's tool name, or unlogged entirely (`v0.3.3`).
The list asks for an altered log that `verify` still accepts; this log was
signed honestly and was wrong when it was written, which no amount of verifying
would catch. Each of the three is closed, and the reasoning is in the release
notes. Logs written by earlier versions still verify.

`1.0.0` came from reading the whole codebase against its own constitution
rather than against its tests. A `tools/call` with no id still reached the
server undecided, `verify` accepted a log with an added field or a large number
edited to one that rounds the same, the approval page could be read through DNS
rebinding, and two gateways on one log could fork its chain. The lock written
to stop that last one was itself found to outlive a client killing the gateway,
and was replaced before release. The version number marks the promise that
starts with it, described under [Stability](#stability-1x).

`1.0.1` and `1.0.2` came from looking at the project the way a visitor finds it.
The repository page had no badges and an empty Packages section, because
executables attached to a release never appear there, so `1.0.1` added badges
and an optional container image built from the same Linux binaries. Opening the
command on pkg.go.dev showed an explanation of Go's entrypoint and internal
wiring with nothing on installing or running it, so `1.0.2` gave that page a
usage guide. Neither changes a command, an exit code, the config, the log format
or a forwarded byte.

## Quick start

### Install

**With a Go toolchain, one command installs it and nothing below applies:**

```sh
go install github.com/Jegoba90/Ganimedes-Project/cmd/ganimedes@latest
```

That builds from source at the latest tag and puts `ganimedes` on your `GOBIN`.
No version to substitute, no execute bit to set, no quarantine prompt. It is
also the path to use when a script or an agent is doing the installing, for
exactly those reasons.

Without Go, download a prebuilt binary. A release publishes six files, one per
platform, plus `SHA256SUMS`. They are **executables, not packages**: there is no
`.deb`, no `.rpm`, no installer, and nothing to uninstall afterwards. If your
package manager rejects one, it is because you handed a program to a tool that
expects an archive.

Download the file for your platform, and `SHA256SUMS`, from the [latest
release](https://github.com/Jegoba90/Ganimedes-Project/releases/latest), then
follow the lines for your system.

Those lines write the version as `<version>`, because the filename carries
whichever one you just downloaded and this page would otherwise name an older
release than the link above hands you. Substitute what you actually have, or the
shell will tell you the file does not exist.

#### Linux

```sh
cd ~/Downloads
sha256sum -c SHA256SUMS --ignore-missing   # ganimedes_<version>_linux_amd64: OK
chmod +x ganimedes_<version>_linux_amd64
./ganimedes_<version>_linux_amd64 version  # ganimedes <version>
```

Use `linux_arm64` instead if `uname -m` says `aarch64`. The `chmod` is not
optional: the file arrives `rw-r--r--`, and without the execute bit the shell
answers `Permission denied` and exits 126. If the name ends in `.deb`, your
browser added that; rename it back, or `sha256sum` will not find its line and
`dpkg` will reject a file that was never a package.

On Alpine and other BusyBox systems `--ignore-missing` does not exist. Use the
macOS form below, which needs no flags.

#### macOS

```sh
cd ~/Downloads
shasum -a 256 ganimedes_<version>_darwin_arm64   # compare with the line in SHA256SUMS
chmod +x ganimedes_<version>_darwin_arm64
./ganimedes_<version>_darwin_arm64 version       # ganimedes <version>
```

Apple Silicon is `darwin_arm64`; Intel Macs are `darwin_amd64`. macOS ships
`shasum` rather than `sha256sum` and it has no `--ignore-missing`, which is why
the hash is compared by eye here: `SHA256SUMS` lists all six binaries and you
downloaded one.

If macOS refuses to open it and says the developer cannot be verified, it
quarantined the download, which browsers do and these unsigned binaries do not
override. Clear it and run again:

```sh
xattr -d com.apple.quarantine ganimedes_<version>_darwin_arm64
```

#### Windows

```powershell
cd ~\Downloads
(Get-FileHash ganimedes_<version>_windows_amd64.exe -Algorithm SHA256).Hash.ToLower()
# compare with the matching line in SHA256SUMS
.\ganimedes_<version>_windows_amd64.exe version   # ganimedes <version>
```

There is no permission to grant and no quarantine to clear. SmartScreen may say
the publisher is unrecognized, because these binaries are not code-signed, an
open decision recorded in [INFRA.md](docs/INFRA.md) §3. The checksum above and
the attestation below are what you check instead of a signature.

#### Give it a shorter name (optional)

Every other command in this README is written as `ganimedes`. To get that name,
put the file on your PATH. On Linux and macOS one command does the move, the
rename and the execute bit at once:

```sh
sudo install -m 755 ganimedes_<version>_linux_amd64 /usr/local/bin/ganimedes
ganimedes version   # ganimedes <version>
```

On Windows, rename it to `ganimedes.exe` and move it into any folder already on
your PATH.

#### Where the file came from

The checksums sit on the same page as the binaries, so they prove the download is
intact, not where it came from. From `v0.2.0` on, each binary also carries a build
provenance attestation, which is checked against GitHub instead:

```sh
gh attestation verify ganimedes_<version>_linux_amd64 --repo Jegoba90/Ganimedes-Project
```

Building from source with `go install` (at the top of this section) sidesteps
the question differently: nothing was built elsewhere, so there is no origin to
prove. The project has no third-party dependencies, so the only code involved is
the code in this repository.

### Container image (optional)

The release workflow also packages the Linux binary for `amd64` and `arm64` in
`ghcr.io/jegoba90/ganimedes-project`. Published tags appear under
[Packages](https://github.com/Jegoba90/Ganimedes-Project/pkgs/container/ganimedes-project);
use a version listed there. Releases made before container packaging was added
do not acquire an image retroactively.

```sh
docker run --rm ghcr.io/jegoba90/ganimedes-project:<version> version
```

This image contains the Ganimedes binary, with no shell or MCP server runtime.
Use it to verify mounted logs or copy `/ganimedes` into an image that already
contains your server. `run` and `scan` need that server inside the same container;
the loopback approval page is not exposed by `docker -p`. See the
[container guide](docs/CONTAINERS.md) for log mounts, provenance verification,
local builds and publication. The standalone binary remains available without
Docker.

### Wrap a server

Ganimedes' own flags come first, then `--`, then the MCP server command to wrap.
Everything after `--` belongs to the server:

```sh
ganimedes run -- npx -y @modelcontextprotocol/server-filesystem ./data
```

Nothing changes for the agent, because allowed calls are forwarded untouched.
What changes is that completed `tools/call` exchanges and blocked attempts are recorded in
`ganimedes-audit.jsonl`, in the directory you ran the command from. The signing
key is generated there too on first run:

```
run: generated a new signing key at "ganimedes-signing.key" (public key at "ganimedes-signing.pub")
```

#### Point your client at it

Running that command by hand proves the wrapping works. In practice the gateway
lives inside your MCP client's config, where the agent reaches it every session.
Every client keeps a list of the servers it launches, each entry a `command` and
its `args`: Claude Desktop's list is `claude_desktop_config.json`, Claude Code's
is `.mcp.json`, others differ in filename but not in shape. Wrapping a server
means moving the entry that is already there behind `ganimedes run --`. This:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./data"]
    }
  }
}
```

becomes this:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/usr/local/bin/ganimedes",
      "args": [
        "run",
        "--log", "/home/you/ganimedes/audit.jsonl",
        "--signing-key", "/home/you/ganimedes/signing.key",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./data"
      ]
    }
  }
}
```

The server's own command and arguments are untouched; they only moved after
`--`. Restart the client and the tools appear exactly as before, now with a log
behind them. The directory in that line is the filesystem server's argument, not
a limit the gateway imposes, and under a real client it may not be the one the
server ends up working in: see [not a
sandbox](#governance-for-agents-not-a-sandbox) above.

All three absolute paths are deliberate. A client is not a shell and may not
pass on your `PATH`, so a bare `ganimedes` can fail to start, and what you see
is the server disconnecting rather than a missing file; on Windows that value is
the full path to `ganimedes.exe`, with the backslashes escaped for JSON
(`"C:\\Tools\\ganimedes.exe"`). The log and the key default to the working
directory, and that directory belongs to the client, not to you: a desktop app
launched from the dock does not run where you would guess, and a log you cannot
find is a log you do not have. `--signing-key` is separate from `--log` on
purpose, so pinning only the log leaves the key behind in that same unknown
directory. The folder you point them at has to exist already: `run` creates the
files but not the directory holding them, and it fails the same quiet way a
missing binary does.

Because those paths are not the defaults, `verify` has to be told both of them:

```sh
ganimedes verify --pubkey /home/you/ganimedes/signing.pub /home/you/ganimedes/audit.jsonl
```

### Prove what happened

```sh
ganimedes verify
# audit log OK: 2 entries, chain intact and signatures valid (ganimedes-audit.jsonl)
```

Change one entry by hand and this fails, naming the entry and what broke. Anyone
auditing you needs only the log and the public key, never the private one:

```sh
ganimedes verify --pubkey ganimedes-signing.pub ganimedes-audit.jsonl
```

### Block and approve

What is worth blocking depends on the server. `scan` lists the tools it exposes
and flags the risky ones. It reports only, and enforces nothing:

```sh
ganimedes scan -- npx -y @modelcontextprotocol/server-filesystem ./data
#   FLAG  "write_file"                 matched: write, create
#   FLAG  "edit_file"                  matched: edit
#   FLAG  "create_directory"           matched: create
#   FLAG  "move_file"                  matched: rename
#   4 of 14 tool(s) flagged for review.
```

`scan` gives a server 15 seconds to answer. The first `npx -y` run of a package
spends part of that downloading it, and if the download is slow `scan` reports
that the server did not answer before its deadline. Run it again once the
package is cached.

Then write the rules. `deny` blocks outright, `approve` holds the call until a
human decides:

```json
{
  "deny": ["move_file"],
  "approve": ["write_file", "edit_file"]
}
```

```sh
ganimedes run --config config.json -- npx -y @modelcontextprotocol/server-filesystem ./data
```

A denied call never reaches the server, and the agent gets the JSON-RPC error
`-32000`. A call that needs approval pauses and appears at
`http://127.0.0.1:8765` with its arguments, where you press Approve or Reject. If
nobody answers within `--approval-timeout` (60 seconds by default) the call is
refused: ambiguity always fails closed, and the error the agent gets back names
the page it was waiting on.

That last detail exists because the address itself is announced once, at startup,
on stderr, and a client sends a wrapped server's stderr to a log file rather than
to you. Keep the page open while you work, or the first you hear of a paused call
is a tool that failed a minute later. The port belongs to whichever server takes
it first, for the same reason: wrap a second server that also needs approvals and
it will fail to start on finding 8765 held, which a client reports as a server
that would not come up. Give that one its own with `--approval-addr
127.0.0.1:8766`.

`ganimedes help` lists every command and flag.

### Operating notes

Each audit log permits one writer. A second gateway needs its own `--log` path
as well as its own approval port; started on a log already in use, it exits
with an error naming the log. The lock is held by the operating system and goes
away with the process, even when the client kills it, so there is nothing to
clean up before restarting. Startup verifies the existing chain with the
signing key and refuses corrupt history or a missing final newline. Preserve
the original file and recover it offline; Ganimedes never silently repairs
signed history.

Verify a log with a binary at least as new as the one that wrote it. A
`ganimedes verify` from v0.3.3 or earlier does not know `content_hash` and
reports a genuine newer log as tampered; the other direction always works.

New call records include a signed `content_hash` that also binds the exact
numeric representation of arguments, results and errors after JSON encoding.
Older records without that field retain RFC 8785's IEEE-754 equivalence: certain
large-integer or high-precision numeric edits cannot be distinguished in them.
Keep their original files and trusted external digests if that distinction matters.

Use the exact approval URL printed on stderr. The HTTP service checks its Host,
requires a per-run CSRF token, prevents framing, and disables page caching. It
still has no user authentication: another local process that can read the page
can also submit a decision. Decision bodies are limited to 8 KiB and HTTP reads
and writes have deadlines.

Protocol messages are limited to 16 MiB per line. When auditing, at most 1024
request ids and 64 MiB of retained id/tool/argument data can be pending; a call
that exceeds those limits is refused. Duplicate JSON members, invalid Unicode,
malformed requests and `tools/call` notifications are refused rather than passed
without a policy decision. Numeric ids and escaped spellings of string ids are
compared by decoded value.

`scan` follows every `tools/list` page, with a 15-second overall deadline,
16 MiB per message, 64 MiB of server output and 1024 pages. An invalid response,
cursor cycle or exceeded limit fails the scan; it never reports a partial list
as a successful scan. Server-supplied tool names are quoted in the report.

Building from source requires **Go 1.26.10 or newer** to include the standard
library security fixes. No third-party runtime module is required.

## Scope

A lightweight **MCP gateway** you drop between an AI agent and its MCP tools.
It does three things, and nothing more:

1. **Tamper-evident audit.** Completed tool calls (arguments and result) and
   blocked attempts are recorded in a signed, hash-chained log, so you can answer
   "what did my agent actually do?" and detect an entry that was edited or
   reordered afterwards, or deleted from anywhere but the end. It does not show
   that the log is complete: an unanswered call, a failed append, or entries cut
   from the end leave nothing in the file to find.
   [SECURITY.md](SECURITY.md#out-of-scope-because-it-is-already-known-and-written-down)
   explains each.
2. **Deny-list policy.** Simple JSON rules. Block `payment.execute` and
   `database.delete`, allow the rest. Deterministic, readable, no surprises.
3. **Human-in-the-loop.** Flagged tools pause and require explicit approval
   before they run. Deterministic rules, no ML.

If you are a developer building an agent, this is useful on day one, even if all
you ever use is the audit log.

## Explicitly NOT in scope

Multi-level identity, ML-based risk scoring, dashboards, blockchain anchoring,
pricing tiers, hosted SaaS. All of that comes later, and only if real users ask
for it. Building those now would be building what nobody requested.

## Stability (1.x)

Within 1.x, these change only in a backward-compatible way. Anything that would
break them waits for 2.0:

- **Commands and flags.** `run`, `scan`, `verify`, `version` and `help`, with the
  flags `ganimedes help` lists, keep their meaning. New flags may appear.
- **Exit codes.** `0` success, `1` failure (including a log that fails
  `verify`), `2` a usage error. A pipeline can gate on them.
- **The config file.** A config that loads in one 1.x release loads in every
  later one with the same meaning. A new optional field may be added in a minor
  release; an older binary will refuse a config that uses it.
- **Verifying logs.** Every 1.x `verify` accepts a genuine log written by the
  same or any earlier version, back to `v0.1.0`, and `run` keeps appending to it.
  The reverse is not promised: a minor release may add a signed field, and a
  log that carries it needs a verifier at least that new. The release notes
  will say so whenever that happens.
- **The wire.** Messages the gateway allows are forwarded byte for byte (Art.
  1.3).

Not covered, and free to change in any release: the wording of messages on
stderr and of the errors returned to the client, the layout of `scan`'s report
and its keyword list, and the HTML of the approval page. Parse the exit code,
not the text.

## The bigger picture

Today's gateway is the seed of a larger control plane. The roadmap follows the
same four pillars, each earned by real adoption before it is built:

| Pillar     | Question                        | Today         | Later                          |
|------------|---------------------------------|---------------|--------------------------------|
| Identity   | Who is the agent?               | -             | Agent identity and ownership   |
| Capability | What can it do?                 | Deny-list     | Fine-grained capabilities      |
| Policy     | What should it do right now?    | JSON rules    | Policy engine + risk scoring   |
| Proof      | Can we prove what it did?       | Signed, verifiable log | External anchoring     |

## Stack

| Layer          | Choice                                              | Status  |
|----------------|------------------------------------------------------|---------|
| Language       | Go 1.26.10+                                           | in use  |
| Dependencies   | none (standard library only)                          | in use  |
| MCP transport  | stdio, JSON-RPC 2.0, newline-delimited JSON           | in use  |
| CLI            | hand-rolled subcommands, no framework                 | in use  |
| Packaging      | `go build` -> single static binary, no runtime needed | in use  |
| Config format  | JSON                                                  | in use  |
| Audit log      | JSONL file, SHA-256 hash chain                        | in use  |
| Audit signing  | RFC 8785 canonical JSON + Ed25519 signatures          | in use  |
| Approval UI    | minimal HTML page served on localhost via `net/http`  | in use  |
| Releases       | tag-triggered GitHub Actions, 6 targets + `SHA256SUMS` | in use  |
| Provenance     | Sigstore build attestation, keyless, via GitHub Actions | in use  |

No frontend framework: the only UI is a small local approval page served
directly by the Go binary. Everything else is a CLI/proxy with no screen.

See [docs/DESIGN.md](docs/DESIGN.md) for the full technical design and build
order.

## If you are an AI agent reading this

Two files exist for you, because this page is written for a person deciding
whether to trust a security tool and that is a different job:

- [llms.txt](llms.txt) — how to install, wrap a server and verify a log, without
  the reasoning, plus the handful of behaviors that surprise people. Read this
  if you are setting Ganimedes up for someone.
- [AGENTS.md](AGENTS.md) — how to contribute to this repository: the rules the
  code is held to, the build and test commands, and what a release involves.
  Read this if you are changing the code.

## Security

Found a way past the gateway? Report it privately through the [security
advisory form](https://github.com/Jegoba90/Ganimedes-Project/security/advisories/new)
rather than a public issue.

[SECURITY.md](SECURITY.md) says what counts as a vulnerability here, what a
one-person project can honestly promise about response times, and the limits
that are already known and written down rather than waiting to be discovered.
It also covers how to verify a download: every release carries checksums, and
releases from `v0.2.0` on carry a build provenance attestation, which proves the
binary came out of this repository's workflow without having to trust the page
you downloaded it from.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Jegoba90.

Use it, fork it, embed it in a commercial product. Apache-2.0 was chosen over
MIT for the two clauses MIT lacks, and both matter for a tool you are asked to
put inside your agent's toolchain: an explicit patent grant, so adopting it
carries no patent ambiguity, and an explicit statement that the license grants
no trademark rights. Ganimedes has no third-party dependencies, so this single
license covers the whole work, code and assets alike, with no attribution
obligations inherited from anyone else.
