# Daemon ↔ Client API

Labels: wayfinder:prototype
Type: prototype
Status: resolved
Assignee: noomz
Blocked by: 06

## Question

What is the shape of the Daemon↔Client API (transport, auth of the calling user, commands, state/event stream, interactive prompts for XAuth/OTP/SAML) that both CLI and GUI use?

## Answer

Decided on 2026-11-15 using a logic prototype, a Codex gpt-6-astra code review of it, and a Fable / Codex / Grok panel on its five open questions. The user chose the transport, the multi-user rule and the Ctrl-C behaviour, and accepted the panel's unanimous answers for the rest. Context: branch `prototype/daemon-client-api` (never merged), files `prototype/daemon-client-api/PROTOTYPE-daemon-client-api.html` (open it in a browser) and `REVIEWS.md` (every review, verbatim).

**Transport and caller auth**
1. **One Unix socket.** Root-owned, at a fixed path, mode 0660 for the `tunnelkeeper` group. Newline-delimited JSON. A Client sends `hello {v:1, caps}`; the Daemon replies `snapshot {api, epoch, seq, conn, uid, tunnels, prompts}`. The Daemon rejects an unsupported `v` and any command before `hello`. It bounds frame size and each Client's queue, validates the schema, returns typed errors, and drops a Client that falls too far behind (it re-attaches and resyncs).
2. **Caller identity from peer credentials** (`getpeereid` / `SO_PEERCRED`). **Group-wide control:** any group member sees and controls every Tunnel and may answer any prompt. `caps` only says what a Client can host (e.g. `"saml"`); it never grants or denies anything. Answers are credited to the connection id and uid, not to a self-declared name.

**Messages**
3. **Requests** carry an `id` the Client picks, scoped to its connection. The reply is `{type:"reply", re, ok, error?}`. Commands:
   - `connect {profile}`: the reply carries the new Tunnel id at once; progress arrives as events.
   - `disconnect {tunnel}`: also cancels a Tunnel that is still connecting. This is the only way to cancel; closing the socket never cancels.
   - `answer {prompt, values}`.
   - Profile discovery: list, validate, and a profiles-changed event. The exact shape belongs with the Profile-format work.

   Errors include `profile_busy`, `full_tunnel_active`, `route_overlap`, `prompt_closed`, `no_such_tunnel`, `unsupported_version`.
4. **Events** go to every attached Client and carry a `seq` that rises through one Daemon `epoch`:
   - `tunnel {id, profile, state, engine, prompt?, reason?, attempt?, retry_in_s?}`
   - `tunnel_removed {id, reason}`
   - `prompt {id, tunnel, kind, fields, login_url?, expires_in_s, requested_by?}`
   - `prompt_closed {id, outcome: answered|timeout|cancelled, by?}`
   - `engine {engine, state: started|stopped|crashed, tunnels}`

   Taking the snapshot and subscribing to events is one atomic step. A Client resyncs when it sees a `seq` gap or a new `epoch`. Ids belong to one epoch: a request that names an id from an earlier epoch is refused.
5. **Tunnel states:** `connecting` → `needs_input` (one or more prompts) → `configuring` → `up`, and `up` ⇄ `reauth` for prompts in mid-life.
   - **Transport failure** from any live state → `reconnecting`, with counted attempts and growing backoff.
   - **Disconnect:** `disconnecting`, then `tunnel_removed`.
   - **Failure:** `failed {reason}`, where reason is `auth_failed`, `auth_needed`, `engine_crashed`, `unsupported_input` or `route_overlap`. A failed Tunnel stays listed until it is replaced or disconnected, and either way Clients get `tunnel_removed`.
   - A Tunnel reports `up` only after its routes and DNS are applied. Routes and DNS the gateway pushes are conflict-checked during `configuring`.
6. **Shared Engines.** A charon crash sends one `engine` event that names every Tunnel on that instance, and all of them fail ("Daemon architecture and privilege model", point 7).

**Prompts**
7. **Broadcast; first answer wins.** Every attached Client gets every prompt. The first answer that passes local validation wins, atomically, and closes the prompt for everyone; a late answer gets `prompt_closed`. An answer names its prompt id, so it can never land on a newer prompt. If the gateway then rejects it, the result is `auth_failed`, which is final (point 5).
8. **The Daemon owns each deadline.** `expires_in_s` is the time remaining. Deadlines differ by prompt kind (SAML with MFA gets longer); `build` sets the values. A consequence of point 11: when no Client is attached, a reconnect after a network drop ends in `auth_needed` once its prompt expires.
9. **The Engine drives prompts:** a variable number of XAuth rounds, information-only notices, and `unsupported_input`, which is kept distinct from `auth_failed`.
10. **Secret fields are typed** `secret` and/or `one_time`. `answer` reserves an optional `remember` flag, and a `forget` command is reserved; what they mean is decided in "Credential storage and secret flows". Until then the Daemon re-prompts for every secret after a reconnect. Secrets never appear in events, replies, the journal or logs.
11. **SAML.** The prompt carries only `login_url`. A Client either hosts the login (the GUI in a webview; the CLI through the system browser plus a loopback redirect, where the Gateway supports one) or submits a cookie it got some other way (paste or a helper). The Client checks scheme, origin and redirects. The cookie is bound to the prompt id, and the Daemon never sees HTML.

**CLI and concurrency**
12. **Ctrl-C on `tunnelkeeper connect` detaches.** The Tunnel keeps connecting, and the CLI prints the Tunnel id and `tunnelkeeper disconnect <id>`. `connect` shows only prompts for its own Tunnel, using `requested_by`.
13. **A full tunnel may run alongside split Tunnels.** Admission does not depend on connect order. Split routes win by longest prefix and match-domain. The Daemon pins a host route to each Gateway through the physical interface, so the full tunnel cannot swallow a split Tunnel's own traffic. Overlap means overlapping CIDR ranges or domain suffixes, never string equality.

Amended by "Credential storage and secret flows" (2026-11-17): point 10's reserved `remember` flag and `forget` command are dropped, because saving secrets is local to each Client. The Daemon now keeps a Tunnel's reusable answers in memory for that Tunnel's lifetime, so it no longer re-prompts after a reconnect. A cert/key may be an `answer` value (a typed secret blob).

Amended by "Profile format and import" (2026-11-18): the reserved Profile discovery messages are `profile_list` (also in `snapshot`), `profile_get`, `profile_put`, `profile_delete`, `profile_validate` and the event `profiles_changed`. New errors: `profile_invalid` and `profile_conflict`. `profile_busy` also refuses deleting a Profile that has a live Tunnel. The `tunnel` event gains `profile_outdated`.
