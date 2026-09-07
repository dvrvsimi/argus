# Brokered Codex transport

Codex calls use the installed native app-server, not `codex exec` or a target
checkout mirror. Existing audit-scoped provider/model/fallback options are
unchanged. Kimi remains an explicit choice; a Codex failure never selects a new
credential surface or provider implicitly.

## Boundaries

- macOS is the implemented backend. Other platforms fail capability preflight.
- Offline qualification checks the selected model in the native catalog and
  exercises a synthetic dynamic tool callback, continuation, and final schema.
  Qualification is cached per audit provider instance/model; executable and
  dependency identities are checked for every worker. There is no fixed required
  Codex release or installation path.
- The source-bearing native worker receives fresh writable roots, no credentials
  or host configuration, no target mount, no subprocess authority, and network
  access only to its exact local gateway. Existing managed system configuration
  is not silently bypassed: unsupported present configuration fails preflight.
- A trusted guardian observes loss of its Argus control channel and terminates
  the worker. The guardian and OS are trusted infrastructure; killing both the
  supervisor and guardian simultaneously is outside this userspace guarantee.
  Native/guardian user-space runtime files are pinned. The sealed OS shared cache
  is a trusted platform baseline, not a separately hashed copy of every system
  library.
- The trusted gateway injects only the selected native login into fixed native
  upstream routes. Expired managed login state is refreshed by a source-blind
  helper using a private copy; write-back requires the same account and unchanged
  original selection. Runtime identities are reverified before the helper starts
  and before write-back. No source or model turn is sent to the auth helper.

## Inspection and requests

`ModelCallOptions.inspection` explicitly selects supplied-source-only or an
audit-bound `InspectionSession`. Shared Read/Grep/Glob tools retain their handlers
and schemas across providers. A session cannot be reused in another audit or
with a changed policy. Search/inventory cursors bind their source snapshot;
partial results and scan limits are explicit. Large sources support hash-bound
bounded ranges.

The gateway rebuilds the advertised registry from Argus tool definitions and
rejects unregistered native calls. Callback identity and arguments must match a
verified upstream call. A continuation requires exact completed tool outputs.
Final text comes from the verified upstream response, not a worker-authored
substitution.

Function tools explicitly use `strict: false` on the wire so optional arguments
retain their declared meaning; Argus still validates every argument locally.
Structured final output is validated against the sent schema, provider-added
optional null placeholders are removed, and the original caller schema is then
validated before returning the domain JSON.

Oversized read excerpts and unsupported line-search options can be corrected
within the existing turn budget. Host-only identities bind corrections to the
same source hash or search query. An unresolved correction cannot finish cleanly;
denied, stale and unavailable evidence remains fatal. A smaller successful read
resolves the query error, not the omitted source range: partial-read metadata and
proof requirements remain unchanged.

`ProviderRequestContext.dispatchAdmission` issues single-use physical-request
permits. The runner owns retry/fallback, complete outgoing-body admission,
continuation grants, and request accounting. Native retries and opaque resume or
compaction are not permitted. The existing exact-model budget registry supplies
context policy; native context bounds may only tighten admission. Exhaustion or
unavailable inspection is a typed coverage failure, never a clean empty lane.

Catalog/auth activity is separate from inference requests. Unknown usage/cost is
not reported as known zero. Subscription marginal request cost and subscription
fees are different quantities; no subscription-fee estimate is inferred.

## Evidence and validation

Worker streams and upstream responses use bounded broker-owned evidence sinks.
Only redacted UTF-8 is persisted. Handles bind that retained representation;
`totalBytes` records observed pre-redaction size. Hydration requires an exact
range and reason, is logged, and rehashes the artifact. Overflow remains explicit
and invalidates the call; diagnostic handles do not raise finding proof level.

Focused tests cover the real installed app-server with a local synthetic
upstream and real inspection broker, plus native filesystem/network/lifecycle
negative cases. Normal tests use no live provider credentials or audit targets.
After edits, run focused tests, typecheck, lint, the complete suite, and build.
Localhost and nested macOS sandbox tests require an execution environment that
permits those operations; do not turn a sandbox denial into a passing skip.

Offline qualification proves the local transport contract, not account/model
entitlement or live backend compatibility. A live synthetic smoke test requires
separate operator authorization naming the model and credential source. Starting
an actual target audit is not a transport or build check.
