# Local holder API

Run the CLI documented in the README. The service owns the lockbox exclusively and listens on IPv4 loopback only. With `--witnessless`, a new holder has no introducer or witness URL and returns an empty `oobis` array. With explicit `--witness` OOBIs and `--toad`, the holder learns those witnesses before minting and returns only the OOBIs heti derives from its witnessed facet. A separate lockbox resolves one of these OOBIs through a real witness in the integration test. The wallet's dynamic API still requires the paired controller's signature.

## Pairing and authentication

`POST /v1/holder/pair` accepts JSON `{"code":"terminal code","aid":"B..."}`. The code has 256 bits of randomness, is printed once at startup, and binds exactly one bare Ed25519 controller key for the process lifetime. The pairing check and assignment have no await point between them. An already paired service refuses replacement. The browser keeps a non-extractable fiki key in page memory; refresh requires a service restart and another pairing.

Every API request after pairing requires plain RFC 9421 signatures covering `@method`, `@authority`, the raw `@path`, and `@query`. Nonempty bodies additionally require a signed `Content-Digest` verified against the arrived bytes. The server pins verification to the paired controller AID. Signatures may be at most 60 seconds old; future timestamps are refused. Replay within that window is accepted in this demo. Preview tokens are independently single-use and expire after five minutes.

Host must be exactly `127.0.0.1:<port>` or `localhost:<port>`. If Origin is supplied it must match the current HTTP authority. These checks apply to pairing and static resources too. No CORS headers are emitted. Only GET for the enumerated static assets, page and `/branding.json`, and POST for pairing are exempt from signatures. Adding another route does not exempt it. Responses have no-store and content-security headers. JSON inputs reject extra fields and are bounded to one MiB before parsing; target/query and total headers are also bounded.

## Routes

Every route below begins with `/v1/holder`. JSON request bodies require `Content-Type: application/json`; empty objects are explicit. Grant upload sends the original bytes.

| Method/path | Input | Output |
| --- | --- | --- |
| POST `/identity` | `{}` | Holder `aid` and `oobis` array; restores or creates the wallet facet using the startup witness posture. |
| POST `/registries` | `{"count":1}` (1–16) | Presentation registry SAIDs. |
| POST `/inbox` | Raw grant bytes, 1 byte–1 MiB | Opaque inbox `id`. |
| GET `/inbox` | None | Inbox IDs and byte sizes. |
| POST `/inbox/{id}` | `{"decision":"admit"}` or `"spurn"` | Decision and base64 receipt. Admission re-verifies through heti. |
| GET `/credentials` | None | Held credential summaries and blocks. |
| GET `/credentials/{said}` | None | Credential metadata and blocks with `withheld` markers. |
| POST `/credentials/{said}/recheck` | `{}` | Fresh verification of retained evidence, never a stored verdict. |
| POST `/credentials/{said}/preview` | `{"level":"compact","recipient":"E..."}` | Frozen base64 grant, recipient, level, credential SAID and token. |
| POST `/present` | `{"token":"..."}` | The identical frozen grant; consumes the preview token. |

The inbox and outstanding previews each hold at most 32 entries. Concurrent identity creation and inbox decisions are serialized. A failed verification leaves the inbox item available for another decision. Preview does not contact the verifier. Present returns bytes to the controller for delivery; there is no courier or network presentation route in this slice.

## Disclosure policy and evidence limits

This slice accepts no disclosure of credentials with edges or rules. `compact` hides claim blocks. `over-21` requires a single boolean aggregate age block; `photo-without-birthdate` requires an exact nested `{d,u,value}` photo claim and conceals other claim blocks. Unsupported layouts fail closed. Cryptographic identifiers, issuer/holder bindings, issuance metadata, TEL evidence and proofs still travel as required by the protocol; “withheld” does not mean anonymous or unlinkable. The tests scan a separate verifier's files for all withheld claim values, including an unrelated secret age block.

A recheck re-verifies held credential/TEL bytes and requests KEL evidence with a positive one-millisecond recency bound, the smallest practical bound used here because heti refuses zero. It cannot establish that an unconveyed registry revocation does not exist. This limitation is tested and tracked; the UI must not treat `issued` as assurance of global current status.

Errors use named codes and `application/problem+json`, with retryability in the code's final token and a `retryable` field. Request IDs are returned in both the envelope and `Bakobo-Request-Id`. Unexpected and upstream exception details are suppressed at the public boundary so private data cannot be reflected through exceptions. The service never logs HTTP bodies or holder keys.

## Validation

`nice -n 19 ionice -c 3 uv run pytest` enforces 100% Python branch coverage. The suite includes a registered-route census scanning real current/next holder keys in responses and logs, isolated-verifier disclosure scans, auth refusals, concurrent-operation regressions, and five actual Chromium cold starts. The tests provision schemas and public issuer/holder evidence via a local fixture server; real deployment needs corresponding evidence configuration and delivery. CI configuration is checked in; a remote CI run requires the dependency reader secret and an orchestrator push.
