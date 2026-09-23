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

Disclosure is selected by an explicit schema SAID and level policy. Unknown schemas, unsupported levels, and unexpected claim layouts fail closed with named errors. The published SEDI Age v3 aggregate policy requires the issuee, `asOf`, and six boolean threshold blocks; `over-21` locates `ageOver21` by label, reveals only that threshold, and withholds `asOf` and the other five thresholds. The issuee block, required E1E identity edge, cryptographic identifiers, issuance metadata, TEL evidence and proofs still travel as required by the protocol, so “withheld” does not mean anonymous or unlinkable. The tests scan a separate verifier's files for withheld value pairs and the as-of date. The `compact` level hides all age claim blocks except the issuee binding. Pinned heti surfaces the E1E edge without walking its far credential; the fixture deliberately names an unverified synthetic Core far SAID, so this test proves selective disclosure and verifier admission of the supplied evidence, not validity of a linked Core chain.

The revised published SEDI Core schema accepts compact nested claims. An issued Utah agent credential, carried with its registry chain in the signed IPEX grant, lets the wallet admit a Core with its I2I edge checked; the end-to-end test then rechecks it and presents a compact grant to an isolated verifier. Core compact presentations carry the far agency credential in full, including its `agency` string. This demo policy accepts exactly one edge-free far credential with only the issuee and a string `agency` in its attribute section; other fields refuse before signing. The Core policy records `facialImageProof` as its intended photo-level claim, but that level remains refused pending separate policy review. The five-start browser demonstration retains its earlier edge-free identity schema under a separate, explicit policy; its photo level conceals every other claim. Expanded rules text is refused under the published schema policies; rules must be compact. Verified far evidence is kept only in this process. A restarted wallet refuses Core recheck and compact preview with `e.state.missing.disclosure-far-evidence.f` until the grant is admitted again. See [schema requests](schema-requests.md).

A recheck re-verifies held credential/TEL bytes and requests KEL evidence with a positive one-millisecond recency bound, the smallest practical bound used here because heti refuses zero. It cannot establish that an unconveyed registry revocation does not exist. This limitation is tested and tracked; the UI must not treat `issued` as assurance of global current status.

Errors use named codes and `application/problem+json`, with retryability in the code's final token and a `retryable` field. Request IDs are returned in both the envelope and `Bakobo-Request-Id`. Unexpected and upstream exception details are suppressed at the public boundary so private data cannot be reflected through exceptions. The service never logs HTTP bodies or holder keys.

## Validation

`nice -n 19 ionice -c 3 uv run pytest` enforces 100% Python branch coverage. The suite includes a registered-route census scanning real current/next holder keys in responses and logs, isolated-verifier disclosure scans, auth refusals, concurrent-operation regressions, and five actual Chromium cold starts. The tests provision schemas and public issuer/holder evidence via a local fixture server; real deployment needs corresponding evidence configuration and delivery. Remote CI needs the dependency reader secret to fetch private heti.
