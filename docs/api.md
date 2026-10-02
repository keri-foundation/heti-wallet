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
| POST `/copies` | `{"count":2}` (1–16) | New holder copies: each an `aid`, its `oobis` and one presentation `registry`, with the primary holder's witness posture, for the State to issue a bulk copy to. |
| POST `/inbox` | Raw grant bytes, 1 byte–1 MiB | Opaque inbox `id`. |
| GET `/inbox` | None | Inbox IDs and byte sizes. |
| POST `/inbox/{id}` | `{"decision":"admit"}` or `"spurn"` | Decision and base64 receipt. Admission re-verifies through heti. |
| GET `/credentials` | None | Held credential summaries and blocks. |
| GET `/credentials/{said}` | None | Credential metadata and blocks with `withheld` markers. |
| POST `/credentials/{said}/recheck` | `{}` | Fresh verification of retained evidence, never a stored verdict. |
| POST `/credentials/{said}/preview` | `{"level":"compact","recipient":"E..."}` | Frozen base64 grant, recipient, level, credential SAID and token. |
| POST `/present` | `{"token":"..."}` | The identical frozen grant; consumes the preview token. |
| POST `/requests` | `{"payload":"<scanned or pasted request text>"}` (1–4096 bytes) | A request token, the verifier's configured name and AID, the election and packet if any, the asked-for labels, the matching disclosure level and the held credential SAIDs that could answer it. |
| POST `/requests/{token}/preview` | `{"said":"E..."}` | A frozen grant to the verifier whose message binds the request, plus `disclosed`: exactly the claim values it carries. |
| POST `/requests/{token}/answer` | `{"preview":"..."}` | The verifier's answer, the kept ballot receipt if any, and the KEL seal of the exchange. |

The inbox and outstanding previews each hold at most 32 entries. Concurrent identity creation and inbox decisions are serialized. A failed verification leaves the inbox item available for another decision. Preview does not contact the verifier. Present returns bytes to the controller for delivery; only an answer to a signed request is delivered by the service itself.

## Answering a signed request

A verifier such as an imbu county clerk mints a request, names it by SAID and signs the SAID; its wire shape is described in imbu's `docs/presentations.md`. The page reads it from the camera (BarcodeDetector where the browser has it, otherwise the vendored jsQR decoder), from an uploaded image, or from pasted text, and sends the text to `/requests`. The service checks, in order and before disclosing anything: the shape and the SAID; that the verifier is one the operator listed with `--trust-verifier AID=name=OOBI` (an unlisted verifier is refused before anything is fetched); the expiry; that the asked-for labels are exactly one of this wallet's disclosure levels for that schema; and then the verifier's signature against its current key state, refreshed from the OOBI the operator configured for it. The OOBI a request names is never fetched. Core's levels for a request are `voter-roll` (given name, family name, birth date) and nothing else; the photo level stays refused.

A preview for a request signs a grant to the verifier whose message is exactly `{"request":"<SAID>","nonce":"<nonce>"}` and returns the claim values it carries, which the page shows before approval. Before anything is sent, the service anchors a digest seal of the grant SAID in the holder copy's KEL, so the copy's witnesses timestamp the presentation independently of the verifier, and the seal is the record that the copy is spent. The answer is delivered by this service, not the page: it posts the frozen grant and the holder's witness OOBI to the request's signed URL, bounded to 1 MiB and 30 seconds. A witnessless holder has no OOBI and refuses to deliver. A refusal from the verifier is reported with the verifier's code when it has one. For a ballot request the answer carries the clerk's `sedi-ballot-receipt` grant; the wallet admits it through heti and keeps it only if its issuer, schema, issuee, request, exchange (computed from the grant this wallet signed), election and packet all match, forgetting it otherwise. A request stays answerable until its answer and receipt succeed, but only from another unspent copy: the copy that sealed is spent even if delivery then fails, since the grant may have reached the verifier. At most 16 requests wait, for at most ten minutes each.

## Disclosure policy and evidence limits

Disclosure is selected by an explicit schema SAID and level policy. Unknown schemas, unsupported levels, and unexpected claim layouts fail closed with named errors. The published SEDI Age v3 aggregate policy requires the issuee, `asOf`, and six boolean threshold blocks; `over-21` locates `ageOver21` by label, reveals only that threshold, and withholds `asOf` and the other five thresholds. The issuee block, required E1E identity edge, cryptographic identifiers, issuance metadata, TEL evidence and proofs still travel as required by the protocol, so “withheld” does not mean anonymous or unlinkable. The tests scan a separate verifier's files for withheld value pairs and the as-of date. The `compact` level hides all age claim blocks except the issuee binding. Pinned heti surfaces the E1E edge without walking its far credential; the fixture deliberately names an unverified synthetic Core far SAID, so this test proves selective disclosure and verifier admission of the supplied evidence, not validity of a linked Core chain.

The revised published SEDI Core schema accepts compact nested claims. An issued Utah agent credential, carried with its registry chain in the signed IPEX grant, lets the wallet admit a Core with its I2I edge checked; the end-to-end test then rechecks it and presents a compact grant to an isolated verifier. Core compact presentations carry the far agency credential in full, including its `agency` string. This demo policy accepts exactly one edge-free far credential with only the issuee and a string `agency` in its attribute section; other fields refuse before signing. The Core policy records `facialImageProof` as its intended photo-level claim, but that level remains refused pending separate policy review. The five-start browser demonstration retains its earlier edge-free identity schema under a separate, explicit policy; its photo level conceals every other claim. Expanded rules text is refused under the published schema policies; rules must be compact. Verified far evidence is kept only in this process. A restarted wallet refuses Core recheck and compact preview with `e.state.missing.disclosure-far-evidence.f` until the grant is admitted again. See [schema requests](schema-requests.md).

A recheck re-verifies held credential/TEL bytes and requests KEL evidence with a positive one-millisecond recency bound, the smallest practical bound used here because heti refuses zero. It cannot establish that an unconveyed registry revocation does not exist. This limitation is tested and tracked; the UI must not treat `issued` as assurance of global current status.

Errors use named codes and `application/problem+json`, with retryability in the code's final token and a `retryable` field. Request IDs are returned in both the envelope and `Bakobo-Request-Id`. Unexpected and upstream exception details are suppressed at the public boundary so private data cannot be reflected through exceptions. The service never logs HTTP bodies or holder keys.

## Validation

`nice -n 19 ionice -c 3 uv run pytest` enforces 100% Python branch coverage. The suite includes a registered-route census scanning real current/next holder keys in responses and logs, isolated-verifier disclosure scans, auth refusals, concurrent-operation regressions, and five actual Chromium cold starts. The tests provision schemas and public issuer/holder evidence via a local fixture server; real deployment needs corresponding evidence configuration and delivery. Remote CI needs the dependency reader secret to fetch private heti.

## Holder copies

The State issues SEDI copies in bulk, each to its own holder AID, so that two presentations share nothing a verifier could join on. The wallet therefore holds copies (`POST /copies`) beside its primary holder, admits each grant with the facet it is addressed to, and lists each credential with the `holder` AID that holds it and whether that copy is `used`. Every answer to a signed request spends its copy: the exchange's digest seal is anchored in the copy's KEL before the grant leaves, a copy whose KEL holds an interaction event anchoring a digest-only seal is used, and a used copy is never offered for a request again; when none is left, `/requests` refuses with `e.state.missing.unused-copy.f`. The plain preview-and-present path is the operator's manual tool and is not restricted (`this.i` @43nxfelu).
