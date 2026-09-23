Keep holder secrets local while demonstrating graduated disclosure = goal:
  id: lya3d7xy
  why: >
    A same-origin local wallet makes the SEDI Summit demonstration inspectable without an extension installation. The browser controls a lockbox service but never receives holder signing keys. Disclosure policy can use published SEDI schemas and verify linked far credentials through the pinned heti substrate.
Compose pinned heti through Python 3.14 Falcon and uv = decision:
  id: nls3fns3
  why: >
    Reuse heti lockbox exclusivity and credential verification rather than reproduce KERI. Pin a reviewed committed library revision so evidence behavior is reproducible. Bind only 127.0.0.1; use pytest and pytest-cov with 100 percent branch coverage and Playwright cold-start checks.
Pair one process-lifetime controller with a terminal secret = decision:
  id: zo63aclz
  why: >
    A random 256-bit one-use code printed at startup authorizes one non-extractable fiki browser key. Pairing consumes the code atomically and refuses replacement; restart requires new pairing. Host allowlisting applies even to pairing and static assets. Require JSON and same-origin Origin when supplied, bound input before parsing, and never log the code in request URLs. This avoids a persistent browser authority recovery protocol for the demo.
Authenticate every API request with plain RFC 9421 = decision:
  id: gmpwnlzf
  why: >
    Require method authority raw path query and Content-Digest for nonempty bodies, pinned to the paired key with 60-second freshness. No CORS. Replay within that window is accepted for this demo as specified; bounded request bodies and generic named failures prevent attacker text or key material in errors.
Expose holder verbs under /v1/holder = decision:
  id: lyo5qlch
  why: >
    Identity creation, registries, an in-memory bounded inbox, admit or spurn, held credentials, block detail and fresh recheck compose public heti verbs. One lockbox owner serves all requests; witnessless facets are explicit demo mode. External evidence transport remains heti configuration, never a fabricated verification result.
Freeze exact grant bytes at preview = decision:
  id: scscx5pd
  why: >
    A preview includes recipient and disclosure level and creates the signed grant once. Present consumes an opaque preview token and returns exactly those bytes, avoiding IPEX timestamps changing between preview and presentation. Nothing is sent to a verifier by preview. Compact withholds claims; over-21 exposes only the age claim; photo-without-birthdate exposes only the photo claim. Incompatible credentials fail closed. Bounded expiring previews prevent unbounded memory.
Use a plain same-origin page with vendored fiki JavaScript = decision:
  id: vlqzwmxj
  why: >
    Vendoring the pinned dependency avoids a CDN and build step. The page generates a non-extractable process-session key, signs every API fetch, renders untrusted text with textContent, and requires preview before present. Browser refresh requires service restart to pair again, an accepted demo limitation rather than persisted authority.

Configurable Bakobo appearance = decision:
  id: w22lujn5
  why: >
    Use the brand repository logo, fonts and color tokens to fit the surrounding demonstration rather than invent a new identity. Operator-supplied bounded branding JSON may override the displayed name, same-origin logo path and allowlisted color tokens. Serve this public appearance configuration at /branding.json; it carries no authority or holder data.

Explicit local service startup = decision:
  id: l2uiszpy
  why: >
    Require --lockbox and --witnessless so the demo cannot silently choose an identity store or claim witnessed operation. --create explicitly provisions a new store; --port chooses the loopback port; --branding reads bounded public appearance JSON. Obtain the passcode from HETI_WALLET_PASSCODE or a terminal prompt, never a browser or command argument. Preserve named upstream failure codes while suppressing private exception details from public responses and logs. Unknown failures report an internal error, not an invented retry promise.

Reachable holder OOBI through explicitly designated witnesses = decision:
  id: qkomzrc2
  why: >
    A verifier needs public KEL evidence before it can trust a holder grant, while the local control API must keep its signed-request boundary. Accept witness OOBIs only from explicit CLI configuration, require an explicit receipt threshold, resolve each witness through heti before minting, and return only the OOBIs heti derives from the witnessed facet. Keep --witnessless as the explicit laboratory mode and return an empty OOBI list there. Refuse a stored wallet facet whose witness posture differs from the declared startup posture; a later CLI flag must not silently change an identifier whose witness set was sealed at inception. This trades the simplicity of witnessless setup for a real external evidence source when the demo needs an OOBI.

Bind disclosure levels to published schema SAIDs and exact claim shapes = decision:
  id: bfc5hjtd
  why: >
    A level name by itself cannot authorize disclosure from an arbitrary credential: an unknown schema or an unexpected block can turn a promise of one claim into a full or misleading presentation. Pin explicit level-to-block policies to the published SEDI Core and Age schema SAIDs, check every expected block and required envelope before signing, and refuse schemas or layouts that do not match. The age policy locates ageOver21 by its typed block rather than a fixed aggregate index and reveals only that block; asOf and the other thresholds remain blinded. The Core photo policy leaves only facialImageProof visible among attribute claims. Both published schemas require edge and rule sections, so accept only their expected, bounded protocol metadata and do not describe those identifiers as anonymous. Keep the first slice's edge-free identity fixture under its own explicit demo schema policy so the browser's photo path remains executable until the published Core schema supports selective disclosure; its SAID never authorizes any other schema.

Published Core blocks cannot currently be selectively disclosed = tension:
  id: ivpjcuir
  why: >
    The desired facialImageProof-only policy conflicts with the current published sedi-core schema: each nested attribute claim allows only an expanded object, while heti compacts a nested SAID block to a string during issuance and disclosure. A real Core issuance against that schema fails validation before anchoring, so a photo-only grant cannot honestly be claimed valid. Until the schema permits a compact SAID arm for each concealable claim, refuse the published Core photo level with a named error while retaining its intended selector in the policy for review. Continue using the explicitly allowlisted edge-free demo identity schema for the exercised browser photo flow. Do not bypass schema validation to make a green test.

Pin the merged SEDI substrate and verify Core far evidence = decision:
  id: bihiuov3
  why: >
    Pin heti merge 4bbe6f05ef541f90f9e80dc8afcb522d68fdce19 because it ports the keripy IPEX grant change and implements I2I and NI2I far-edge verification. Prove the published SEDI Core against an issued stand-in Utah agent credential rather than an orphaned digest, and require the wallet's admission path to check that far evidence before claiming Core is held. The Core photo refusal is independent and remains until the published schema permits compact nested claims.

Core admission still lacks two upstream ports = tension:
  id: lfp64ito
  why: >
    The merged substrate verifies a supplied Utah agent far credential, but the published Core schema requires expanded nested claims while heti's issuer compacts them, so Core issuance refuses before anchoring. Independently, heti's IPEX admit API has no far argument or carried far evidence, so an I2I grant cannot become a held Core even if issuance is repaired. Keep a strict expected-failure wallet admission test and an executable I2I verification/refusal test; do not bypass schema validation or private IPEX storage to manufacture a passing admission. Ask the schema and heti owners to close both gaps before claiming the end-to-end path works.

Admit Core only through a bound and verified far chain = decision:
  id: vev5echm
  why: >
    When the upstream Core schema accepts compact nested claims and heti's IPEX grant binds each far credential and registry chain, update both published Core and Age SAIDs and admit Core through the public grant path with an issued Utah agent far node. A direct verify_acdc check alone cannot establish that the wallet actually held the credential, and an unbound side channel could pair a valid far node with the wrong signed grant. Keep the Core photo level refused until its disclosure policy and published schema are separately reviewed; issuance and admission do not by themselves authorize photo disclosure. If the wallet cannot retain far evidence for a later presentation, refuse that presentation instead of producing an unverifiable grant.
