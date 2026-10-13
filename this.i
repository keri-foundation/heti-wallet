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
    A level name by itself cannot authorize disclosure from an arbitrary credential: an unknown schema or an unexpected block can turn a promise of one claim into a full or misleading presentation. Pin explicit level-to-block policies to the published SEDI Core and Age schema SAIDs, check every expected block and required envelope before signing, and refuse schemas or layouts that do not match. The age policy locates ageOver21 by its typed block rather than a fixed aggregate index and reveals only that block; asOf and the other thresholds remain blinded. The Core photo policy leaves only facialImageProof visible among attribute claims when enabled. Both published schemas require edge and rule sections, so accept only their expected, bounded protocol metadata and do not describe those identifiers as anonymous. Keep the first slice's edge-free identity fixture under its own explicit demo schema policy so the browser's photo path remains executable while the published Core photo level awaits a separate policy decision; its SAID never authorizes any other schema.

Published Core blocks cannot currently be selectively disclosed = tension:
  id: ivpjcuir
  stage-status: done
  why: >
    The original published sedi-core schema required each nested claim to be an expanded object while heti compacted it to a SAID string, so issuance failed before anchoring. The revised Core schema permits both arms and resolves that structural conflict. Keep the Core photo level refused as separately instructed until its policy is reviewed; admission of a full Core is not authorization to reveal a photo. The edge-free demo identity schema still supports the browser photo flow under its own allowlist entry.

Pin the merged SEDI substrate and verify Core far evidence = decision:
  id: bihiuov3
  why: >
    Pin heti merge 4bbe6f05ef541f90f9e80dc8afcb522d68fdce19 because it ports the keripy IPEX grant change and implements I2I and NI2I far-edge verification, then advance to the signed far-evidence admission port once available. For the wallet-ballot brief (relaunched 2026-10-01), advance again to heti main 1b2c9b2cc9e6c09cd4f45ea8311cf250bd06e42d and then to 85fe5d2bf6dd62a4c52c62cc3c5f061f5413a0aa (heti#27, which the imbu clerk needs for its grant facts), and move the imbu clerk it presents to onto the same revision, so the wallet and its verifier run one substrate and one grant wire format; a verifier on a different heti than the holder would make any refusal ambiguous between policy and version skew. The keripy re-pin that follows Sam Smith's current main moves heti, and then both of these, together. heti since 4bbe6f05 adds registry-less direct issuance, whose held entries carry no registry chain, and refuses inconsistent grant evidence before signing. The wallet adapts to such API changes minimally and does not adopt direct issuance as a new disclosure path in this step. Prove the published SEDI Core against an issued stand-in Utah agent credential rather than an orphaned digest, and require the wallet's admission path to check that far evidence before claiming Core is held. The Core photo refusal is independent and remains until its disclosure policy is separately reviewed; a schema that accepts compact nested claims does not authorize photo presentation.

Core admission still lacks two upstream ports = tension:
  id: lfp64ito
  stage-status: done
  why: >
    At the merged substrate pin, the original Core schema rejected compact nested claims and IPEX had no far-evidence path, so direct I2I verification did not establish wallet admission. The revised schema and a grant that signs and carries the far credential and its registry chain resolve both gaps. Admit through the public IPEX ceremony and require a passing end-to-end test before claiming Core is held; do not bypass schema validation or private IPEX storage.

Admit Core only through a bound and verified far chain = decision:
  id: vev5echm
  why: >
    When the upstream Core schema accepts compact nested claims and heti's IPEX grant binds each far credential and registry chain, update both published Core and Age SAIDs and admit Core through the public grant path with an issued Utah agent far node. A direct verify_acdc check alone cannot establish that the wallet actually held the credential, and an unbound side channel could pair a valid far node with the wrong signed grant. Keep the Core photo level refused until its disclosure policy and published schema are separately reviewed; issuance and admission do not by themselves authorize photo disclosure. If the wallet cannot retain far evidence for a later presentation, refuse that presentation instead of producing an unverifiable grant.

Do not carry a full Core inside an Age disclosure = decision:
  id: mlizdvrv
  why: >
    An Age over-21 or compact grant promises to withhold birth date, photo, and every other claim outside its selected threshold. Forwarding a retained far Core as a fully expanded IPEX attachment would expose those claims even if the near Age ACDC is reduced correctly. Omit far evidence from Age regrants and accept the resulting E1E edge only as explicitly unwalked under heti's existing semantics; never describe that grant as proving the linked Core chain. Carry far evidence for Core compact regrants because I2I admission otherwise refuses, and test that the far agency credential contains no withheld Core attributes.

Limit Core compact far cargo to a flat agency proof = decision:
  id: 4lpinaiy
  why: >
    A Core compact grant must carry its I2I far credential in full, so an arbitrary far credential could expose personal claims despite concealing Core's own attribute section. For this demonstration, allow that regrant only when the verified far bundle is one edge-free credential with a flat agency string and no other claim fields; refuse richer far credentials by name before signing. This accepts a deliberately narrow Utah-agent proof while a published agency schema and broader far-disclosure policy are unavailable. Admission still accepts a valid richer chain; the restriction applies to what the wallet promises under its compact disclosure level.

Answer a verifier's signed request, checked before anything is disclosed = decision:
  id: 79df3rjz
  why: >
    The mail-in ballot act (sedi-summit plan MB) and the wallet act (M6) both start with a relying party's request, not a verifier AID typed by hand: imbu mints a JSON request naming its AID and OOBI, the URL answers go to, a schema and claim labels, a single-use nonce and an expiry, names it by SAID and signs the SAID (imbu docs/presentations.md). The wallet takes the request as pasted or scanned text, bounded to 4 KiB, and checks it in this order before disclosing anything: the shape and the SAID; that the verifier AID is one the operator trusts by explicit startup configuration (--trust-verifier AID=name), refused before any fetch otherwise; the expiry by the holder's clock; that the requested schema and labels are exactly one allowlisted level of a credential this wallet holds; and only then the verifier's signature over the SAID against its current key state, resolved from the OOBI the operator configured with it (--trust-verifier AID=name=OOBI, asked every time) or, when none is configured, refreshed from the source already in the lockbox. heti may corroborate through the verifier's own witnesses when that fetch fails. That does not make the key state fresher or staler than the configured OOBI would: a witness that withholds a later rotation is KERI's general recency threat, answered by the verifier's witness threshold and heti's corroboration across its witnesses, and an OOBI host can serve an old KEL just as well. What the configuration fixes is where the wallet looks first and that it never looks where a request points. The configured OOBI is refused at startup unless its path begins /oobi/<AID>/ with no dot segment and no percent-encoding. The OOBI the request names is never fetched: until the signature verifies the request is anybody's, and fetching an address it names would let a forged packet make the laptop reach any URL (Codex review). The expiry is checked again at preview and at delivery, since a request can expire while it waits. The page shows the verifier's configured name, its AID, the election and packet if any, exactly the values the preview's reduced credential carries, and the claims of any far credential that travels with it in full, such as Core's Utah agent credential. A preview answering a request signs a grant to the verifier whose message is exactly {"request":SAID,"nonce":nonce}, which is what binds the presentation to that request. Rejected trusting any valid signature: a forged packet signed by the forger's own AID would verify perfectly, so the trust decision has to be the operator's list. Rejected letting a request name arbitrary labels: a request is untrusted input until verified, and even a trusted verifier asks only within a level this wallet already allows. Tradeoff: the operator has to know the verifiers before the demo, which for a county clerk is a fact the demo can state.

Add a voter-roll disclosure level for SEDI Core = decision:
  id: 89dqyj0h
  why: >
    Matching a mail-in ballot packet to the voter roll needs the voter's given name, family name and birth date, and nothing else (plan MB). Core gains a voter-roll level revealing exactly those three claim blocks and concealing middle name, photo, legal presence status and both dates. It carries the same flat agency far credential the compact level does (@4lpinaiy), and it is the only Core level beside compact; the photo level stays refused.

Deliver the answer from the holder service, never from the page = decision:
  id: 85ywqfgf
  why: >
    The page is same-origin with the holder service and sends no CORS, so it cannot post to a verifier, and should not: the request's signed URL is where the frozen grant goes, with the holder's own witness OOBI, and the holder service posts it, bounds the answer to 1 MiB and 30 seconds, and reads it as untrusted JSON. A witnessless holder has no OOBI a verifier could resolve, so it refuses to deliver by name. Rejected returning the grant for the page to deliver: it would need CORS on every verifier and would put the answer's receipt in the page before the holder service had checked it.

Keep the clerk's receipt and seal the exchange in the holder's KEL = decision:
  id: 0kjzhg54
  why: >
    When the answer carries a sedi-ballot-receipt grant, the wallet admits it through heti, which verifies the clerk's signature and registry evidence, and then keeps it only if its issuer is the request's verifier, its schema is the pinned sedi-ballot-receipt SAID, its issuee is this holder, and its request, exchange, election and packet are this request's and this grant's; otherwise it forgets the credential and refuses by name. The exchange SAID it compares is computed from the grant bytes the wallet itself signed, never read from the verifier's answer. It anchors a digest seal of that grant SAID in the holder's KEL, so the holder's witnesses timestamp the presentation independently of the clerk's clock (plan MB); since @43nxfelu the seal is anchored before the grant is delivered, because it is also the record that the copy is spent. heti's anchor may only settle an earlier event short of its receipts and return without writing the new seal, so the wallet reads its KEL back, anchors once more if the seal is absent, and otherwise reports a retryable refusal rather than claiming a seal.

Read QR codes in the page with BarcodeDetector, a vendored jsQR fallback, upload and paste = decision:
  id: 7d02ufq3
  why: >
    The voter holds the printed packet up to the laptop's camera. BarcodeDetector is used where the browser has it, which Chromium on Linux does not, so jsQR 1.4.0 (Apache-2.0) is vendored unmodified with its provenance, as fiki is, and decodes camera frames and uploaded images in the page. The camera is reached with getUserMedia, which loopback permits as a secure context; image upload is decoded with createImageBitmap and a canvas, and pasting the text is the last fallback. Whatever is decoded is untrusted text that the holder service bounds and verifies before anything is shown as the verifier's. Rejected decoding in the holder service: it would need an image library there and would carry camera frames across the boundary for no gain. The headless harness feeds the QR as an uploaded image; the webcam path is for the live presenter.

Follow Sam Smith's Core and Age at keripy 9a8b7aa7 = decision:
  id: ir7w5etd
  why: >
    Daniel decided on 2026-10-01 to re-pin the Summit to Sam Smith's current keripy main; bakobo/schema now carries his Core and Age byte for byte (schema this.i @3x2jtfxc), heti pins sedi-substrate-v2 and holds those schemas' edges to schema identity (heti this.i @3njsju7c, @2zf2zue9), and imbu issues every Core under his. The wallet's disclosure policies are keyed by schema SAID, so they move with it. Core (EAyyREL1r5OL8Z9HGl47df26rn_JRLsC7PVDBH5RtwLs) gains a nameSuffix claim block and a primary boolean, which is structure about which copy this is rather than a claim, so it joins Core's envelope beside i and rd and must be a boolean. Like them it is a plain field of the attribute section, so it travels with any expanded Core disclosure and cannot be withheld on its own (Codex on bakobo/heti-wallet#3); on a shareable copy it is false for every holder and identifies no one. A Core whose primary is true is the management copy issued to the SMAID, which only the State should ever see, so the wallet refuses to disclose one at any level rather than reveal that AID's copy, and refuses a Core that carries no primary at all, since it cannot then establish that the copy is shareable. Because primary does travel, the approval page lists it among what is disclosed, so the page never shows less than leaves (Codex on bakobo/heti-wallet#3); the photo, voter-roll and compact levels are unchanged. Age (EH-ZOEzzWm5hw351zL3IBJiEMDnJiKrv17lQp2JFj8Sb) is Sam's aggregate of issuedDate and expirationDate strings and boolean blocks over13, over14, over15, over16, over18, over21, over40, over62, over65, over67 and over70, edged to Core by coreIdentity with the operators E1E and NI2I; the over-21 level reveals over21. The wallet still requires every one of those blocks, so it discloses only an Age whose shape it fully knows, and still requires the identity edge to name Core. Rejected keeping the old SAIDs beside the new: the State no longer issues them.

Follow Sam Smith's Core at keripy 80f77b73, the frozen pin = decision:
  id: ekpb66e2
  why: >
    Daniel approved (2026-10-02) a second re-pin, to WebOfTrust/keripy main 80f77b73, the pin the Summit freezes at on 2026-10-16. Sam's Core there gains only an optional guardians edge group, so CORE_SCHEMA moves to ECxPtf9IpBUT1pRZK4eaLA8O2jlc1oXYioYjcHo09eUC and every disclosure level is unchanged. The wallet's Core policy still requires the edge section to be exactly the utahAgent edge, so a ward's Core, which carries the group, is refused for disclosure rather than disclosed with its guardianship links the levels never listed; a ward's wallet would need its own policy, which no act asks for.

Follow Sam Smith's Core and Age at keripy 927c0cb8, the last planned re-pin = decision:
  nid: 2j2nu8sd
  why: >
    Daniel approved (2026-10-13) a third re-pin, to WebOfTrust/keripy main 927c0cb8, the last re-pin planned before the Summit's 2026-10-16 freeze; a late upstream change reopens it only by Daniel's decision. CORE_SCHEMA moves to EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY- and AGE_SCHEMA to EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV; their attribute sections are unchanged, so every disclosure level is too. Sam's Core vectors now put DI2I on the utahAgent edge, and the demo issues its Cores that way, so the Core policy accepts DI2I as well as I2I: both say the Core's issuer is the agent credential's issuee, DI2I also admitting its delegate, and heti, which resolves delegators, has already verified whichever one the Core carries before the wallet admits it. Any other operator is still refused for disclosure. Sam's Age gains an optional utahAgent edge and his own Age vector names DI1I among coreIdentity's operators; the demo's Ages carry neither, so the Age policy is unchanged and still discloses only an Age whose edge section is coreIdentity alone under E1E and NI2I. Sam's own Guardian replaces Bakobo's guardian 3.0.0, but the wallet has no guardianship policy, and a ward's Core is still refused for disclosure because the Core policy names only utahAgent (@ekpb66e2).

Present each answer from a holder copy never presented before = decision:
  id: 43nxfelu
  why: >
    The State issues SEDI copies in bulk, each to its own holder AID and in its own registry, so that two presentations share nothing a verifier could join on. The wallet held one holder AID, so every copy it received and every answer it gave named that AID, and a verifier that saw two answers could link them by it and by the Core copy they rested on (sedi-summit tick 6xuk: the clerk of Act 4c is also Act 5's verifier, and linked Guy's voter-roll answer to his over-21 answer). The wallet now holds copies: POST /copies mints holder AIDs with the primary holder's witness posture, each with its own presentation registry, for the State to issue copies to; a grant is admitted by the facet it is addressed to; each credential is listed with the holder AID that holds it. Every answer to a signed request spends its holder copy, and the copy's own KEL is the record: the wallet anchors the digest seal of the exchange before the grant leaves (a delivery that fails may still have reached the verifier), so a copy is used exactly when its KEL holds an interaction event anchoring a digest-only seal, the shape the wallet anchors for nothing else (a registry inception anchors an event seal; heti's direct issuance also anchors a digest seal, and the wallet never issues directly, so a copy that someday did would read as spent, which fails closed). Counting interactions against registries was rejected: heti records a registry before anchoring it, so an interrupted inception would make a spent copy look unspent (Codex on #4). That record lives in the lockbox and at the copy's witnesses, so no side file can be lost, rolled back by a crash or read through another path to the same lockbox (Codex on bakobo/heti-wallet#4, which found all three in a first design that kept a JSON file beside the lockbox). A used copy is never offered for a request again, and a request's preview must use a credential of the schema the request names, so an unspent credential of another schema cannot answer it under a level name the two happen to share (Copilot on #4). The plain preview-and-present path, which hands bytes to the operator to carry to a verifier it names by hand, stays the operator's manual tool and is neither restricted nor recorded; the page's request flow is what the holder uses. Chose per answer over per relying party: the same verifier asking twice is exactly the linkage the Summit's clerk showed, and per relying party would have let it; copies are cheap to obtain. The cost is that copies run out, and then the wallet refuses by name rather than reuse one: getting more copies is a State ceremony the holder can repeat.
Admit an operator controller named by AID at startup, beside the page = decision:
  nid: 5wy9hskl
  why: >
    The summit's live mode (sedi-summit this.i @3h5pdvt9) has the presenter pair the real page, scan and approve, while the harness does the setup the audience should not watch: minting holder copies, admitting the State's grants, and showing that a forged and an expired request are refused. Pairing binds exactly one controller for the process lifetime (@zo63aclz), so the harness and the page cannot both pair, and the page's key is non-extractable, so the harness cannot act through it. `--operator AID` names one more bare Ed25519 controller whose signatures the service accepts from startup, with no pairing code. It grants nothing the operator does not already have: whoever starts the service holds the lockbox passcode. The one-use code still pairs exactly one page, and a second pairing is still refused. Every request is verified as before, against the paired controller or the operator by the signer's own AID, which RFC 9421 verification proves; any other signer is refused. Without the flag nothing changes.
Accept a named *.localhost authority beside the loopback ones = decision:
  nid: 3pyv09gt
  why: >
    The Host allowlist (@zo63aclz) admits only 127.0.0.1:<port> and localhost:<port>, which stops DNS rebinding. A presenter on another machine reaches this box through a local Host-routing hub (Daniel's `preview`, which forwards http://<name>.localhost:8800/ unchanged, Host header included), so the page's authority, its Origin and the @authority it signs are <name>.localhost:8800, which the service refused. `--allow-host NAME.localhost:PORT` adds such authorities, and only those: a name under .localhost resolves to loopback in every browser and by RFC 6761, so a rebinding attacker cannot point one at this service, which is the property the allowlist exists for. A browser also treats *.localhost as a secure context, which getUserMedia needs for the webcam scan. Without the flag nothing changes.
