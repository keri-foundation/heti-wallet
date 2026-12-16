[![CI](https://github.com/keri-foundation/heti-wallet/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/heti-wallet/actions/workflows/ci.yml)
[![CodeQL](https://github.com/keri-foundation/heti-wallet/actions/workflows/codeql.yml/badge.svg)](https://github.com/keri-foundation/heti-wallet/actions/workflows/codeql.yml)

# heti-wallet

A local browser wallet for the SEDI Summit demonstration. A Python holder service owns one heti lockbox and binds only to `127.0.0.1`; holder signing keys stay there. The same-origin browser pairs once using a terminal code and signs API requests with a non-extractable session key.

> **Demoware.** heti-wallet was written as a demonstration for the November 2026 SEDI Summit, and is published under Apache-2.0. It shows a holder wallet over [heti](https://github.com/keri-foundation/heti) working end to end. It is not a product: it has not been hardened to hold real keys or real credentials, nobody is committed to maintaining it, and its interfaces may change or go away. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

Install [uv](https://docs.astral.sh/uv/getting-started/installation/). From a fresh clone:

```sh
uv sync --frozen
uv run playwright install --with-deps chromium
uv run pytest
```

Python 3.14 is required. Tests enforce 100% Python branch coverage and exercise five independent browser starts.

Create a new demo lockbox in an existing parent directory:

```sh
uv run heti-wallet --lockbox ./demo-wallet --create --witnessless
```

The terminal prompts for the lockbox passcode. For automation, provide `HETI_WALLET_PASSCODE` through your environment's secret mechanism. On later starts omit `--create`. Keep the passcode: it protects the holder's keys. `--witnessless` explicitly selects the local-only evidence policy; its identity response has an empty `oobis` array. The lockbox remains exclusively held until shutdown.

To give a separate verifier a reachable holder OOBI, start with one or more existing witness OOBIs and an explicit receipt threshold:

```sh
uv run heti-wallet --lockbox ./demo-wallet --create \
  --witness 'http://witness.example/oobi/<witness-aid>/controller' --toad 1
```

Repeat `--witness` to designate more witnesses; `--toad` must be between 1 and the number of witnesses. The CLI resolves each witness before minting, waits for the threshold of receipts, and returns heti's witness OOBIs. The verifier must be able to reach the witness URL. A stored holder cannot be restarted with a different witness set or threshold; use the same configuration on later starts. The signed local API remains on loopback.

Open the printed local URL and enter the one-time pairing code. The code authorizes one browser controller for this service process. After refreshing or closing that page, restart the service to pair again. Use `--port 8433` to choose a different local port.

The page supports holder creation, presentation registries, receiving and admitting or spurning grants, inspecting held credentials, fresh rechecks, and disclosure preview followed by presentation. A preview fixes the recipient and exact grant bytes; presenting consumes that preview. Disclosure is allowed only for explicitly listed schema SAIDs. The published SEDI Age schema supports compact and over-21 levels: over-21 reveals only `ageOver21` among its age claims, while the issuee and required edge metadata remain visible. Its current fixture does not supply the far Core credential, so admission does not establish a linked Core chain. A separate end-to-end test issues a published SEDI Core with a real Utah agent I2I edge, admits it from a grant carrying the far credential, and presents a compact grant to an isolated verifier. The Core compact grant conveys its far agency credential in full, including the `agency` string; this demo policy requires the far attribute section to contain only issuee and agency. An Age preview omits retained far Core evidence to avoid disclosing withheld Core claims; its E1E edge remains unwalked in the resulting grant. The Core photo level remains refused pending a separate policy decision; the browser's photo flow uses an explicitly listed edge-free demo identity schema. Verified Core far evidence is kept for this wallet process; after restart, Core recheck and compact preview refuse until the grant is admitted again. Presentation returns grant bytes for delivery; this slice has no courier or imbu verifier integration.

To answer a verifier's signed requests, such as a county clerk's mail-in ballot packet, name each verifier this wallet trusts at startup, with the OOBI its key state is resolved from: `--trust-verifier 'EAbc…=Salt Lake County Clerk=http://witness.example/oobi/EAbc…/witness/B…'` (repeatable; the OOBI may be omitted when the lockbox already knows the verifier). The page then reads a request from the camera, an uploaded QR image or pasted text, shows the verifier and exactly what will be disclosed, and on approval the service delivers the presentation, keeps any receipt and seals the exchange in the holder's KEL. The answering holder needs witnesses, since the verifier resolves its OOBI. See the [API guide](docs/api.md).

Branding defaults follow Bakobo's brand artifacts and are configurable with `--branding path/to/brand.json`. The optional JSON object accepts `name`, a local `/static/` `logo` path, and `colors`; configuration is bounded to 4 KiB and validated before serving. Color values use six-digit hex notation. For example, `{"name":"Demo wallet","colors":{"primary":"#ef8b57"}}` changes the title and primary color. Supported color tokens are `bg`, `surface`, `text`, `on-surface`, `muted`, `primary`, `on-primary`, `accent`, `strong`, and `border`. No CDN or frontend build is needed.

The [API guide](docs/api.md) describes routes, authentication, disclosure metadata, and evidence freshness limits.

Design decisions live in [this.i](this.i). Upstream limitations and next-slice requests are recorded in [heti requests](docs/heti-requests.md) and [schema requests](docs/schema-requests.md). Agents must not push; the orchestrator publishes reviewed commits.
