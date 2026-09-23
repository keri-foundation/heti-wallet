The JSON Schema files here are byte-for-byte copies from `bakobo/schema` branch
`sedi-m1` at `bd31cb4`, copied on 2026-09-23 from `sedi-age/sedi-age.schema.json` and
`sedi-core/sedi-core.schema.json`. They pin the published schema SAIDs for tests
without requiring the sibling checkout at test time. The source worktree was
`../schema/.worktrees/sedi-m1`.

`sedi-age.schema.json`: `EFxTYHyCerqMSJthl17hGxZhcRz1lEP5cWtRZ-hsZh85`.
`sedi-core.schema.json`: `ED7zRxzpuvv89c6jDwgyBNOoW06Ut0wm_8jJQRqKYv_5`.
`sedi-core.example.json` is the source branch's unchanged `sedi-core/example.json`;
it exercises policy layout only. Heti now verifies I2I edges with far evidence,
but the published Core schema rejects compact nested claims at issuance and
heti's IPEX admit path has no far-evidence argument.
`sedi-age.example.json` is the source branch's `sedi-age/example.json` at copy time; it still names the previous Age SAID because the source examples have not yet been refreshed after the inner schema ID removal. Tests use it only for aggregate layout refusals, while all real issuance uses the current vendored schema.
