# R82 — CLOSED: STABLE RUNTIME NEGATIVE

Candidate: a running Azure Pipelines container job could replace a hash-validated file under the writable `Work/_update` staging tree before `SelfUpdater` copied it into the host agent root.

Pinned supported product:

- Azure Pipelines Agent `v5.282.0`
- Source commit `2d408e314fdb7aed11ad36871d5c08b8c52c38b9`
- .NET SDK `10.0.404`; runtime `10.0.15`

Hosted runtime:

- Run `46576575845`
- Job `142400444665`
- Artifact `15452737131`
- Uploaded artifact SHA-256 `f61f9eed35dbf4dbfbf303ab557f7974859e4cf77c59c451aa50efc5fb5195ef`

Observed:

- Control: archive hash validation and update completed; the benign `externals/node24/bin/node` reached `externals.5.282.981`; no marker was created.
- Attack: the isolated Alpine container mounted only the host Work directory, observed `_update/externals/node24/bin/node`, and replaced it. The staged file SHA-256 matched the payload SHA-256.
- The destination `externals.5.282.982/node24/bin/node` nevertheless matched the benign archive file, not the payload. No host marker was created.

Conclusion: the container could mutate the staging tree, but it did not win the copy boundary. The pinned stable implementation copied the benign file before the observed replacement. The tested candidate is runtime-negative; no EoP occurred. No MSRC report, submission ZIP, or portal submission was created.
