# Air-gapped deployment

The site has no route to the internet. Everything it needs crosses the gap once, as one
checksummed (optionally cosign-signed) directory built on a connected machine.

## 1. Build the bundle (connected side)

Needs: the repository at the release tag, Go toolchain from `make tools`, `skopeo` (images),
`trivy` (DB mirror), `cosign` (optional signature).

```sh
export SURYA_IMAGES="registry.example/surya/surya@sha256:... \
  registry.example/surya/surya-gw@sha256:... registry.example/surya/surya-agentgw@sha256:..."
export COSIGN_KEY=...            # optional; a KMS or file reference, never the key itself
make airgap-bundle OUT=/media/transfer/surya-<version>
```

`deploy/airgap/bundle.sh` writes `bin/` (static binaries, amd64 + arm64), `images/` (OCI
archives by digest: every third-party image in the compose file, listed by
`deploy/airgap/third-party-images.sh`, plus `SURYA_IMAGES`), `chart/`, `compose/`,
`src/` (source with vendored Go modules; the console build is committed in `web/dist`),
`vulndb/` (Go vulnerability DB and Trivy DB), `sbom/`, `MANIFEST`, `SHA256SUMS` and, with
`COSIGN_KEY`, `SHA256SUMS.sig`. It refuses to overwrite an existing directory.

`BUNDLE_FLAGS="--no-images --no-vulndb"` builds a partial bundle (for example on a machine
without skopeo). The parts left out are recorded in `MANIFEST` as `missing:`; such a bundle
is for testing only and is refused by default in step 2.

## 2. Verify (both sides)

```sh
deploy/airgap/verify.sh /media/transfer/surya-<version> --cosign-pub surya-release.pub
```

It fails on a bad signature, any checksum mismatch, any file not listed in `SHA256SUMS`, or a
bundle that `MANIFEST` marks incomplete (unless `--allow-missing`). Run it before the media
leaves and again inside the site; record the SHA-256 of `SHA256SUMS` in the change ticket.

## 3. Load images (site side)

`images/index.txt` lists every original reference; each archive is `images/<name>_<tag>.oci.tar`.

```sh
for a in images/*.oci.tar; do
  n=$(basename "$a" .oci.tar)
  skopeo copy --all --preserve-digests oci-archive:"$a" docker://registry.site.internal/surya/"$n"
done
```

Keep the digests: compose and the chart reference images by digest, so a re-tagged image
cannot slip in. Point `SURYA_REGISTRY` (compose) or `image.registry` (Helm) at the site
registry.

## 4. Install

Follow [install.md](install.md) with the bundle's `compose/` or `chart/`. Air-gap specifics:

- Models: only the local `openai_compatible` entries (Ollama) in `gateway.yaml`; copy model
  weights into the `models` volume by hand. The gateway schema accepts plain `http` only for
  `localhost` and `*.svc` names, so a remote model endpoint needs TLS.
- Telemetry: leave the `otel` section out (no collector) or point it at a site collector.
- Trust store: mount the site CA bundle (`SURYA_CA_BUNDLE`), used for the IdP and NATS.

## 5. Scan offline

```sh
mkdir -p /opt/govulndb && unzip -q vulndb/govulndb.zip -d /opt/govulndb
make sec-vuln GOVULNDB=file:///opt/govulndb       # govulncheck against the mirrored DB
trivy fs --skip-db-update --cache-dir vulndb/trivy --scanners vuln .
```

`src/surya-src-vendored.tar.gz` rebuilds every binary offline with `go build -mod=vendor`. `make verify-all` needs the
pinned tools in `.bin/` (copy them with the bundle) and PostgreSQL server binaries.

## 6. Updating the site

Every update is a new bundle and a new pass through steps 2–5, then [upgrade.md](upgrade.md).
Never patch files inside a verified bundle; `verify.sh` would rightly refuse it.
