# Kandev OpenID Connect adapter

The official `kandev-plugin-oidc` adapter implements Kandev's private
`StartAuthV2` and `FinishAuthV2` protocol with `auth_contract: 2`. It has no UI,
browser route, generic webhook or legacy auth-provider declaration. The host
owns the callback URL, account admission, group-to-role rules, session issuance
and activation. The adapter refuses requests without matching v2 binding
metadata and returns only verified issuer-bound identity facts.

## Settings

Configure these fields in Kandev's generated plugin settings form:

| Field | Meaning |
| --- | --- |
| `issuer` | Exact HTTPS issuer from the provider discovery document; must match the host binding. |
| `client_id` | Confidential client ID; must match the host binding. |
| `client_secret` | Write-only secret resolved at runtime through `Host.GetConfig`; the host stores it in its vault. |
| `extra_scopes` | Optional space-separated additional scopes. `openid profile email` are always requested. |
| `group_source` | Required explicit claim source: `id_token` or same-subject `userinfo`. There is no default. |
| `group_coverage_confirmed` | Required operator confirmation that the selected source covers every group used by the binding's rules, including an empty set. Defaults to false. |

The settings schema rejects missing required fields, wrong types and invalid
enum values. A draft save never activates SSO. The host's binding approval pins
the live configuration and advances the binding revision when approved settings
or policy group sets change.

### Scopes

`extra_scopes` accepts ASCII-space separators, at most 2 KiB total and at most
16 raw tokens of 1 to 128 bytes each before deduplication. Each token must use
RFC 6749 NQCHAR bytes (hex 21, 23-5B or 5D-7E) and must not be `offline_access`.
Invalid syntax returns `unavailable` before discovery or provider calls.
Distinct extras are appended to `openid profile email` in input order; base
scopes appear once. Unsolicited refresh tokens are discarded and never stored,
logged or returned.

### Group completeness

A result is `Complete` only when coverage is confirmed and the selected claim
source contains a present inline array of valid group IDs. An authoritative
empty array returns a present `Complete` envelope with zero values. Missing,
null or malformed values, wrong element types, `hasgroups: true`, a group
reference in `_claim_names`, `@odata.nextLink`, malformed completeness metadata,
provider overage/pagination or an unapproved destination return a typed failure
and issue no grants. Claim-source and continuation links are never followed.

Group IDs are exact strings: no trimming, case folding or coercion. Exact
duplicates are removed after checking the raw group count and byte lengths.
The SDK limits of 256 raw groups, 256 UTF-8 bytes per group ID and 128 KiB per
encoded response reject overflow without truncation. The selected source never
switches or merges with the other source.

### Identity and UserInfo

The verified ID token supplies the subject. UserInfo is fetched only when the
selected group source is `userinfo` or both ID-token email fields are absent.
A partial token pair (`email` without `email_verified` or the reverse) or an
unverified token pair fails before any UserInfo request. UserInfo must have the
same subject as the verified ID token.

A verified email and its verification flag are taken together from one source.
If both the ID token and UserInfo supply verified pairs, local-part bytes must
match exactly and domains compare ASCII case-insensitively. The ID-token email
is preferred when both match. The token display name is preferred, otherwise
the name from UserInfo already fetched is used.

## Provider setup and qualification

Configure the OIDC provider as a confidential client with an authorization-code
flow and query response mode. Register the exact callback shown in Kandev's
settings for the binding:

```text
https://<canonical-kandev-origin>/api/v1/sso/<binding>/callback
```

The adapter uses the host-provided redirect URI, state, nonce and group claim.
It performs bounded HTTPS discovery, PKCE S256, issuer-signature verification
with key rotation, and checks issuer, audience, authorized party, time claims
and the host nonce. Discovery endpoints must remain HTTPS on the pinned issuer
origin; redirects to other destinations are not followed. Provider connections
are direct (HTTP proxies are not used), and resolved destinations must be
public unicast addresses outside loopback, private, link-local, multicast and
reserved ranges. Provider requests use bounded timeouts and response sizes.

Provider qualification requires recorded evidence on a matched candidate with
dedicated test apps and synthetic users. **Provider qualification results are
pending; fixture tests are not provider evidence.**

- **Okta:** request the configured group claim eligibility (for example the
  `groups` scope) and verify the claim in the selected code-flow source for the
  configured authorization server. Record exact group values, a known-empty
  result, changed groups and a controlled missing-claim recovery case. Include
  the applicable group filter and limit proof for every configured rule group.
- **Authentik:** use an explicit groups scope mapping with documented group IDs
  and a trusted verified-email mapping; prove that verification is effective and
  include an authoritative empty case.

Record the provider and issuer type, claim source, granted scopes, tester,
host/provider versions, archive SHA-256, date and redacted pass/fail results.
Do not record tokens, authorization codes, secrets, callback queries or private
claims. A missing or uncertain provider result keeps that provider pending.

## Development

Use Go 1.26 and Node 24. The adapter and tests reuse the imported Go OIDC/OAuth
libraries, bounded in-memory attempt store and disposable HTTPS IdP fixture.

### Verified public SDK and compatibility

The adapter builds with the published Go module
`github.com/kdlbs/kandev/pluginsdk v0.10.0` and `GOWORK=off` without a
workspace or local module replacement. The immutable `pluginsdk/v0.10.0`
Stable release maps its `pluginsdk/sdk-release.json` record to host release
`0.110.0` and declares `min_kandev_version` `0.110.0`. The record SHA-256 is
`f675a9e47d8cdb6797bbe226b06416e4119d1cd8aaeaf5ab498a6f09d259701d`
from source commit `a7cdfb9b4da941f5ae7008bbde3943a733da85f0`; its signed tag
and detached `plugin-sdk-0.10.0.receipt.json` verify with the Kandev release
key fingerprint `FFB03BCD68F5BCBBD2D1767A84EAB9CE3B8EF52F`.

Verify the public module and dependency integrity before packaging:

```bash
GOWORK=off go list -m -f '{{.Version}} {{.Dir}}' github.com/kdlbs/kandev/pluginsdk
GOWORK=off go mod verify
GOWORK=off go mod tidy -diff
```

The manifest declares `min_kandev_version: "0.110.0"` from that verified SDK
release. Never commit a workspace, a local module replacement or a placeholder
SDK version. Production staging still requires the release-team signed floor
record to match the manifest minimum; published SDK metadata does not bypass
that gate. Host production changes remain outside this repository.

### Focused checks

```bash
GOWORK=off go mod tidy -diff
make check-format vet build
GOWORK=off go test -trimpath -count=1 ./server
node --test scripts/*.test.mjs
```

The protocol result gate parses Go JSONL and requires one passing
`TestOIDCExchange` root plus every named case and parent, with no failures,
skips, duplicate events or malformed lines. It validates Go event actions and
the optional `Test` field shape before counting package success, rejects
unknown actions and malformed test values, and keeps raw output and private
values out of the sanitized report:

```bash
package="$(GOWORK=off go list -f '{{.ImportPath}}' ./server)"
GOWORK=off go test -trimpath -count=1 -json -run '^TestOIDCExchange$' ./server > protocol.jsonl
node scripts/verify-oidc-results.mjs --package "$package" --jsonl protocol.jsonl --report protocol.json
GOWORK=off go test -trimpath -count=1 -json -run '^$' ./server > no-match.jsonl
node scripts/verify-oidc-results.mjs --package "$package" --jsonl no-match.jsonl --report no-match.json
```

The zero-match run must exit nonzero and write `ok: false` with `missing_root`.
Keep raw Go JSONL in runner-private storage; retain only the sanitized reports
with names, counts and source identities.

### Validation-only package check

`make verify-test-package KANDEV_TOOLING=/path/to/kandev/apps/backend` builds
every declared platform with `GOWORK=off` against the verified public SDK and
pinned tooling checkout, generates internal checksums, checks the package
inventory and runs the Kandev package verifier.
The archive includes the retained MIT `LICENSE` notice, and `verify-package.sh`
checks its pinned digest with the exact file inventory and internal checksums.
Hosted validation compares the archive's `LICENSE` digest with the source and
binds it into the sanitized evidence manifest.
It writes the separate development artifact
`.build/validation/kandev-plugin-oidc-0.1.0-validation.tar.gz` (available from
`make -s validation-package-file`), never the signed `$(ARCHIVE)` path. It does
not require or create a release floor, stamp a production minimum, publish or
stage an artifact. Keep this validation-only route and its bytes separate from
production evidence; do not present a development validation archive as a
distributable or released package.

### Local verification of production packaging

Run `npm ci --ignore-scripts`, `make check-format vet test build`, and
`make verify-package-host` with the exact tooling pin and verified signed floor.
Tests use disposable TLS IdPs and signing keys. No Kandev checkout is required
to build the adapter or run its protocol tests.

Production packaging (`package`, `package-host`, `verify-package`,
`verify-package-host`) fails closed if a Go workspace is active, if a
repository `go.work` is present or if `go.mod` declares a local replacement.
It builds plugin binaries with `GOWORK=off` against the verified public Go SDK
in `go.mod`, uses the exact tooling checkout pinned independently in
`.kandev-tooling-ref` (`2414ef406edbf9efdad0f32394a96f1385e61e52`), and
verifies the signed floor before writing the signed archive path. No Go
workspace is accepted for packaging or release evidence.

Packaging requires a Kandev source checkout with `apps/backend` and `pluginsdk`
at the exact `.kandev-tooling-ref` commit. It also requires the independently
approved floor record. Both release and validation archives include the
retained `LICENSE` notice, and `verify-package.sh` verifies its pinned digest
alongside the manifest, executable paths and internal checksums. Go builds use
`-trimpath -ldflags='-s -w'` so the five declared platform binaries stay within
the existing promotion size cap without dropping any platform. `make verify-package-host KANDEV_TOOLING=/path/to/apps/backend`
verifies the host platform; `make verify-package` verifies all declared
platforms. Neither command publishes or stages artifacts.

## Candidate staging

The manifest declares `min_kandev_version: "0.110.0"` from the verified public
`pluginsdk/v0.10.0` Stable floor. Candidate staging still requires the release
team's signed floor record whose `firstStableVersion` matches that minimum; do
not change `min_kandev_version` without the matching approved floor record.

The protected private staging repository calls `.github/workflows/candidate.yml`
at an approved workflow SHA and supplies the exact source SHA in
`source_commit`. Set `SSO_STAGING_REPOSITORY` at repository scope. In the
protected `oidc-candidate` environment, independently provision the HTTPS record
and signature URLs (`SSO_FLOOR_RECORD_URL`, `SSO_FLOOR_SIGNATURE_URL`), Ed25519
public key (`SSO_FLOOR_KEY_PEM`), currently approved record ID (`SSO_FLOOR_ID`)
and SHA-256 (`SSO_FLOOR_SHA256`). The JSON record has `schema: 1`, `id`, and
`firstStableVersion`; the detached signature is over its exact bytes. For local
packaging, use `SSO_FLOOR_RECORD`, `SSO_FLOOR_SIGNATURE`, and `SSO_FLOOR_KEY` to
point to local copies along with the pinned ID and digest.

The candidate job verifiably reads back the staged archive by artifact ID and
issues a receipt binding its raw digest to the source and approved floor. There
is no release, tag, or registry publishing workflow here.

`scripts/promote-release.mjs` is the release-authority client for tag and
manual roles. It submits the already staged archive and signed approval to the
protected authority; it has no direct GitHub release permission. Do not wire it
into a production trigger until the release-authority cutover and provider
rehearsal have passed.

## Attribution and license

The adapter and its original tests were contributed by Clément Fiere
([@Fclem](https://github.com/Fclem)) in the closed, unmerged
[adapter PR](https://github.com/Fclem/kandev-plugin-oidc/pull/1), with commits
`e43fdb9f1c6cb8f8487211efdd983e57168da84e`,
`fc539a40dde9386ed6ea0f0105a4ace483be978c` and
`155bcd3e0d5e898e328c1c4e3c11d051410b0d90`, layered on the MIT
[kandev-plugin-template](https://github.com/kdlbs/kandev-plugin-template/commit/972ead935dd97b2150844eea28a83cd0e19f7ae0).
The original commit objects and authorship are preserved. Credit
[@SanderKnape](https://github.com/SanderKnape) for the Okta and group
completeness findings. Contributor provider test results will be recorded only
after verified evidence is available.

This repository retains the MIT `LICENSE` notice from the template. Keep the
license and notices with distributed copies and credit the contributors in
changes to the adapter or its tests.
