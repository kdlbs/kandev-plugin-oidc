# Official OIDC plugin

This standalone repository owns `kandev-plugin-oidc`. Keep host policy and lifecycle code in Kandev. Build with the published Go SDK and `GOWORK=off` without a workspace or local module replacement. Never commit a workspace or a placeholder SDK version; packaging tooling is pinned independently in `.kandev-tooling-ref`. This adapter does not ship a UI or a generic webhook.

Use Go 1.26 and Node 24. Run `npm ci`, `make check-format vet test build`, and `make verify-package-host` with the exact tooling pin and verified signed floor. See the README for the staging and trust boundaries. Test with disposable HTTPS IdPs and signing keys.

Candidate CI stages only in the independently trusted private repository. Do not publish, tag, change registry entries, or fabricate a release floor.
