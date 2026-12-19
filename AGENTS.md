# Official OIDC plugin

This standalone repository owns `kandev-plugin-oidc`. Keep host policy and lifecycle code in Kandev. Use the published Go SDK for distributable packages. During standalone development only, an external `go.work` workspace may pin a reviewed Kandev pluginsdk source revision through `GOWORK`; never commit that workspace, a repo-local replace or a placeholder SDK version. This adapter does not ship a UI or a generic webhook.

Use Go 1.26 and Node 24. Run `npm ci`, `make check-format vet test build`, and `make verify-package-host` with the exact tooling pin and verified signed floor. See the README for the staging and trust boundaries. Test with disposable HTTPS IdPs and signing keys.

Candidate CI stages only in the independently trusted private repository. Do not publish, tag, change registry entries, or fabricate a release floor.
