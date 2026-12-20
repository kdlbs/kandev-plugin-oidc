import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "yaml";

const root = join(import.meta.dirname, "..");
const manifest = parse(readFileSync(join(root, "manifest.yaml"), "utf8"));
const readme = readFileSync(join(root, "README.md"), "utf8");
const license = readFileSync(join(root, "LICENSE"));
const makefile = readFileSync(join(root, "Makefile"), "utf8");

test("manifest declares the official typed binary adapter without legacy auth", () => {
  assert.equal(manifest.id, "kandev-plugin-oidc");
  assert.equal(manifest.api_version, 2);
  assert.equal(manifest.author, "kdlbs");
  assert.equal(manifest.repo_url, "https://github.com/kdlbs/kandev-plugin-oidc");
  assert.equal(manifest.capabilities?.auth, true);
  assert.equal(manifest.auth_contract, 2);
  assert.equal(manifest.webhooks, undefined);
  assert.equal(manifest.auth_providers, undefined);
  assert.equal(manifest.runtime?.type, "binary");
  assert.deepEqual(manifest.runtime?.executables, {
    "linux-amd64": "server/plugin-linux-amd64",
    "linux-arm64": "server/plugin-linux-arm64",
    "darwin-amd64": "server/plugin-darwin-amd64",
    "darwin-arm64": "server/plugin-darwin-arm64",
    "windows-amd64": "server/plugin-windows-amd64.exe",
  });
});

test("settings schema exposes scopes, explicit group source and coverage confirmation", () => {
  const schema = manifest.config_schema;
  const properties = schema.properties;
  assert.deepEqual(schema.required, ["issuer", "client_id", "client_secret", "group_source"]);
  assert.equal(properties.issuer.type, "string");
  assert.equal(properties.client_id.type, "string");
  assert.equal(properties.client_secret.type, "string");
  assert.equal(properties.client_secret.secret, true);
  assert.equal(properties.extra_scopes.type, "string");
  assert.equal(properties.extra_scopes.default, "");
  assert.equal(properties.group_source.type, "string");
  assert.deepEqual(properties.group_source.enum, ["id_token", "userinfo"]);
  assert.equal(properties.group_source.default, undefined);
  assert.equal(properties.group_coverage_confirmed.type, "boolean");
  assert.equal(properties.group_coverage_confirmed.default, false);
  assert.deepEqual(schema["x-kandev-settings"].order, [
    "issuer",
    "client_id",
    "client_secret",
    "extra_scopes",
    "group_source",
    "group_coverage_confirmed",
  ]);
});

test("license, attribution and setup guidance remain intact", () => {
  assert.equal(
    createHash("sha256").update(license).digest("hex"),
    "0d0caa55f91212b3944ce75243dc580dfe0b8f03c81c734903fc67ff28f56b99",
  );
  for (const credit of ["Clément Fiere", "Fclem", "SanderKnape", "kandev-plugin-template"]) {
    assert.ok(readme.includes(credit), `README must credit ${credit}`);
  }
  assert.ok(readme.includes("/api/v1/sso/<binding>/callback"));
  assert.ok(readme.includes("2414ef406edbf9efdad0f32394a96f1385e61e52"));
  assert.ok(readme.includes("1210d553e62977f38a6c7df9581153273931c180"));
  assert.ok(readme.includes("GOWORK=off"));
  assert.ok(readme.includes("Provider qualification results are"));
  assert.equal(
    readme.includes("/api/v1/auth/sso/callback/kandev-plugin-oidc/oidc"),
    false,
  );
  assert.ok(readme.includes(".build/validation/kandev-plugin-oidc-0.1.0-validation.tar.gz"));
});

test("development packaging is separate from production release controls", () => {
  assert.equal(makefile.match(/^ARCHIVE := (.+)$/m)?.[1], "$(BIN)-$(VERSION).tar.gz");
  assert.equal(
    makefile.match(/^DEV_ARCHIVE := (.+)$/m)?.[1],
    ".build/validation/$(BIN)-$(VERSION)-validation.tar.gz",
  );
  assert.ok(makefile.includes("validation-package-file:"));
  assert.ok(makefile.includes("package package-host: check-release-workspace check-tooling check-floor"));
  assert.ok(makefile.includes("check-release-workspace:"));
  assert.ok(makefile.includes("go env GOWORK"));
  assert.ok(makefile.includes("local Go module replacements"));
  assert.equal((makefile.match(/cp manifest\.yaml LICENSE "\$\$stage\/"/g) ?? []).length, 2);
  assert.match(makefile, /GOARCH="\$\$\{platform#\*-\}" GOWORK=off \\\n\s+go build -trimpath/);
  const devSection = makefile.slice(
    makefile.indexOf("verify-test-package:"),
    makefile.indexOf("package-file:"),
  );
  assert.ok(devSection.includes("$(DEV_ARCHIVE)"));
  assert.equal(devSection.includes("$(ARCHIVE)"), false);
});
