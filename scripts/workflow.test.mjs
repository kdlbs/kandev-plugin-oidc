import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "yaml";

const root = join(import.meta.dirname, "..");
const raw = readFileSync(join(root, ".github/workflows/ci.yml"), "utf8");
const workflow = parse(raw, { maxAliasCount: 0 });
const steps = workflow.jobs.verify.steps;

test("development workflow is read-only pull_request validation with pinned actions", () => {
  assert.equal(workflow.name, "Development verification");
  assert.equal(workflow.on, "pull_request");
  assert.deepEqual(workflow.permissions, { contents: "read" });
  assert.equal(workflow.jobs.verify.environment, undefined);
  assert.equal(workflow.jobs.verify.if, undefined);
  assert.equal(workflow.jobs.verify["timeout-minutes"], 30);
  assert.equal(workflow.jobs.verify["runs-on"], "ubuntu-latest");
  assert.equal(workflow.env.GOWORK, "off");
  assert.equal(workflow.env.OIDC_TOOLING_REF, "2414ef406edbf9efdad0f32394a96f1385e61e52");
  assert.equal(workflow.env.OIDC_TOOLING_PLUGINSDK_TREE, "1210d553e62977f38a6c7df9581153273931c180");
  assert.equal(workflow.env.OIDC_SDK_IDENTITY, "pluginsdk/v0.10.0");
  assert.equal(workflow.env.OIDC_SDK_VERSION, "0.10.0");
  assert.equal(workflow.env.OIDC_SDK_HOST_RELEASE, "0.110.0");
  assert.equal(workflow.env.OIDC_SDK_MIN_KANDEV_VERSION, "0.110.0");
  assert.equal(
    workflow.env.OIDC_SDK_RECORD_DIGEST,
    "f675a9e47d8cdb6797bbe226b06416e4119d1cd8aaeaf5ab498a6f09d259701d",
  );
  assert.equal(workflow.env.OIDC_CORE_SDK_COMMIT, undefined);
  assert.equal(workflow.env.OIDC_CORE_SDK_TREE, undefined);
  assert.equal(raw.includes("secrets."), false);
  assert.equal(raw.includes("workflow_call"), false);
  assert.equal(raw.includes("environment:"), false);
  assert.equal(/stage-candidate|promote-release|candidate/i.test(raw), false);

  const allowedActions = new Set([
    "actions/checkout",
    "actions/setup-go",
    "actions/setup-node",
    "actions/upload-artifact",
  ]);
  const checkouts = steps.filter((step) => step.uses?.startsWith("actions/checkout@"));
  assert.equal(checkouts.length, 2);
  for (const step of checkouts) {
    assert.equal(step.with["persist-credentials"], false);
  }
  assert.equal(checkouts[0].with.ref, "${{ github.event.pull_request.head.sha }}");
  assert.equal(checkouts[1].with.repository, "kdlbs/kandev");
  assert.equal(checkouts[1].with.ref, "${{ env.OIDC_TOOLING_REF }}");
  assert.equal(checkouts[1].with.path, ".oidc-tooling");
  assert.match(checkouts[1].with["sparse-checkout"], /apps\/backend/);
  assert.match(checkouts[1].with["sparse-checkout"], /pluginsdk/);

  const setupGo = steps.find((step) => step.uses?.startsWith("actions/setup-go@"));
  const setupNode = steps.find((step) => step.uses?.startsWith("actions/setup-node@"));
  assert.equal(setupGo.with["go-version-file"], "go.mod");
  assert.equal(setupNode.with["node-version"], 24);
  assert.equal(setupNode.with.cache, "npm");

  for (const step of steps.filter((candidate) => candidate.uses)) {
    const [action, ref] = step.uses.split("@");
    assert.ok(allowedActions.has(action), `unexpected action ${action}`);
    assert.match(ref, /^[a-f0-9]{40}$/, `unpinned action ${step.uses}`);
  }

  const expressions = [...raw.matchAll(/\$\{\{\s*([^}]+?)\s*\}\}/g)].map((match) => match[1]);
  const allowedExpressions = new Set([
    "github.event.pull_request.head.sha",
    "github.event.pull_request.number",
    "github.workspace",
    "runner.temp",
    "env.OIDC_TOOLING_REF",
    "steps.archive.outputs.upload_archive",
  ]);
  assert.ok(expressions.length > 0);
  for (const expression of expressions) {
    assert.ok(allowedExpressions.has(expression), `unexpected expression: ${expression}`);
  }
});

test("workflow commands wire source, public SDK and tooling pins, GOWORK=off gates and digest-bound evidence", () => {
  const scripts = steps.filter((step) => typeof step.run === "string").map((step) => step.run);
  const allRun = scripts.join("\n");
  for (const required of [
    "git rev-parse HEAD",
    "HEAD:pluginsdk",
    ".kandev-tooling-ref",
    "GOWORK=off go list -m -f '{{.Version}}' github.com/kdlbs/kandev/pluginsdk",
    "GOWORK=off go mod download github.com/kdlbs/kandev/pluginsdk",
    "GOWORK=off go list -m -f '{{.Dir}}' github.com/kdlbs/kandev/pluginsdk",
    "GOWORK=off go mod verify",
    "GOWORK=off go mod tidy -diff",
    "sdk-record.sha256",
    "sdk_record_sha256",
    "min_kandev_version",
    "validation-only-public-sdk",
    "npm ci --ignore-scripts",
    "make check-format vet build",
    "scripts/verify-oidc-results.mjs",
    "'^TestOIDCExchange$'",
    "'^$'",
    "missing_root",
    "invalid_test_shape",
    "invalid_action",
    "go test -trimpath -race -count=1 ./...",
    "node --test scripts/*.test.mjs",
    "make verify-test-package KANDEV_TOOLING=\"$KANDEV_TOOLING\"",
    "make -s validation-package-file",
    "GOWORK=off go run -trimpath ./cmd/plugin-package-verify",
    "package-verifier.json",
    "scripts/prepare-validation-upload.mjs",
    "--github-output \"$GITHUB_OUTPUT\"",
    "upload_dir=\"$RUNNER_TEMP/oidc-development-validation\"",
    "archive.sha256",
    "archive.metrics.json",
    "license.sha256",
    "source_license_sha256",
    "archive_license_sha256",
    "compressed_bytes",
    "uncompressed_payload_bytes",
    "largest_regular_file_bytes",
    "pkgtar_max_package_total_bytes",
    "uncompressed_payload_within_pkgtar_limit",
    "release_size_limits",
    "evidence.json",
    "evidence.sha256",
  ]) {
    assert.ok(allRun.includes(required), `workflow is missing ${required}`);
  }
  assert.equal(/make\s+-s\s+package-file\b/.test(allRun), false);
  assert.equal(raw.includes("OIDC_CORE_SDK_COMMIT"), false);
  assert.equal(raw.includes("OIDC_CORE_SDK_TREE"), false);
  assert.equal(raw.includes("WORKSPACE_DIR"), false);
  assert.equal(raw.includes("OIDC_WORKSPACE"), false);
  assert.equal(/cat\s*>\s*[^\n]*go\.work/.test(raw), false);
  assert.equal(/GOWORK:\s*\$\{\{\s*runner\.temp/.test(raw), false);
  assert.ok(
    allRun.indexOf("GOWORK=off go mod download github.com/kdlbs/kandev/pluginsdk")
      < allRun.indexOf("GOWORK=off go list -m -f '{{.Dir}}' github.com/kdlbs/kandev/pluginsdk"),
  );

  const protocolStep = steps.find((step) => step.name === "Protocol result gate and negative controls");
  assert.equal(protocolStep.env.GOWORK, undefined);
  assert.equal(protocolStep.env.OIDC_TEST_REPORT, "${{ runner.temp }}/oidc-protocol.jsonl");
  const archiveStep = steps.find((step) => step.name === "Validate development-only archive");
  assert.equal(archiveStep.id, "archive");
  assert.equal(archiveStep.env.GOWORK, undefined);
  assert.equal(archiveStep.env.KANDEV_TOOLING, "${{ github.workspace }}/.oidc-tooling/apps/backend");
  assert.match(archiveStep.run, /GOWORK=off go run -trimpath \.\/cmd\/plugin-package-verify/);
  assert.match(archiveStep.run, /tar -xOzf "\$archive" LICENSE \| sha256sum/);
  assert.match(archiveStep.run, /test "\$archive_license_sha256" = "\$source_license_sha256"/);
  assert.match(archiveStep.run, /node scripts\/prepare-validation-upload\.mjs/);
  assert.match(archiveStep.run, /--destination-dir "\$upload_dir"/);
  assert.match(archiveStep.run, /--github-output "\$GITHUB_OUTPUT"/);
  assert.equal(/make\s+-s\s+package-file\b/.test(archiveStep.run), false);
  const evidenceStep = steps.find((step) => step.name === "Bind digest-bound sanitized evidence");
  assert.equal(evidenceStep.env.OIDC_PROTOCOL_EVIDENCE_DIR, "${{ runner.temp }}/oidc-evidence");
  const uploads = steps.filter((step) => step.uses?.startsWith("actions/upload-artifact@"));
  assert.equal(uploads.length, 2);
  assert.deepEqual(
    uploads.map((step) => step.with.name),
    [
      "oidc-development-evidence-${{ github.event.pull_request.head.sha }}",
      "oidc-development-validation-${{ github.event.pull_request.head.sha }}",
    ],
  );
  assert.equal(uploads[0].with.path, "${{ runner.temp }}/oidc-evidence/");
  assert.equal(uploads[1].with.path, "${{ steps.archive.outputs.upload_archive }}");
  assert.equal(String(uploads[1].with.path).includes("*"), false);
  assert.equal(String(uploads[1].with.path).includes(".build"), false);
  assert.equal(String(uploads[1].with.path).includes("steps.archive.outputs.upload_archive"), true);
  for (const upload of uploads) {
    assert.equal(upload.with["if-no-files-found"], "error");
  }

  if (process.platform !== "win32") {
    for (const script of scripts) {
      const checked = spawnSync("bash", ["-n"], { input: script, encoding: "utf8" });
      assert.equal(checked.status, 0, checked.stderr);
    }
  }
});
