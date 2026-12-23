import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  FIXED_UPLOAD_BASENAME,
  PKGTAR_MAX_PACKAGE_FILE_BYTES,
  PKGTAR_MAX_PACKAGE_TOTAL_BYTES,
  PROMOTION_CLIENT_MAX_BYTES,
  prepareValidationUpload,
  releaseSizeEligibility,
} from "./prepare-validation-upload.mjs";

const root = join(import.meta.dirname, "..");
const scriptPath = join(import.meta.dirname, "prepare-validation-upload.mjs");

function createTinyTarGz(path, content) {
  const script = [
    "import io, sys, tarfile",
    "with tarfile.open(sys.argv[1], 'w:gz') as archive:",
    "    data = sys.argv[2].encode('utf-8')",
    "    info = tarfile.TarInfo('payload.txt')",
    "    info.size = len(data)",
    "    archive.addfile(info, io.BytesIO(data))",
  ].join("\n");
  const run = spawnSync("python3", ["-c", script, path, content], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
}

function createCase(temp, { verifierSha } = {}) {
  const sourceDir = join(temp, ".build", "validation");
  const evidenceDir = join(temp, "evidence");
  const destDir = join(temp, "runner-temp", "oidc-development-validation");
  mkdirSync(sourceDir, { recursive: true });
  mkdirSync(join(temp, "runner-temp"), { recursive: true });
  const payload = "abc";
  const archivePath = join(sourceDir, "candidate-0.1.0-validation.tar.gz");
  createTinyTarGz(archivePath, payload);
  writeFileSync(join(sourceDir, "stale-old-validation.tar.gz"), "stale source archive\n");
  const archiveBytes = readFileSync(archivePath);
  const digest = createHash("sha256").update(archiveBytes).digest("hex");
  const verifierPath = join(temp, "package-verifier.json");
  writeFileSync(verifierPath, `${JSON.stringify({
    kind: "plugin",
    id: "kandev-plugin-oidc",
    version: "0.1.0",
    sha256: verifierSha ?? digest,
  }, null, 2)}\n`);
  const githubOutput = join(temp, "github-output.txt");
  writeFileSync(githubOutput, "");
  return {
    archivePath,
    archiveBytes,
    payloadBytes: Buffer.byteLength(payload),
    digest,
    verifierPath,
    destDir,
    evidenceDir,
    githubOutput,
  };
}

function runCli(fixture, overrides = {}) {
  return spawnSync(process.execPath, [
    scriptPath,
    "--archive", fixture.archivePath,
    "--verifier", fixture.verifierPath,
    "--expected-version", "0.1.0",
    "--destination-dir", overrides.destinationDir ?? fixture.destDir,
    "--evidence-dir", fixture.evidenceDir,
    "--github-output", fixture.githubOutput,
  ], { encoding: "utf8" });
}

test("copies only the exact verified archive to a fresh fixed non-hidden path with exact tar metrics", () => {
  const temp = mkdtempSync(join(tmpdir(), "oidc-validation-upload-"));
  try {
    const fixture = createCase(temp);
    const run = runCli(fixture);
    assert.equal(run.status, 0, run.stderr);
    const result = JSON.parse(run.stdout.trim());
    const uploadPath = join(fixture.destDir, FIXED_UPLOAD_BASENAME);
    assert.equal(result.upload_archive, uploadPath);
    assert.equal(result.basename, FIXED_UPLOAD_BASENAME);
    assert.equal(result.sha256, fixture.digest);
    assert.equal(FIXED_UPLOAD_BASENAME.startsWith("."), false);
    assert.deepEqual(readdirSync(fixture.destDir), [FIXED_UPLOAD_BASENAME]);
    assert.equal(readFileSync(uploadPath).equals(fixture.archiveBytes), true);
    assert.equal(
      readFileSync(fixture.githubOutput, "utf8"),
      `upload_archive=${uploadPath}\n`,
    );
    assert.equal(readFileSync(join(fixture.evidenceDir, "archive.sha256"), "utf8"), `${fixture.digest}\n`);
    assert.equal(readFileSync(join(fixture.evidenceDir, "archive.name"), "utf8"), `${FIXED_UPLOAD_BASENAME}\n`);
    const metrics = JSON.parse(readFileSync(join(fixture.evidenceDir, "archive.metrics.json"), "utf8"));
    assert.equal(metrics.compressed_bytes, fixture.archiveBytes.length);
    assert.equal(metrics.uncompressed_payload_bytes, fixture.payloadBytes);
    assert.equal(metrics.uncompressed_payload_bytes, 3);
    assert.equal(metrics.largest_regular_file_bytes, fixture.payloadBytes);
    assert.equal(metrics.regular_file_count, 1);
    assert.equal(metrics.promotion_client_max_bytes, PROMOTION_CLIENT_MAX_BYTES);
    assert.equal(metrics.compressed_within_promotion_client_cap, true);
    assert.equal(metrics.pkgtar_max_package_file_bytes, PKGTAR_MAX_PACKAGE_FILE_BYTES);
    assert.equal(metrics.pkgtar_max_package_total_bytes, PKGTAR_MAX_PACKAGE_TOTAL_BYTES);
    assert.equal(metrics.largest_file_within_pkgtar_limit, true);
    assert.equal(metrics.uncompressed_payload_within_pkgtar_limit, true);
    assert.equal(metrics.release_size_limits_met, true);
    assert.equal(metrics.development_only, true);
    assert.equal(metrics.release_scope, "development_validation_only_not_release_evidence");
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("fails closed on existing destinations and invalid paths without modifying unrelated files", async () => {
  const temp = mkdtempSync(join(tmpdir(), "oidc-validation-upload-reject-"));
  try {
    const existing = createCase(join(temp, "existing"));
    mkdirSync(existing.destDir, { recursive: true });
    const unrelated = join(existing.destDir, "unrelated.txt");
    writeFileSync(unrelated, "keep this file\n");
    const existingRun = runCli(existing);
    assert.notEqual(existingRun.status, 0);
    assert.match(existingRun.stderr, /already exists/);
    assert.equal(readFileSync(unrelated, "utf8"), "keep this file\n");
    assert.deepEqual(readdirSync(existing.destDir), ["unrelated.txt"]);
    assert.equal(existsSync(existing.evidenceDir), false);

    const hidden = createCase(join(temp, "hidden"));
    const hiddenDir = join(temp, "hidden", ".upload");
    mkdirSync(hiddenDir, { recursive: true });
    writeFileSync(join(hiddenDir, "unrelated.txt"), "keep hidden file\n");
    const hiddenRun = runCli(hidden, { destinationDir: hiddenDir });
    assert.notEqual(hiddenRun.status, 0);
    assert.match(hiddenRun.stderr, /hidden/);
    assert.equal(readFileSync(join(hiddenDir, "unrelated.txt"), "utf8"), "keep hidden file\n");
    assert.deepEqual(readdirSync(hiddenDir), ["unrelated.txt"]);

    const relative = createCase(join(temp, "relative"));
    const relativeRun = runCli(relative, { destinationDir: "relative-upload-output" });
    assert.notEqual(relativeRun.status, 0);
    assert.match(relativeRun.stderr, /absolute/);
    assert.equal(existsSync(relative.evidenceDir), false);

    const mismatch = createCase(join(temp, "mismatch"), { verifierSha: "a".repeat(64) });
    await assert.rejects(
      prepareValidationUpload({
        archivePath: mismatch.archivePath,
        verifierPath: mismatch.verifierPath,
        expectedVersion: "0.1.0",
        destinationDir: mismatch.destDir,
        evidenceDir: mismatch.evidenceDir,
      }),
      /sha256 does not match/,
    );
    assert.equal(existsSync(mismatch.destDir), false);
    assert.equal(existsSync(mismatch.evidenceDir), false);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test("records release-only size eligibility without blocking development", () => {
  const historical = releaseSizeEligibility(59262374, 125036772, 125036772);
  assert.equal(historical.development_only, true);
  assert.equal(historical.compressed_bytes, 59262374);
  assert.equal(historical.uncompressed_payload_bytes, 125036772);
  assert.equal(historical.promotion_client_max_bytes, 52428800);
  assert.equal(historical.compressed_within_promotion_client_cap, false);
  assert.equal(historical.pkgtar_max_package_file_bytes, 209715200);
  assert.equal(historical.pkgtar_max_package_total_bytes, 209715200);
  assert.equal(historical.largest_file_within_pkgtar_limit, true);
  assert.equal(historical.uncompressed_payload_within_pkgtar_limit, true);
  assert.equal(historical.release_size_limits_met, false);
  assert.equal(historical.release_scope, "development_validation_only_not_release_evidence");
  assert.equal(releaseSizeEligibility(100, 100, 100).release_size_limits_met, true);
  const releaseClient = readFileSync(join(root, "scripts/promote-release.mjs"), "utf8");
  assert.match(releaseClient, /const maxArchiveBytes = 50 \* 1024 \* 1024;/);
});
