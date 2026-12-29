#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  constants as fsConstants,
  copyFileSync,
  createReadStream,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

export const FIXED_UPLOAD_BASENAME = "kandev-plugin-oidc-validation.tar.gz";
export const PROMOTION_CLIENT_MAX_BYTES = 50 * 1024 * 1024;
export const PKGTAR_MAX_PACKAGE_FILE_BYTES = 200 * 1024 * 1024;
export const PKGTAR_MAX_PACKAGE_TOTAL_BYTES = 200 * 1024 * 1024;

const safeBasename = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.tar\.gz$/;
const sha256Pattern = /^[a-f0-9]{64}$/;
const tarInventoryScript = [
  "import json, sys, tarfile",
  "with tarfile.open(sys.argv[1], 'r:gz') as archive:",
  "    payload = 0",
  "    largest = 0",
  "    count = 0",
  "    seen = set()",
  "    for member in archive:",
  "        if member.isdir():",
  "            continue",
  "        if not member.isfile():",
  "            sys.exit('unsupported tar entry type')",
  "        if member.name in seen:",
  "            sys.exit('duplicate tar entry')",
  "        seen.add(member.name)",
  "        if member.size < 0:",
  "            sys.exit('invalid tar entry size')",
  "        payload += member.size",
  "        if member.size > largest:",
  "            largest = member.size",
  "        count += 1",
  "print(json.dumps({'payload_bytes': payload, 'largest_file_bytes': largest, 'regular_file_count': count}))",
].join("\n");

function sha256File(path) {
  return new Promise((resolveHash, reject) => {
    const hash = createHash("sha256");
    createReadStream(path)
      .on("data", (chunk) => hash.update(chunk))
      .on("error", reject)
      .on("end", () => resolveHash(hash.digest("hex")));
  });
}

function tarInventory(path) {
  const run = spawnSync("python3", ["-c", tarInventoryScript, path], { encoding: "utf8" });
  if (run.status !== 0) {
    throw new Error("archive tar inventory failed");
  }
  let parsed;
  try {
    parsed = JSON.parse(run.stdout);
  } catch {
    throw new Error("archive tar inventory returned malformed output");
  }
  const payload = parsed.payload_bytes;
  const largest = parsed.largest_file_bytes;
  const count = parsed.regular_file_count;
  if (
    !Number.isSafeInteger(payload) ||
    payload < 0 ||
    !Number.isSafeInteger(largest) ||
    largest < 0 ||
    largest > payload ||
    !Number.isSafeInteger(count) ||
    count < 0
  ) {
    throw new Error("archive tar inventory returned invalid sizes");
  }
  return { payloadBytes: payload, largestFileBytes: largest, regularFileCount: count };
}

export function releaseSizeEligibility(compressedBytes, uncompressedPayloadBytes, largestFileBytes = uncompressedPayloadBytes) {
  if (
    !Number.isSafeInteger(compressedBytes) ||
    compressedBytes <= 0 ||
    !Number.isSafeInteger(uncompressedPayloadBytes) ||
    uncompressedPayloadBytes <= 0 ||
    !Number.isSafeInteger(largestFileBytes) ||
    largestFileBytes <= 0 ||
    largestFileBytes > uncompressedPayloadBytes
  ) {
    throw new Error("archive size metrics must be positive integers");
  }
  const compressedWithinPromotionClientCap = compressedBytes <= PROMOTION_CLIENT_MAX_BYTES;
  const largestFileWithinPkgtarLimit = largestFileBytes <= PKGTAR_MAX_PACKAGE_FILE_BYTES;
  const payloadWithinPkgtarLimit = uncompressedPayloadBytes <= PKGTAR_MAX_PACKAGE_TOTAL_BYTES;
  return {
    development_only: true,
    compressed_bytes: compressedBytes,
    uncompressed_payload_bytes: uncompressedPayloadBytes,
    largest_regular_file_bytes: largestFileBytes,
    promotion_client_max_bytes: PROMOTION_CLIENT_MAX_BYTES,
    compressed_within_promotion_client_cap: compressedWithinPromotionClientCap,
    pkgtar_max_package_file_bytes: PKGTAR_MAX_PACKAGE_FILE_BYTES,
    pkgtar_max_package_total_bytes: PKGTAR_MAX_PACKAGE_TOTAL_BYTES,
    largest_file_within_pkgtar_limit: largestFileWithinPkgtarLimit,
    uncompressed_payload_within_pkgtar_limit: payloadWithinPkgtarLimit,
    release_size_limits_met:
      compressedWithinPromotionClientCap && largestFileWithinPkgtarLimit && payloadWithinPkgtarLimit,
    release_scope: "development_validation_only_not_release_evidence",
  };
}

function validateNonHiddenDirectory(raw) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("destination directory is required");
  }
  if (!isAbsolute(raw)) {
    throw new Error("destination directory must be an absolute non-hidden path");
  }
  if (/[\r\n\0]/.test(raw)) {
    throw new Error("destination directory contains invalid characters");
  }
  for (const part of raw.split(sep)) {
    if (part.length === 0) continue;
    if (part.startsWith(".")) {
      throw new Error("destination directory must not be hidden or contain dot segments");
    }
  }
  const resolved = resolve(raw);
  if (resolved === sep) {
    throw new Error("destination directory must not be the filesystem root");
  }
  return resolved;
}

export async function prepareValidationUpload({
  archivePath,
  verifierPath,
  expectedVersion,
  destinationDir,
  evidenceDir,
  githubOutput,
  uploadBasename = FIXED_UPLOAD_BASENAME,
}) {
  if (uploadBasename !== FIXED_UPLOAD_BASENAME || !safeBasename.test(uploadBasename)) {
    throw new Error("upload basename must be the fixed validated archive name");
  }
  const sourceArchive = resolve(archivePath);
  const verifier = JSON.parse(readFileSync(verifierPath, "utf8"));
  if (
    verifier.kind !== "plugin" ||
    verifier.id !== "kandev-plugin-oidc" ||
    typeof expectedVersion !== "string" ||
    verifier.version !== expectedVersion ||
    !sha256Pattern.test(verifier.sha256)
  ) {
    throw new Error("package verifier identity does not match the expected plugin package");
  }
  const sourceDigest = await sha256File(sourceArchive);
  if (sourceDigest !== verifier.sha256) {
    throw new Error("source archive sha256 does not match the package verifier");
  }
  const destinationRoot = validateNonHiddenDirectory(destinationDir);
  try {
    mkdirSync(destinationRoot, { recursive: false, mode: 0o700 });
  } catch (error) {
    if (error && error.code === "EEXIST") {
      throw new Error("destination directory already exists; refusing to modify existing files");
    }
    throw error;
  }
  const uploadPath = join(destinationRoot, uploadBasename);
  if (/[\r\n]/.test(uploadPath)) {
    throw new Error("upload path contains a line break");
  }
  copyFileSync(sourceArchive, uploadPath, fsConstants.COPYFILE_EXCL);
  const uploadedDigest = await sha256File(uploadPath);
  if (uploadedDigest !== sourceDigest) {
    throw new Error("uploaded archive sha256 does not match the verified archive");
  }
  const entries = readdirSync(destinationRoot).sort();
  if (entries.length !== 1 || entries[0] !== uploadBasename) {
    throw new Error("upload directory must contain only the exact verified archive");
  }
  const compressedBytes = statSync(uploadPath).size;
  const inventory = tarInventory(uploadPath);
  const metrics = releaseSizeEligibility(
    compressedBytes,
    inventory.payloadBytes,
    inventory.largestFileBytes,
  );
  metrics.regular_file_count = inventory.regularFileCount;
  const evidenceRoot = resolve(evidenceDir);
  mkdirSync(evidenceRoot, { recursive: true, mode: 0o700 });
  writeFileSync(join(evidenceRoot, "archive.sha256"), `${uploadedDigest}\n`, { mode: 0o600 });
  writeFileSync(join(evidenceRoot, "archive.name"), `${uploadBasename}\n`, { mode: 0o600 });
  writeFileSync(join(evidenceRoot, "archive.metrics.json"), `${JSON.stringify(metrics, null, 2)}\n`, { mode: 0o600 });
  if (typeof githubOutput === "string" && githubOutput.length > 0) {
    appendFileSync(githubOutput, `upload_archive=${uploadPath}\n`);
  }
  return {
    uploadPath,
    basename: uploadBasename,
    sha256: uploadedDigest,
    metrics,
  };
}

function parseArgs(argv) {
  const options = {
    archivePath: "",
    verifierPath: "",
    expectedVersion: "",
    destinationDir: "",
    evidenceDir: "",
    githubOutput: "",
  };
  const keys = new Map([
    ["--archive", "archivePath"],
    ["--verifier", "verifierPath"],
    ["--expected-version", "expectedVersion"],
    ["--destination-dir", "destinationDir"],
    ["--evidence-dir", "evidenceDir"],
    ["--github-output", "githubOutput"],
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    const equals = raw.indexOf("=");
    const flag = equals >= 0 ? raw.slice(0, equals) : raw;
    const key = keys.get(flag);
    if (!key) throw new Error(`unknown argument: ${flag}`);
    let value;
    if (equals >= 0) {
      value = raw.slice(equals + 1);
    } else {
      if (index + 1 >= argv.length) throw new Error(`missing value for ${flag}`);
      value = argv[index + 1];
      index += 1;
    }
    options[key] = value;
  }
  for (const required of ["archivePath", "verifierPath", "expectedVersion", "destinationDir", "evidenceDir"]) {
    if (!options[required]) throw new Error(`missing required option ${required}`);
  }
  return options;
}

async function runCli(argv) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    process.stderr.write(`prepare-validation-upload: ${error.message}\n`);
    return 2;
  }
  try {
    const result = await prepareValidationUpload(options);
    process.stdout.write(`${JSON.stringify({
      upload_archive: result.uploadPath,
      basename: result.basename,
      sha256: result.sha256,
      ...result.metrics,
    })}\n`);
    return 0;
  } catch (error) {
    process.stderr.write(`prepare-validation-upload: ${error.message}\n`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await runCli(process.argv.slice(2));
}
