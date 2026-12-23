import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

const root = join(import.meta.dirname, "..");
const scriptPath = join(root, "scripts", "verify-package.sh");
const executablePaths = [
  "server/plugin-darwin-amd64",
  "server/plugin-darwin-arm64",
  "server/plugin-linux-amd64",
  "server/plugin-linux-arm64",
  "server/plugin-windows-amd64.exe",
];

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function writeChecksums(dir) {
  const files = ["LICENSE", "manifest.yaml", ...executablePaths].sort();
  const lines = files.map((file) => `${sha256(join(dir, file))}  ${file}`);
  writeFileSync(join(dir, "checksums.txt"), `${lines.join("\n")}\n`);
}

function createPackage(dir) {
  mkdirSync(join(dir, "server"), { recursive: true });
  cpSync(join(root, "manifest.yaml"), join(dir, "manifest.yaml"));
  cpSync(join(root, "LICENSE"), join(dir, "LICENSE"));
  for (const file of executablePaths) {
    writeFileSync(join(dir, file), `fixture ${file}\n`);
  }
  writeChecksums(dir);
}

function verifyPackage(dir) {
  return spawnSync("sh", [scriptPath, dir, "full"], { encoding: "utf8" });
}

test("package verification requires the retained MIT notice and exact inventory", { skip: process.platform === "win32" }, () => {
  const temp = mkdtempSync(join(tmpdir(), "oidc-verify-package-"));
  try {
    createPackage(temp);
    const valid = verifyPackage(temp);
    assert.equal(valid.status, 0, valid.stderr);

    rmSync(join(temp, "LICENSE"));
    const missing = verifyPackage(temp);
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /missing required file: LICENSE/);

    writeFileSync(join(temp, "LICENSE"), `${readFileSync(join(root, "LICENSE"), "utf8")}altered notice\n`);
    writeChecksums(temp);
    const altered = verifyPackage(temp);
    assert.notEqual(altered.status, 0);
    assert.match(altered.stderr, /LICENSE notice does not match the retained MIT notice/);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
