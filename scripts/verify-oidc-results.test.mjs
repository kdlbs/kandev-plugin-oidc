import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  REQUIRED_CASES,
  REQUIRED_ROOT,
  REQUIRED_TEST_NAMES,
  verifyJsonl,
} from "./verify-oidc-results.mjs";

const packageName = "kandev-plugin-oidc/server";
const scriptPath = join(import.meta.dirname, "verify-oidc-results.mjs");

function event(action, test) {
  const item = { Time: "2026-12-19T00:00:00Z", Action: action, Package: packageName };
  if (test !== undefined) item.Test = test;
  return JSON.stringify(item);
}

function outputEvent(test, output) {
  const item = {
    Time: "2026-12-19T00:00:00Z",
    Action: "output",
    Package: packageName,
    Output: output,
  };
  if (test !== undefined) item.Test = test;
  return JSON.stringify(item);
}

function validLines() {
  const lines = [event("start"), event("run", REQUIRED_ROOT)];
  for (const name of REQUIRED_TEST_NAMES) {
    if (name === REQUIRED_ROOT) continue;
    lines.push(event("run", name), event("pass", name));
  }
  lines.push(event("pass", REQUIRED_ROOT), event("pass"));
  return lines;
}

function verifyLines(lines) {
  return verifyJsonl(`${lines.join("\n")}\n`, {
    packageName,
    commit: "a".repeat(40),
    sdk: "v0.10.0",
  });
}

test("accepts one passing root and all required named cases with parents", () => {
  const report = verifyLines(validLines());
  assert.equal(report.ok, true);
  assert.deepEqual(report.errors, []);
  assert.equal(report.package, packageName);
  assert.equal(report.commit, "a".repeat(40));
  assert.equal(report.sdk, "v0.10.0");
  assert.equal(report.observed.package.pass, 1);
  assert.equal(report.required.length, REQUIRED_CASES.length + 6);
  for (const name of REQUIRED_TEST_NAMES) {
    assert.deepEqual(report.observed.tests[name], {
      run: 1,
      terminals: { pass: 1, fail: 0, skip: 0 },
      terminal: "pass",
    });
  }
});

test("rejects zero-match negative control with explicit missing_root", () => {
  const report = verifyLines([event("start"), event("output"), event("pass")]);
  assert.equal(report.ok, false);
  assert.ok(report.errors.includes("missing_root"));
});

test("rejects missing cases, failures, skips, duplicates, and malformed JSONL", () => {
  const missingCase = validLines().filter(
    (line) => !line.includes('"Test":"TestOIDCExchange/replay"'),
  );
  const missingReport = verifyLines(missingCase);
  assert.equal(missingReport.ok, false);
  assert.ok(missingReport.errors.includes("missing_case:TestOIDCExchange/replay"));

  const failedLines = validLines().map((line) =>
    line.includes('"Action":"pass","Package":"kandev-plugin-oidc/server","Test":"TestOIDCExchange/authorization_request"')
      ? line.replace('"Action":"pass"', '"Action":"fail"')
      : line,
  );
  const failedReport = verifyLines(failedLines);
  assert.equal(failedReport.ok, false);
  assert.ok(failedReport.errors.includes("failed_test:TestOIDCExchange/authorization_request"));

  const skippedLines = validLines();
  skippedLines.splice(
    skippedLines.length - 1,
    0,
    event("run", `${REQUIRED_ROOT}/extra`),
    event("skip", `${REQUIRED_ROOT}/extra`),
  );
  const skippedReport = verifyLines(skippedLines);
  assert.equal(skippedReport.ok, false);
  assert.ok(skippedReport.errors.includes("skipped_test:TestOIDCExchange/extra"));

  const duplicateLines = validLines();
  duplicateLines.splice(
    duplicateLines.length - 1,
    0,
    event("run", `${REQUIRED_ROOT}/replay`),
    event("pass", `${REQUIRED_ROOT}/replay`),
  );
  const duplicateReport = verifyLines(duplicateLines);
  assert.equal(duplicateReport.ok, false);
  assert.ok(duplicateReport.errors.includes("duplicate_run:TestOIDCExchange/replay"));
  assert.ok(duplicateReport.errors.includes("duplicate_terminal:TestOIDCExchange/replay"));

  const malformed = verifyLines([...validLines().slice(0, 2), "not json", ...validLines().slice(2)]);
  assert.equal(malformed.ok, false);
  assert.ok(malformed.errors.includes("malformed_jsonl"));
});

test("rejects duplicate package pass and missing package pass", () => {
  const duplicatePackage = verifyLines([...validLines(), event("pass")]);
  assert.equal(duplicatePackage.ok, false);
  assert.ok(duplicatePackage.errors.includes("duplicate_package_pass"));

  const missingPackageLines = validLines();
  missingPackageLines.pop();
  const missingPackageReport = verifyLines(missingPackageLines);
  assert.equal(missingPackageReport.ok, false);
  assert.ok(missingPackageReport.errors.includes("missing_package_pass"));
});

test("rejects malformed Go action and Test shapes before counting", () => {
  const lines = validLines();
  const packagePass = JSON.parse(lines.at(-1));
  const packagePassWithNumericTest = JSON.stringify({ ...packagePass, Test: 3 });
  const numericTestReport = verifyLines([...lines.slice(0, -1), packagePassWithNumericTest]);
  assert.equal(numericTestReport.ok, false);
  assert.ok(numericTestReport.errors.includes("invalid_test_shape"));
  assert.ok(numericTestReport.errors.includes("missing_package_pass"));
  assert.equal(numericTestReport.observed.package.pass, 0);
  assert.equal(JSON.stringify(numericTestReport).includes('"Test":3'), false);

  for (const badTest of [null, "", 7, {}, []]) {
    const mutated = JSON.stringify({ ...packagePass, Test: badTest });
    const report = verifyLines([...lines.slice(0, -1), mutated]);
    assert.equal(report.ok, false);
    assert.ok(report.errors.includes("invalid_test_shape"));
    assert.equal(report.observed.package.pass, 0);
  }

  const invalidActionReport = verifyLines([
    ...lines,
    JSON.stringify({
      Time: "2026-12-19T00:00:00Z",
      Action: "invalid",
      Package: packageName,
      Test: REQUIRED_ROOT,
    }),
  ]);
  assert.equal(invalidActionReport.ok, false);
  assert.ok(invalidActionReport.errors.includes("invalid_action"));
  assert.deepEqual(invalidActionReport.observed.tests[REQUIRED_ROOT], {
    run: 1,
    terminals: { pass: 1, fail: 0, skip: 0 },
    terminal: "pass",
  });

  const packageRunReport = verifyLines([lines[0], event("run"), ...lines.slice(1)]);
  assert.equal(packageRunReport.ok, false);
  assert.ok(packageRunReport.errors.includes("invalid_action"));
});

test("accepts legitimate events and keeps output sanitized", () => {
  const lines = validLines();
  const privateOutput = "token=very-secret-output-value";
  lines.splice(1, 0, outputEvent(undefined, privateOutput), outputEvent(REQUIRED_ROOT, privateOutput));
  lines.push(
    JSON.stringify({
      Time: "2026-12-19T00:00:00Z",
      Action: "build-output",
      ImportPath: packageName,
      Output: privateOutput,
    }),
  );
  const report = verifyLines(lines);
  assert.equal(report.ok, true);
  assert.deepEqual(report.errors, []);
  assert.equal(JSON.stringify(report).includes(privateOutput), false);

  const buildFailReport = verifyLines([
    ...lines,
    JSON.stringify({
      Time: "2026-12-19T00:00:00Z",
      Action: "build-fail",
      ImportPath: packageName,
    }),
  ]);
  assert.equal(buildFailReport.ok, false);
  assert.ok(buildFailReport.errors.includes("build_failed"));
});

test("CLI writes sanitized reports and returns nonzero for the negative control", () => {
  const temp = mkdtempSync(join(tmpdir(), "oidc-results-test-"));
  try {
    const validPath = join(temp, "valid.jsonl");
    const validReportPath = join(temp, "valid.json");
    writeFileSync(validPath, `${validLines().join("\n")}\n`);
    const valid = spawnSync(
      process.execPath,
      [
        scriptPath,
        "--package",
        packageName,
        "--jsonl",
        validPath,
        "--report",
        validReportPath,
        "--commit",
        "b".repeat(40),
        "--sdk",
        "v0.10.0",
      ],
      { encoding: "utf8" },
    );
    assert.equal(valid.status, 0, valid.stderr);
    const validReport = JSON.parse(readFileSync(validReportPath, "utf8"));
    assert.equal(validReport.ok, true);
    assert.equal(validReport.commit, "b".repeat(40));
    assert.equal(validReport.sdk, "v0.10.0");
    assert.deepEqual(validReport.errors, []);

    const emptyPath = join(temp, "empty.jsonl");
    const emptyReportPath = join(temp, "empty.json");
    writeFileSync(emptyPath, `${event("start")}\n${event("pass")}\n`);
    const empty = spawnSync(
      process.execPath,
      [scriptPath, "--package", packageName, "--jsonl", emptyPath, "--report", emptyReportPath],
      { encoding: "utf8" },
    );
    assert.notEqual(empty.status, 0);
    const emptyReport = JSON.parse(readFileSync(emptyReportPath, "utf8"));
    assert.equal(emptyReport.ok, false);
    assert.ok(emptyReport.errors.includes("missing_root"));
    for (const forbidden of ["argo", "eyJ", "fixture-secret", "fixture-code"]) {
      assert.equal(JSON.stringify(emptyReport).includes(forbidden), false);
    }
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
