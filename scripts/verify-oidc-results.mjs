#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const REQUIRED_ROOT = "TestOIDCExchange";

export const REQUIRED_CASES = [
  "authorization_request",
  "key_rotation",
  "invalid_binding",
  "stale_revision",
  "invalid_config/issuer",
  "invalid_config/client_id",
  "invalid_config/secret",
  "invalid_extra_scopes/characters",
  "invalid_extra_scopes/count",
  "invalid_extra_scopes/token_length",
  "invalid_extra_scopes/input_size",
  "invalid_extra_scopes/offline_access",
  "invalid_token/issuer",
  "invalid_token/audience",
  "invalid_token/authorized_party",
  "invalid_token/signature",
  "invalid_token/time",
  "invalid_token/nonce",
  "unavailable",
  "cancelled",
  "concurrent_finish",
  "complete_nonempty",
  "complete_empty",
  "absent_groups",
  "malformed_groups",
  "uncertain_groups/unconfirmed_coverage",
  "uncertain_groups/hasgroups",
  "uncertain_groups/distributed_claim",
  "uncertain_groups/continuation",
  "uncertain_groups/malformed_metadata",
  "over_limit/group_count",
  "over_limit/group_bytes",
  "over_limit/response_bytes",
  "source_mismatch",
  "userinfo_subject_mismatch",
  "userinfo_unapproved_endpoint",
  "userinfo_identity",
  "userinfo_conflict",
  "userinfo_domain_case",
  "userinfo_partial_pair",
  "replay",
  "restart",
  "redaction",
];

export function requiredTestNames() {
  const names = new Set([REQUIRED_ROOT]);
  for (const testCase of REQUIRED_CASES) {
    let prefix = REQUIRED_ROOT;
    for (const part of testCase.split("/")) {
      prefix = `${prefix}/${part}`;
      names.add(prefix);
    }
  }
  return [...names];
}

export const REQUIRED_TEST_NAMES = requiredTestNames();

const VALID_TEST_ACTIONS = new Set([
  "run",
  "pause",
  "cont",
  "pass",
  "bench",
  "fail",
  "output",
  "skip",
  "artifacts",
  "attr",
]);
const VALID_PACKAGE_ACTIONS = new Set(["start", "pass", "fail", "skip", "output"]);
const VALID_BUILD_ACTIONS = new Set(["build-output", "build-fail"]);

function isRootTreeTest(name) {
  return name === REQUIRED_ROOT || name.startsWith(`${REQUIRED_ROOT}/`);
}

function safeName(name) {
  return typeof name === "string" && /^[A-Za-z0-9_.\/-]{1,256}$/.test(name) ? name : "unrecognized";
}

function blankTestCounts() {
  return { run: 0, terminals: { pass: 0, fail: 0, skip: 0 }, terminal: null };
}

function emptyPackageCounts() {
  return { run: 0, pass: 0, fail: 0, skip: 0 };
}

export function verifyJsonl(text, options = {}) {
  const packageName = typeof options.packageName === "string" ? options.packageName : "";
  const commit = typeof options.commit === "string" ? options.commit : "";
  const sdk = typeof options.sdk === "string" ? options.sdk : "";
  const errors = [];
  const errorSet = new Set();
  const addError = (code) => {
    if (!errorSet.has(code)) {
      errorSet.add(code);
      errors.push(code);
    }
  };
  const pkg = emptyPackageCounts();
  const tests = new Map();
  const requiredSet = new Set(REQUIRED_TEST_NAMES);
  for (const name of REQUIRED_TEST_NAMES) {
    tests.set(name, blankTestCounts());
  }

  const lines = String(text).split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === "") {
      if (index !== lines.length - 1 && lines.length > 1 && lines.slice(index + 1).some((rest) => rest !== "")) {
        addError("malformed_jsonl");
      }
      continue;
    }
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      addError("malformed_jsonl");
      continue;
    }
    if (event === null || typeof event !== "object" || Array.isArray(event) || typeof event.Action !== "string") {
      addError("malformed_jsonl");
      continue;
    }
    const action = event.Action;
    const hasTest = Object.prototype.hasOwnProperty.call(event, "Test");
    const testShapeValid = !hasTest || (typeof event.Test === "string" && event.Test.length > 0);
    let shapeError = false;
    if (!VALID_TEST_ACTIONS.has(action) && !VALID_PACKAGE_ACTIONS.has(action) && !VALID_BUILD_ACTIONS.has(action)) {
      addError("invalid_action");
      shapeError = true;
    }
    if (!testShapeValid) {
      addError("invalid_test_shape");
      shapeError = true;
    }
    if (shapeError) {
      continue;
    }
    if (VALID_BUILD_ACTIONS.has(action)) {
      if (hasTest) {
        addError("invalid_test_shape");
        continue;
      }
      const buildPath = typeof event.ImportPath === "string" ? event.ImportPath : event.Package;
      if (typeof buildPath !== "string" || buildPath.length === 0) {
        addError("malformed_jsonl");
        continue;
      }
      if (action === "build-fail") {
        addError("build_failed");
      }
      continue;
    }
    if (typeof event.Package !== "string" || event.Package.length === 0) {
      addError("malformed_jsonl");
      continue;
    }
    if (event.Package !== packageName) {
      continue;
    }
    const testName = hasTest ? event.Test : null;
    if (testName === null) {
      if (!VALID_PACKAGE_ACTIONS.has(action)) {
        addError("invalid_action");
        continue;
      }
      if (action === "pass") {
        pkg.pass += 1;
        if (pkg.pass > 1) {
          addError("duplicate_package_pass");
        }
      } else if (action === "fail") {
        pkg.fail += 1;
        addError("package_failed");
      } else if (action === "skip") {
        pkg.skip += 1;
        addError("package_skipped");
      }
      continue;
    }
    if (!VALID_TEST_ACTIONS.has(action)) {
      addError("invalid_action");
      continue;
    }
    if (!isRootTreeTest(testName)) {
      continue;
    }
    const safe = safeName(testName);
    if (!tests.has(testName)) {
      tests.set(testName, blankTestCounts());
    }
    const stats = tests.get(testName);
    if (action === "run") {
      if (stats.terminal !== null) {
        addError(`late_run:${safe}`);
      }
      stats.run += 1;
      if (stats.run > 1) {
        addError(`duplicate_run:${safe}`);
      }
    } else if (action === "pass" || action === "fail" || action === "skip") {
      if (stats.terminal !== null) {
        addError(`duplicate_terminal:${safe}`);
      } else {
        stats.terminal = action;
      }
      if (stats.run === 0) {
        addError(`terminal_without_run:${safe}`);
      }
      stats.terminals[action] += 1;
      if (action === "fail") {
        addError(`failed_test:${safe}`);
      } else if (action === "skip") {
        addError(`skipped_test:${safe}`);
      }
    }
  }

  if (pkg.pass === 0) {
    addError("missing_package_pass");
  }
  const rootStats = tests.get(REQUIRED_ROOT);
  const rootMissing =
    rootStats.run === 0 && rootStats.terminals.pass + rootStats.terminals.fail + rootStats.terminals.skip === 0;
  if (rootMissing) {
    addError("missing_root");
  }
  for (const name of REQUIRED_TEST_NAMES) {
    const stats = tests.get(name);
    const safe = safeName(name);
    const terminalTotal = stats.terminals.pass + stats.terminals.fail + stats.terminals.skip;
    if (stats.run === 0 && terminalTotal === 0) {
      if (name !== REQUIRED_ROOT && !rootMissing) {
        addError(`missing_case:${safe}`);
      }
      continue;
    }
    if (stats.run === 0) {
      addError(`missing_run:${safe}`);
    }
    if (stats.run > 1 && !errors.includes(`duplicate_run:${safe}`)) {
      addError(`duplicate_run:${safe}`);
    }
    if (terminalTotal === 0) {
      addError(`missing_terminal:${safe}`);
    } else if (stats.terminals.pass !== 1 || terminalTotal !== 1) {
      addError(`not_passed:${safe}`);
    }
  }

  const observedTests = {};
  const orderedNames = [...new Set([...REQUIRED_TEST_NAMES, ...tests.keys()])];
  for (const name of orderedNames) {
    if (!requiredSet.has(name) && !isRootTreeTest(name)) continue;
    const stats = tests.get(name) ?? blankTestCounts();
    observedTests[safeName(name)] = {
      run: stats.run,
      terminals: { ...stats.terminals },
      terminal: stats.terminal,
    };
  }
  return {
    schema: 1,
    ok: errors.length === 0,
    package: packageName,
    commit,
    sdk,
    required: [...REQUIRED_TEST_NAMES],
    observed: {
      package: pkg,
      tests: observedTests,
    },
    errors,
  };
}

function parseArgs(argv) {
  const options = {
    packageName: "",
    jsonl: "",
    report: "",
    commit: process.env.GITHUB_SHA ?? "",
    sdk: process.env.OIDC_SDK_VERSION ?? "",
  };
  const keys = new Map([
    ["--package", "packageName"],
    ["--jsonl", "jsonl"],
    ["--report", "report"],
    ["--commit", "commit"],
    ["--sdk", "sdk"],
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    const eq = raw.indexOf("=");
    const flag = eq >= 0 ? raw.slice(0, eq) : raw;
    const key = keys.get(flag);
    if (!key) {
      throw new Error(`unknown argument: ${flag}`);
    }
    let value;
    if (eq >= 0) {
      value = raw.slice(eq + 1);
    } else {
      if (index + 1 >= argv.length) {
        throw new Error(`missing value for ${flag}`);
      }
      value = argv[index + 1];
      index += 1;
    }
    options[key] = value;
  }
  if (!options.packageName || !options.jsonl || !options.report) {
    throw new Error("--package, --jsonl, and --report are required");
  }
  return options;
}

function writeReport(path, report) {
  writeFileSync(path, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
}

function runCli(argv) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    process.stderr.write(`verify-oidc-results: ${error.message}\n`);
    return 2;
  }
  let report;
  try {
    const raw = readFileSync(options.jsonl, "utf8");
    report = verifyJsonl(raw, options);
  } catch {
    report = {
      schema: 1,
      ok: false,
      package: options.packageName,
      commit: options.commit,
      sdk: options.sdk,
      required: [...REQUIRED_TEST_NAMES],
      observed: { package: emptyPackageCounts(), tests: {} },
      errors: ["jsonl_unreadable"],
    };
  }
  try {
    writeReport(options.report, report);
  } catch {
    process.stderr.write("verify-oidc-results: cannot write report\n");
    return 1;
  }
  if (report.ok) {
    process.stdout.write(`verify-oidc-results: passed (${REQUIRED_TEST_NAMES.length} required test events)\n`);
    return 0;
  }
  process.stdout.write(`verify-oidc-results: failed (${report.errors.length} errors)\n`);
  return 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
