"use strict";

const { createHash } = require("node:crypto");

const WORKFLOW_PATH = ".github/workflows/repository-control-gates.yml";
const RUNNER_PATH = "scripts/repository-control.mjs";
const PINNED_PATHS = Object.freeze([WORKFLOW_PATH, RUNNER_PATH]);
const APPROVED_MODE = "100644";
const TREE_MODE = "040000";
const MAX_BLOB_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 16 * 1024 * 1024;

const G1_MAX_FILE_BYTES = 1024 * 1024;
const G1_MAX_LOCKFILE_BYTES = 4 * 1024 * 1024;
const G1_MAX_ENTRIES = 5000;
const G1_MAX_PATH_LENGTH = 240;
const G1_MAX_DEPTH = 10;

const oidPattern = /^[0-9a-f]{40}$/;
const sha256Pattern = /^[0-9a-f]{64}$/;
const c = (code) => String.fromCharCode(code);
const forbiddenComponentCharacters = new RegExp(`[${c(0)}-${c(0x1f)}${c(0x7f)}-${c(0x9f)}${c(0x2028)}${c(0x2029)}]`, "u");

function identity(oid, size, sha256) {
  return Object.freeze({ oid, size, sha256 });
}

// ---- Pinned identity pairs -----------------------------------------------------
//
// A generation is selected ONLY by the exact, content-verified identities of the
// workflow and runner present in the evaluated tree. Paths and metadata never
// select a generation.

const APPROVED_WORKFLOW = identity(
  "28347d7df463b9bc1570ee28faeb55afca541449",
  4408,
  "e4ea9a38010826f7587b20143b1adbd11d7e284f6a852ded41f159fd5e17a63a",
);
const G0_RUNNER = identity(
  "2c75bedd1958c82ab02126c312b8327d426de775",
  106470,
  "19a90f9cb0dbba414a9ac11dd3ff7337671e671976ae0c08e7f1f6ace927ba43",
);
// Runner v2. The release build replaces this single line with the exact identity
// of the approved runner-v2 Git object. While it is null, P1 does not exist and
// G1 can never be selected.
const G1_RUNNER = identity("e0e39c99e3f81b57d61070be3df94425884a9f06", 309349, "5beb714cdcb42b659da17239feb98d20b9cc936b6d5b1143ff37b6555d6c1a6a");
// Runner v2.2 (transition runner), recorded as the distinct pair P2. P1 stays recorded so that it remains a recovery target (rollback).
// The release build replaces this single line with the exact identity of the approved runner. While it is null, P2 does not exist.
const G1_RUNNER_2 = identity("cf947599f9f71008d517a3dfa566ecf2d74b0c21", 309903, "68be8a904eb4ba009eef012cf44dee3bd377a3ffaf6851a66e8bf62c3fc55565");
// Runner with one approved lockfile and the working build:web script, recorded as the distinct pair P3. P2 stays recorded as a recovery target.
// The release build replaces this single line with the exact identity of the approved runner. While it is null, P3 does not exist.
const G1_RUNNER_3 = identity("3b4c8f7ad4c0dcb91422abb6cdf06eceff391db6", 309796, "dfdc793f9fd79516fba77edf075bccbab1bd02e7426c4191da0ee41a38a35201");

// Runner that carries one temporary, expiring audit exception (GHSA-p4f5-76q4-ffq7, vite development server only), recorded as the distinct pair P4. P3 stays recorded as a recovery target.
// The release build replaces this single line with the exact identity of the approved runner. While it is null, P4 does not exist.
const G1_RUNNER_4 = identity("d9ca33f30ccff021056df6a980fc6d806a5d0575", 310211, "a8cd53bc439f2d2f1b713c8174ea34cbccbb5db762faa1bbb3fa0037e030fa69");

const GENERATIONS = Object.freeze({
  G0: Object.freeze({ id: "G0", paths: "documentation", content: "all" }),
  G1: Object.freeze({ id: "G1", paths: "implementation", content: "pinned" }),
});

const PAIRS = Object.freeze([
  Object.freeze({ pair: "P0", generation: "G0", workflow: APPROVED_WORKFLOW, runner: G0_RUNNER }),
  ...(G1_RUNNER === null ? [] : [Object.freeze({ pair: "P1", generation: "G1", workflow: APPROVED_WORKFLOW, runner: G1_RUNNER })]),
  ...(G1_RUNNER_2 === null ? [] : [Object.freeze({ pair: "P2", generation: "G1", workflow: APPROVED_WORKFLOW, runner: G1_RUNNER_2 })]),
  ...(G1_RUNNER_3 === null ? [] : [Object.freeze({ pair: "P3", generation: "G1", workflow: APPROVED_WORKFLOW, runner: G1_RUNNER_3 })]),
  ...(G1_RUNNER_4 === null ? [] : [Object.freeze({ pair: "P4", generation: "G1", workflow: APPROVED_WORKFLOW, runner: G1_RUNNER_4 })]),
]);

// Two pairs with the same runner would make generation selection ambiguous.
if (G1_RUNNER !== null && (G1_RUNNER.oid === G0_RUNNER.oid || G1_RUNNER.sha256 === G0_RUNNER.sha256)) {
  throw new Error("P1 must pin a runner distinct from the P0 runner");
}
if (G1_RUNNER_2 !== null && (G1_RUNNER === null || [G0_RUNNER, G1_RUNNER].some((other) => G1_RUNNER_2.oid === other.oid || G1_RUNNER_2.sha256 === other.sha256))) {
  throw new Error("P2 must pin a runner distinct from the P0 and P1 runners, and P1 must be pinned");
}
if (G1_RUNNER_3 !== null && (G1_RUNNER_2 === null || [G0_RUNNER, G1_RUNNER, G1_RUNNER_2].some((other) => G1_RUNNER_3.oid === other.oid || G1_RUNNER_3.sha256 === other.sha256))) {
  throw new Error("P3 must pin a runner distinct from the P0, P1 and P2 runners, and P2 must be pinned");
}

if (G1_RUNNER_4 !== null && (G1_RUNNER_3 === null || [G0_RUNNER, G1_RUNNER, G1_RUNNER_2, G1_RUNNER_3].some((other) => G1_RUNNER_4.oid === other.oid || G1_RUNNER_4.sha256 === other.sha256))) {
  throw new Error("P4 must pin a runner distinct from the P0, P1, P2 and P3 runners, and P3 must be pinned");
}

function sameIdentity(expected, oid, size, sha256) {
  return expected !== null && expected !== undefined &&
    oid === expected.oid && size === expected.size && sha256 === expected.sha256;
}

function pairFor(workflow, runner) {
  return PAIRS.find((entry) =>
    sameIdentity(entry.workflow, workflow.oid, workflow.size, workflow.sha256) &&
    sameIdentity(entry.runner, runner.oid, runner.size, runner.sha256)) ?? null;
}

function pairById(id) {
  return PAIRS.find((entry) => entry.pair === id) ?? null;
}

// ---- Path classes ----------------------------------------------------------------

function isGovernedDocumentation(path) {
  if (typeof path !== "string" || !path.startsWith("docs/")) return false;
  const components = path.split("/");
  if (components.length < 2) return false;
  for (const component of components) {
    if (component.length === 0 || component === "." || component === "..") return false;
    if (forbiddenComponentCharacters.test(component)) return false;
  }
  const file = components.at(-1);
  return file.length > 3 && file.endsWith(".md");
}

function documentationClass(path) {
  if (path === WORKFLOW_PATH) return "approved workflow";
  if (path === RUNNER_PATH) return "approved runner";
  if (isGovernedDocumentation(path)) return "governed documentation";
  return null;
}

const G1_ROOT_FILES = Object.freeze(new Set([
  "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc",
  "tsconfig.base.json", "tsconfig.json", "eslint.config.mjs", "prettier.config.mjs",
  ".prettierignore", "vitest.config.ts", "playwright.config.ts", "compose.yaml",
  ".gitignore", ".env.example", ".nvmrc",
]));

const APP_FILES = Object.freeze({
  "apps/api": new Set(["package.json", "tsconfig.json", "tsconfig.build.json"]),
  "apps/web": new Set(["package.json", "tsconfig.json", "index.html", "vite.config.ts"]),
});

const G1_SUBTREES = Object.freeze([
  { prefix: "apps/api/src/", extensions: [".ts"] },
  { prefix: "apps/api/test/", extensions: [".ts"] },
  { prefix: "apps/api/migrations/", extensions: [".ts", ".sql"] },
  { prefix: "apps/web/src/", extensions: [".ts", ".tsx", ".css", ".svg"] },
  { prefix: "apps/web/test/", extensions: [".ts", ".tsx"] },
  { prefix: "apps/web/public/", extensions: [".svg"] },
  { prefix: "tests/e2e/", extensions: [".ts"] },
  { prefix: "tests/integration/", extensions: [".ts"] },
  { prefix: "tests/mutation/", extensions: [".ts", ".json"] },
  { prefix: "tests/fixtures/", extensions: [".ts", ".json", ".sql"] },
  { prefix: "tools/", extensions: [".ts", ".md"] },
]);

const PACKAGE_NAME = /^[a-z][a-z0-9-]{1,39}$/;
const PACKAGE_FILES = new Set(["package.json", "tsconfig.json"]);
const PACKAGE_SUBTREES = Object.freeze([
  { dir: "src", extensions: [".ts"] },
  { dir: "test", extensions: [".ts"] },
]);

const SAFE_COMPONENT = /^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*$/;
const REFUSED_COMPONENTS = new Set(["node_modules", "dist", "build", "coverage", "out", "tmp"]);
const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;

function componentDefect(component) {
  if (!SAFE_COMPONENT.test(component)) return "unsafe path component";
  if (REFUSED_COMPONENTS.has(component.toLowerCase())) return "generated or dependency material";
  if (/^\.?env(?:\.|$)/i.test(component)) return "environment file";
  if (WINDOWS_RESERVED.test(component)) return "reserved Windows device name";
  return null;
}

function hasExtension(file, extensions) {
  return extensions.some((extension) => file.length > extension.length && file.endsWith(extension));
}

function implementationClass(path) {
  const documentation = documentationClass(path);
  if (documentation !== null) return documentation;
  if (typeof path !== "string" || path.length === 0 || path.length > G1_MAX_PATH_LENGTH) return null;
  if (G1_ROOT_FILES.has(path)) return "root configuration";

  const components = path.split("/");
  if (components.length > G1_MAX_DEPTH) return null;
  for (const component of components) {
    if (component.length === 0 || componentDefect(component) !== null) return null;
  }
  const file = components.at(-1);
  // Declaration files are refused (they would bypass type checking under skipLibCheck). TypeScript
  // treats "x.d.ts" and "x.d.<anything>.ts" as declarations, so any ".d." in the name is refused.
  if (/\.d\./i.test(file)) return null;
  // Test directories are recognised only at the subtree roots (tests/, apps/<app>/test/,
  // packages/<name>/test/). Elsewhere a test-like directory would be built as production code.
  if (components.some((c, i) => /^(?:tests?|_{2}tests_{2}|specs?)$/i.test(c) && !(i === 0 && c === "tests") &&
      !(i === 2 && c === "test" && (components[0] === "apps" || components[0] === "packages")))) return null;

  for (const [app, exact] of Object.entries(APP_FILES)) {
    if (path.startsWith(`${app}/`) && components.length === 3 && exact.has(file)) return "application configuration";
  }
  for (const rule of G1_SUBTREES) {
    if (path.startsWith(rule.prefix) && components.length > rule.prefix.split("/").length - 1 &&
        hasExtension(file, rule.extensions)) {
      return "implementation source";
    }
  }
  if (components[0] === "packages" && components.length >= 3 && PACKAGE_NAME.test(components[1])) {
    if (components.length === 3 && PACKAGE_FILES.has(file)) return "package configuration";
    for (const rule of PACKAGE_SUBTREES) {
      if (components[2] === rule.dir && components.length >= 4 && hasExtension(file, rule.extensions)) {
        return "implementation source";
      }
    }
  }
  return null;
}

function classify(generation, path) {
  return generation.paths === "implementation" ? implementationClass(path) : documentationClass(path);
}

// ---- Tree inspection under an already-selected generation -------------------------

function inspectTree(treeResponse, generation) {
  const defects = [];
  const files = [];
  const directories = [];
  const seen = new Set();
  const folded = new Map();

  if (!treeResponse || treeResponse.truncated !== false || !Array.isArray(treeResponse.tree)) {
    return { defects: ["Git returned missing, malformed, or truncated recursive tree metadata"], files };
  }
  if (generation.paths === "implementation" && treeResponse.tree.length > G1_MAX_ENTRIES) {
    return { defects: [`the tree has more than ${G1_MAX_ENTRIES} entries`], files };
  }

  for (const entry of treeResponse.tree) {
    const path = entry?.path;
    if (typeof path !== "string" || path.length === 0) {
      defects.push("Git returned an entry with a missing or malformed pathname");
      continue;
    }
    if (seen.has(path)) {
      defects.push(`${JSON.stringify(path)}: duplicate Git tree metadata is refused`);
      continue;
    }
    seen.add(path);
    const key = path.toLowerCase();
    if (folded.has(key)) {
      defects.push(`${JSON.stringify(path)}: collides case-insensitively with ${JSON.stringify(folded.get(key))}`);
      continue;
    }
    folded.set(key, path);

    if (entry.type === "tree" && entry.mode === TREE_MODE && oidPattern.test(entry.sha ?? "")) {
      directories.push(path);
      continue;
    }
    if (classify(generation, path) === null) {
      defects.push(`${JSON.stringify(path)}: unsupported path is refused without reading its object`);
      continue;
    }
    if (entry.mode !== APPROVED_MODE || entry.type !== "blob" || !oidPattern.test(entry.sha ?? "")) {
      defects.push(
        `${JSON.stringify(path)}: only an approved regular tracked blob is authorised; ` +
        `received mode=${JSON.stringify(entry.mode)} type=${JSON.stringify(entry.type)}`,
      );
      continue;
    }
    if (generation.paths === "implementation" && !PINNED_PATHS.includes(path)) {
      const limit = path === "pnpm-lock.yaml" ? G1_MAX_LOCKFILE_BYTES : G1_MAX_FILE_BYTES;
      if (!Number.isSafeInteger(entry.size) || entry.size < 0 || entry.size > limit) {
        defects.push(`${JSON.stringify(path)}: tree-reported size ${JSON.stringify(entry.size)} is missing or exceeds ${limit} bytes`);
        continue;
      }
    }
    files.push({ path, mode: entry.mode, type: entry.type, sha: entry.sha, size: entry.size });
  }

  for (const directory of directories) {
    if (!files.some((file) => file.path.startsWith(`${directory}/`))) {
      defects.push(`${JSON.stringify(directory)}: empty or unsupported Git tree is refused`);
    }
  }
  for (const required of PINNED_PATHS) {
    if (!files.some((file) => file.path === required)) {
      defects.push(`${JSON.stringify(required)}: required approved regular tracked blob is missing`);
    }
  }
  return { defects, files };
}

// The two pinned entries, located before any generation is known.
function pinnedEntries(treeResponse) {
  if (!treeResponse || treeResponse.truncated !== false || !Array.isArray(treeResponse.tree)) {
    throw new Error("Git returned missing, malformed, or truncated recursive tree metadata");
  }
  const result = {};
  for (const path of PINNED_PATHS) {
    const matches = treeResponse.tree.filter((entry) => entry?.path === path);
    if (matches.length !== 1 || matches[0].mode !== APPROVED_MODE || matches[0].type !== "blob" ||
        !oidPattern.test(matches[0].sha ?? "")) {
      throw new Error(`${JSON.stringify(path)}: exactly one approved regular tracked blob is required`);
    }
    result[path] = { path, mode: matches[0].mode, type: matches[0].type, sha: matches[0].sha, size: matches[0].size };
  }
  return result;
}

function decodeAndVerifyBlob(file, response) {
  if (!response || response.encoding !== "base64" || typeof response.content !== "string") {
    throw new Error(`${JSON.stringify(file.path)}: Git blob response is missing or malformed`);
  }
  if (response.sha !== file.sha) {
    throw new Error(`${JSON.stringify(file.path)}: Git blob identity disagrees with the commit tree`);
  }
  const compact = response.content.replace(/\s/g, "");
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compact)) {
    throw new Error(`${JSON.stringify(file.path)}: Git blob content is not valid base64`);
  }
  const bytes = Buffer.from(compact, "base64");
  if (bytes.length > MAX_BLOB_BYTES) {
    throw new Error(`${JSON.stringify(file.path)}: blob exceeds the controlled size limit`);
  }
  if (response.size !== bytes.length) {
    throw new Error(`${JSON.stringify(file.path)}: Git blob size disagrees with decoded bytes`);
  }
  const gitOid = createHash("sha1")
    .update(Buffer.from(`blob ${bytes.length}\0`, "utf8"))
    .update(bytes)
    .digest("hex");
  if (gitOid !== file.sha) {
    throw new Error(`${JSON.stringify(file.path)}: decoded bytes do not reproduce the Git blob identity`);
  }
  return {
    bytes,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
}

function isIdentity(value) {
  return value !== null && typeof value === "object" &&
    oidPattern.test(value.oid ?? "") && Number.isSafeInteger(value.size) && value.size > 0 &&
    sha256Pattern.test(value.sha256 ?? "");
}

module.exports = {
  APPROVED_WORKFLOW,
  GENERATIONS,
  MAX_TOTAL_BYTES,
  PAIRS,
  PINNED_PATHS,
  RUNNER_PATH,
  WORKFLOW_PATH,
  decodeAndVerifyBlob,
  documentationClass,
  implementationClass,
  inspectTree,
  isGovernedDocumentation,
  isIdentity,
  pairById,
  pairFor,
  pinnedEntries,
  sameIdentity,
};
