"use strict";

const { createHash } = require("node:crypto");
const { PAIRS, isIdentity, pairById, sameIdentity } = require("./policy");

// Authorisations are Azure application settings writable only through Azure
// RBAC on the Function App. They are temporary and single-purpose; they are
// never the state that activates a generation (see index.js, "Generation
// selection"). An absent, malformed, expired or non-matching authorisation has
// no effect, and evaluation continues on the normal path, which fails closed.
const TRANSITION_SETTING = "CPTV_TRANSITION_AUTHORISATION";
const RECOVERY_SETTING = "CPTV_RECOVERY_AUTHORISATION";
const MAX_WINDOW_SECONDS = 2 * 60 * 60;
const CLOCK_SKEW_SECONDS = 60;
const FIELDS = Object.freeze([
  "version", "purpose", "repository", "pull_request", "head_sha", "generation",
  "workflow", "runner", "issued_at", "expires_at",
]);
const oidPattern = /^[0-9a-f]{40}$/;

function sameKeys(value, keys) {
  const own = Object.keys(value).sort();
  const expected = [...keys].sort();
  return own.length === expected.length && own.every((key, index) => key === expected[index]);
}

function identityOnly(value) {
  return isIdentity(value) && sameKeys(value, ["oid", "size", "sha256"]);
}

// Exact UTC second: must round-trip, so impossible dates and hour 24 are refused.
function exactTimestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return NaN;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return NaN;
  return new Date(ms).toISOString().replace(".000Z", "Z") === value ? ms : NaN;
}

function samePair(pair, value) {
  return pair !== null && pair.generation === value.generation &&
    sameIdentity(pair.workflow, value.workflow.oid, value.workflow.size, value.workflow.sha256) &&
    sameIdentity(pair.runner, value.runner.oid, value.runner.size, value.runner.sha256);
}

// Returns { authorisation, digest } or { error }. `now` is milliseconds.
function parseAuthorisation(raw, purpose, repository, now) {
  if (typeof raw !== "string" || raw.length === 0) return { error: "absent" };
  if (raw.length > 4096) return { error: "authorisation exceeds 4096 characters" };
  let value;
  try { value = JSON.parse(raw); } catch { return { error: "authorisation is not valid JSON" }; }
  if (value === null || typeof value !== "object" || Array.isArray(value) || !sameKeys(value, FIELDS)) {
    return { error: "authorisation does not have exactly the required fields" };
  }
  // Canonical form: rejects duplicate keys, reordering and whitespace, so the
  // text Ali reviewed is exactly the value enforced.
  const canonical = JSON.stringify(Object.fromEntries(FIELDS.map((field) => [field, value[field]])));
  if (raw !== canonical) return { error: "authorisation is not in canonical form" };
  if (value.version !== 1) return { error: "unsupported authorisation version" };
  if (value.purpose !== purpose) return { error: `authorisation purpose is not ${purpose}` };
  if (value.repository !== repository) return { error: "authorisation is for a different repository" };
  if (!Number.isSafeInteger(value.pull_request) || value.pull_request < 1) return { error: "invalid pull_request" };
  if (!oidPattern.test(value.head_sha ?? "")) return { error: "invalid head_sha" };
  if (!identityOnly(value.workflow) || !identityOnly(value.runner)) return { error: "invalid workflow or runner identity" };
  const issued = exactTimestamp(value.issued_at);
  const expires = exactTimestamp(value.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires)) {
    return { error: "issued_at and expires_at must be exact UTC timestamps to the second" };
  }
  const windowSeconds = (expires - issued) / 1000;
  if (windowSeconds <= 0 || windowSeconds > MAX_WINDOW_SECONDS) {
    return { error: `authorisation window must be greater than 0 and at most ${MAX_WINDOW_SECONDS} seconds` };
  }
  if (now < issued - CLOCK_SKEW_SECONDS * 1000) return { error: "authorisation is not yet valid" };
  if (now >= expires) return { error: "authorisation has expired" };

  let pair;
  if (purpose === "transition") {
    // The only authorisable transition is P0 -> P1, and P1 must be pinned in
    // this release. The authorisation must name P1's exact identities.
    pair = pairById("P1");
    if (value.generation !== "G1" || !samePair(pair, value)) {
      return { error: "transition authorisation must name the pinned P1 identities" };
    }
  } else if (purpose === "recovery") {
    pair = PAIRS.find((entry) => samePair(entry, value)) ?? null;
    if (pair === null) return { error: "recovery target is not a recorded identity pair" };
  } else {
    return { error: "unknown purpose" };
  }

  const digest = createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 16);
  return { authorisation: Object.freeze({ ...value, pair: pair.pair }), digest };
}

function readAuthorisation(setting, purpose, repository, now = Date.now()) {
  return parseAuthorisation(process.env[setting], purpose, repository, now);
}

function bindsTo(authorisation, prNumber, headSha) {
  return authorisation.pull_request === prNumber && authorisation.head_sha === headSha;
}

module.exports = {
  FIELDS,
  MAX_WINDOW_SECONDS,
  RECOVERY_SETTING,
  TRANSITION_SETTING,
  bindsTo,
  parseAuthorisation,
  readAuthorisation,
};
