"use strict";

const { createHmac, timingSafeEqual } = require("node:crypto");
const { setTimeout: sleep } = require("node:timers/promises");
const { appJwt } = require("./github-auth");
const {
  APPROVED_WORKFLOW,
  GENERATIONS,
  MAX_TOTAL_BYTES,
  PINNED_PATHS,
  RUNNER_PATH,
  WORKFLOW_PATH,
  decodeAndVerifyBlob,
  inspectTree,
  pairFor,
  pinnedEntries,
  sameIdentity,
} = require("./policy");
const {
  RECOVERY_SETTING,
  TRANSITION_SETTING,
  bindsTo,
  readAuthorisation,
} = require("./authorisation");

const CHECK_NAME = "trusted-repository-boundary";
const API = "https://api.github.com";
const oidPattern = /^[0-9a-f]{40}$/;

const DEFAULT_BRANCH = "main";
const WORKFLOW_FILE = "repository-control-gates.yml";
const WORKFLOW_ID = 334736452;
const WORKFLOW_EVENT = "repository_dispatch";
const WORKFLOW_ACTOR = "coreplatform-trusted-verifier[bot]";
const EXPECTED_JOBS = Object.freeze([
  "validate-dispatch", "formatting", "linting", "strict-typecheck",
  "unit-tests", "integration-tests", "e2e-tests", "secret-scan",
  "dependency-policy", "network-policy",
]);
const RUN_TITLE = /^trusted-boundary-pr-([1-9][0-9]*)-head-([0-9a-f]{40})-merge-([0-9a-f]{40})$/;

const MERGE_SHA_STABILITY_DELAY_MS = 2000;
// Longer than the longest bounded gate run, so a running check is never
// declared stale while its workflow can still complete.
const STALE_RUN_MS = 90 * 60 * 1000;

function requiredEnvironment() {
  const names = [
    "GITHUB_APP_ID",
    "GITHUB_INSTALLATION_ID",
    "GITHUB_OWNER",
    "GITHUB_REPOSITORY",
    "GITHUB_WEBHOOK_SECRET",
    "GITHUB_APP_PRIVATE_KEY",
  ];
  const values = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  for (const [name, value] of Object.entries(values)) {
    if (typeof value !== "string" || value.length === 0) throw new Error(`missing application setting ${name}`);
  }
  if (!/^\d+$/.test(values.GITHUB_APP_ID) || !/^\d+$/.test(values.GITHUB_INSTALLATION_ID)) {
    throw new Error("GitHub App and installation identifiers must be decimal integers");
  }
  return values;
}

function rawRequestBody(req) {
  if (Buffer.isBuffer(req.rawBody)) return req.rawBody;
  if (typeof req.rawBody === "string") return Buffer.from(req.rawBody, "utf8");
  throw new Error("Azure did not provide the raw webhook request bytes");
}

function verifyWebhook(req, body, secret) {
  const supplied = req.headers?.["x-hub-signature-256"] ?? req.headers?.["X-Hub-Signature-256"];
  if (typeof supplied !== "string" || !/^sha256=[0-9a-f]{64}$/.test(supplied)) return false;
  const expected = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
  const left = Buffer.from(supplied, "ascii");
  const right = Buffer.from(expected, "ascii");
  return left.length === right.length && timingSafeEqual(left, right);
}

// A transient GitHub or network condition. It is never a policy verdict: the caller reports a
// retryable infrastructure outcome and never a missing pair, a rejection or a success.
class InfrastructureError extends Error {}

const RETRY_ATTEMPTS = 3;
const RETRY_BASE_MS = 500;
const RETRY_MAX_WAIT_MS = 5000;

function retryWait(response, attempt) {
  const header = Number(response?.headers?.get?.("retry-after"));
  return Number.isFinite(header) && header >= 0 ? Math.min(header * 1000, RETRY_MAX_WAIT_MS) : RETRY_BASE_MS * 2 ** attempt;
}

async function github(path, { method = "GET", token, body } = {}) {
  for (let attempt = 0; ; attempt++) {
    let response;
    try {
      response = await fetch(`${API}${path}`, {
        method,
        signal: AbortSignal.timeout(20_000),
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "User-Agent": "coreplatform-trusted-verifier/13.0",
          "X-GitHub-Api-Version": "2022-11-28",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (error) {
      if (attempt + 1 >= RETRY_ATTEMPTS) throw new InfrastructureError(`GitHub API unreachable after ${RETRY_ATTEMPTS} attempts: ${error?.name ?? "error"}`);
      await sleep(RETRY_BASE_MS * 2 ** attempt);
      continue;
    }
    const text = await response.text();
    const retryable = response.status === 429 || response.status >= 500 ||
      (response.status === 403 && (response.headers?.get?.("x-ratelimit-remaining") === "0" ||
        response.headers?.get?.("retry-after") != null || /secondary rate limit/i.test(text)));
    if (retryable) {
      if (attempt + 1 >= RETRY_ATTEMPTS) throw new InfrastructureError(`GitHub API HTTP ${response.status} after ${RETRY_ATTEMPTS} attempts`);
      await sleep(retryWait(response, attempt));
      continue;
    }
    let data = null;
    if (text.length > 0) {
      try { data = JSON.parse(text); } catch { throw new InfrastructureError(`GitHub returned non-JSON HTTP ${response.status}`); }
    }
    if (!response.ok) {
      const message = typeof data?.message === "string" ? data.message : "request failed";
      throw new Error(`GitHub API HTTP ${response.status}: ${message}`);
    }
    return data;
  }
}

function rethrowInfrastructure(error) {
  if (error instanceof InfrastructureError) throw error;
}

async function installationToken(settings) {
  const jwt = appJwt(settings.GITHUB_APP_ID, settings.GITHUB_APP_PRIVATE_KEY);
  const result = await github(`/app/installations/${settings.GITHUB_INSTALLATION_ID}/access_tokens`, {
    method: "POST",
    token: jwt,
    body: {},
  });
  if (typeof result?.token !== "string" || result.token.length === 0) {
    throw new Error("GitHub did not return an installation access token");
  }
  return result.token;
}

// ---- Correlation -------------------------------------------------------------------
//
// external_id records what was evaluated and on what basis:
//   v13:P0:pr:N:head:H:merge:M          normal change keeping pair P0 (G0)
//   v13:P1:pr:N:head:H:merge:M          normal change keeping pair P1 (G1)
//   v13:P2:pr:N:head:H:merge:M          normal change keeping pair P2 (G1)
//   v13:P3:pr:N:head:H:merge:M          normal change keeping pair P3 (G1)
//   v13:P4:pr:N:head:H:merge:M          normal change keeping pair P4 (G1)
//   v13:T.DIGEST:pr:N:head:H:merge:M    P0 -> P1 under one transition authorisation
//   v13:R.DIGEST:pr:N:head:H:merge:M    recovery to a recorded pair, no dispatch
//   v13:X:pr:N:head:H:merge:M           rejected before dispatch
//   v11:pr:N:head:H:merge:M             in-flight checks started by v12 (treated as P0)
// DIGEST is the first 16 hex characters of the SHA-256 of the exact setting value.

function correlationId(kind, prNumber, headSha, mergeSha) {
  return `v13:${kind}:pr:${prNumber}:head:${headSha}:merge:${mergeSha}`;
}

const CORRELATION = /^(?:v13:(P0|P1|P2|P3|P4|T\.[0-9a-f]{16}|R\.[0-9a-f]{16}|X|I)|(v11)):pr:([1-9][0-9]*):head:([0-9a-f]{40}):merge:([0-9a-f]{40})$/;

function parseCorrelation(externalId) {
  const match = CORRELATION.exec(externalId ?? "");
  if (!match) return null;
  return {
    kind: match[2] === "v11" ? "P0" : match[1],
    prNumber: Number(match[3]),
    headSha: match[4],
    mergeSha: match[5],
  };
}

function awaitsWorkflow(kind) {
  return kind === "P0" || kind === "P1" || kind === "P2" || kind === "P3" || kind === "P4" || kind.startsWith("T.");
}

async function createCheck(owner, repo, sha, externalId, token) {
  return github(`/repos/${owner}/${repo}/check-runs`, {
    method: "POST",
    token,
    body: {
      name: CHECK_NAME,
      head_sha: sha,
      external_id: externalId,
      status: "in_progress",
      started_at: new Date().toISOString(),
      output: {
        title: "Trusted repository boundary verification started",
        summary: "Inspecting the Git tree and blob objects of the evaluated commit through the GitHub API without checking out or executing pull-request content.",
      },
    },
  });
}

async function finishCheck(owner, repo, id, token, conclusion, title, summary) {
  return github(`/repos/${owner}/${repo}/check-runs/${id}`, {
    method: "PATCH",
    token,
    body: {
      status: "completed",
      conclusion,
      completed_at: new Date().toISOString(),
      output: { title: title.slice(0, 255), summary: summary.slice(0, 65000) },
    },
  });
}

const CHECK_RUN_PAGES = 10;

async function existingCheckRuns(owner, repo, sha, ownAppId, token) {
  const runs = [];
  for (let page = 1; ; page++) {
    const response = await github(
      `/repos/${owner}/${repo}/commits/${sha}/check-runs?check_name=${encodeURIComponent(CHECK_NAME)}&app_id=${ownAppId}&filter=all&per_page=100&page=${page}`,
      { token },
    );
    const batch = Array.isArray(response?.check_runs) ? response.check_runs : [];
    runs.push(...batch);
    if (batch.length < 100) break;
    // Fail closed rather than decide on a partial listing.
    if (page >= CHECK_RUN_PAGES) throw new InfrastructureError("too many check runs to list completely");
  }
  return runs.filter((run) => run?.app?.id === ownAppId && run?.name === CHECK_NAME);
}

function isFresh(run) {
  const started = Date.parse(run.started_at);
  return !Number.isFinite(started) || Date.now() - started < STALE_RUN_MS;
}

function idempotencyOutcome(existingRuns, externalId) {
  const correlated = existingRuns.filter((run) => run.external_id === externalId);
  if (correlated.some((run) => run.status === "completed" && run.conclusion === "success")) return "already-succeeded";
  if (correlated.some((run) => run.status === "in_progress" && isFresh(run))) return "already-in-progress";
  return "proceed";
}

async function finishStaleRuns(owner, repo, runs, token) {
  for (const run of runs) {
    if (run.status !== "in_progress" || isFresh(run)) continue;
    if (!Number.isSafeInteger(run.id) || run.id < 1) throw new Error("stale check run has invalid id");
    await finishCheck(owner, repo, run.id, token, "failure", "Trusted verifier invocation expired",
      "The previous verifier invocation did not complete. A new invocation will inspect the evaluated commit.");
  }
}

async function mapConcurrent(items, limit, operation) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (true) {
      const index = next;
      next += 1;
      if (index >= items.length) return;
      results[index] = await operation(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, Math.max(items.length, 1)) }, () => worker()));
  return results;
}

// ---- Pull request snapshot (v12 behaviour) ---------------------------------------------

async function fetchAndValidatePR(owner, repo, number, expectedHeadSha, token) {
  const current = await github(`/repos/${owner}/${repo}/pulls/${number}`, { token });
  if (current?.base?.repo?.full_name !== `${owner}/${repo}`) {
    throw new Error(`fetched pull request belongs to ${JSON.stringify(current?.base?.repo?.full_name ?? null)}, not the authorised repository`);
  }
  if (current?.number !== number) throw new Error("fetched pull request number disagrees with the triggering event");
  if (current?.head?.sha !== expectedHeadSha) {
    throw new Error("fetched head commit disagrees with the associated pull request's reported head commit");
  }
  if (current?.head?.repo?.full_name !== `${owner}/${repo}`) {
    throw new Error("pull requests from fork repositories are not authorised for trusted workflow dispatch");
  }
  if (current?.base?.ref !== DEFAULT_BRANCH) {
    throw new Error(`pull request base branch is ${JSON.stringify(current?.base?.ref ?? null)}, not main`);
  }
  if (current?.state !== "open") throw new Error(`pull request is not open (state=${JSON.stringify(current?.state ?? null)})`);
  if (!oidPattern.test(current?.merge_commit_sha ?? "")) throw new Error("pull request merge_commit_sha is missing or malformed");
  return current;
}

function crossValidateHeadRepository(candidate, current) {
  const candidateHeadRepo = candidate.head?.repo?.name ?? null;
  const fetchedHeadRepo = current.head?.repo?.name ?? null;
  if (candidateHeadRepo !== fetchedHeadRepo) {
    throw new Error(`pull request head repository ${JSON.stringify(candidateHeadRepo)} disagrees with the freshly fetched pull request's ${JSON.stringify(fetchedHeadRepo)}`);
  }
  return current;
}

async function fetchAndCrossValidatePR(owner, repo, candidate, token) {
  const current = await fetchAndValidatePR(owner, repo, candidate.number, candidate.head?.sha, token);
  if (candidate.head?.repo?.name !== undefined) crossValidateHeadRepository(candidate, current);
  return current;
}

async function fetchMergeSnapshot(owner, repo, candidate, token) {
  const first = await fetchAndCrossValidatePR(owner, repo, candidate, token);
  await sleep(MERGE_SHA_STABILITY_DELAY_MS);
  const second = await fetchAndCrossValidatePR(owner, repo, candidate, token);
  return { stable: first.merge_commit_sha === second.merge_commit_sha, pr: second, mergeSha: second.merge_commit_sha };
}

// ---- Commit evaluation -------------------------------------------------------------------

async function mainHead(owner, repo, token) {
  const ref = await github(`/repos/${owner}/${repo}/git/ref/heads/${DEFAULT_BRANCH}`, { token });
  if (ref?.object?.type !== "commit" || !oidPattern.test(ref?.object?.sha ?? "")) {
    throw new Error("default branch reference is missing or malformed");
  }
  return ref.object.sha;
}

async function fetchTree(owner, repo, commitSha, token) {
  const commit = await github(`/repos/${owner}/${repo}/git/commits/${commitSha}`, { token });
  if (!oidPattern.test(commit?.tree?.sha ?? "")) throw new Error("commit response has no valid root tree identity");
  const tree = await github(`/repos/${owner}/${repo}/git/trees/${commit.tree.sha}?recursive=1`, { token });
  return { commit, tree };
}

// Content verification of blobs, shared across the base and merge evaluations of
// one invocation. Keyed by Git object id; every result reproduces that id.
function blobVerifier(owner, repo, token) {
  const cache = new Map();
  return (file) => {
    if (!cache.has(file.sha)) {
      cache.set(file.sha, github(`/repos/${owner}/${repo}/git/blobs/${file.sha}`, { token })
        .then((response) => decodeAndVerifyBlob(file, response)));
    }
    return cache.get(file.sha);
  };
}

function failWith(message, files) {
  return Object.assign(new Error(message), { files });
}

// Generation selection. The pair is derived from the exact bytes of the two
// pinned files in the evaluated tree and nothing else; only then is that pair's
// generation policy applied to the rest of the tree.
async function evaluateCommit(owner, repo, sha, token, verifyBlob, { pairOnly = false } = {}) {
  const { commit, tree } = await fetchTree(owner, repo, sha, token);
  let pinned;
  try { pinned = pinnedEntries(tree); } catch (error) { rethrowInfrastructure(error); throw failWith(error.message, []); }
  const pinnedFiles = PINNED_PATHS.map((path) => pinned[path]);
  const identities = {};
  for (const file of pinnedFiles) {
    let result;
    try { result = await verifyBlob(file); } catch (error) { rethrowInfrastructure(error); throw failWith(error.message, pinnedFiles); }
    identities[file.path] = { oid: file.sha, size: result.bytes.length, sha256: result.sha256 };
  }
  const pair = pairFor(identities[WORKFLOW_PATH], identities[RUNNER_PATH]);
  if (pair === null) {
    throw failWith(
      `the workflow ${identities[WORKFLOW_PATH].oid} and runner ${identities[RUNNER_PATH].oid} are not a recorded identity pair`,
      pinnedFiles,
    );
  }
  if (pairOnly) return { commit, tree, pair };

  const generation = GENERATIONS[pair.generation];
  const inspected = inspectTree(tree, generation);
  if (inspected.defects.length > 0) throw failWith(inspected.defects.join("\n"), inspected.files);
  const others = inspected.files.filter((file) => !PINNED_PATHS.includes(file.path));
  const contentChecked = generation.content === "all" ? others : [];
  let checkedBytes;
  try {
    checkedBytes = await mapConcurrent(contentChecked, 8, async (file) => (await verifyBlob(file)).bytes.length);
  } catch (error) {
    rethrowInfrastructure(error);
    throw failWith(error.message, inspected.files);
  }
  const pinnedBytes = PINNED_PATHS.reduce((sum, path) => sum + identities[path].size, 0);
  const metadataBytes = others.filter((file) => !contentChecked.includes(file)).reduce((sum, file) => sum + file.size, 0);
  const bytes = pinnedBytes + checkedBytes.reduce((sum, size) => sum + size, 0) + metadataBytes;
  if (bytes > MAX_TOTAL_BYTES) throw failWith("approved blobs exceed the controlled total size limit", inspected.files);
  return {
    commit, tree, pair, generation,
    files: inspected.files,
    fileCount: inspected.files.length,
    contentVerified: PINNED_PATHS.length + contentChecked.length,
    bytes,
  };
}

function requireMergeParents(merge, baseSha, headSha) {
  const parents = (merge.commit?.parents ?? []).map((parent) => parent?.sha);
  if (parents.length !== 2 || parents[0] !== baseSha || parents[1] !== headSha) {
    throw failWith("the evaluated merge commit is not exactly [current main head, pull request head]; update the pull request or re-trigger", merge.files);
  }
}

// base: { pair } for the live main head, or null when main carries no recorded pair.
function decide(base, merge, transition, prNumber, headSha) {
  const from = base?.pair.pair;
  const to = merge.pair.pair;
  if (base === null) {
    return { error: "main does not carry a recorded workflow and runner pair; only an authorised recovery can proceed" };
  }
  if (from === to) {
    return { kind: to, basis: `pair ${to} (${merge.pair.generation}) on main and in the candidate` };
  }
  if (from === "P0" && to === "P1") {
    if (transition.authorisation && bindsTo(transition.authorisation, prNumber, headSha)) {
      return {
        kind: `T.${transition.digest}`,
        basis: `P0 to P1 under transition authorisation ${transition.digest}, expires ${transition.authorisation.expires_at}`,
      };
    }
    const why = transition.error && transition.error !== "absent" ? ` (${transition.error})` : "";
    return { error: `moving main from P0 to P1 requires Ali's transition authorisation for this exact pull request and head${why}` };
  }
  return { error: `changing the pinned pair from ${from} to ${to} is not a normal change; only an authorised recovery can restore a recorded pair` };
}

async function dispatchVerifiedWorkflow(owner, repo, pr, mergeSha, token) {
  if (!Number.isSafeInteger(pr?.number) || pr.number < 1 || !oidPattern.test(pr?.head?.sha ?? "") || !oidPattern.test(mergeSha)) {
    throw new Error("verified workflow dispatch metadata is malformed");
  }
  await github(`/repos/${owner}/${repo}/dispatches`, {
    method: "POST",
    token,
    body: {
      event_type: "trusted_repository_boundary",
      client_payload: { pull_request: pr.number, head_sha: pr.head.sha, evaluated_sha: mergeSha },
    },
  });
}

// ---- Workflow run identity ------------------------------------------------------------------

function parseRunTitle(title) {
  const match = RUN_TITLE.exec(title ?? "");
  if (!match) throw new Error("workflow run title does not contain a valid trusted correlation identity");
  return { prNumber: Number(match[1]), headSha: match[2], mergeSha: match[3] };
}

async function verifyExecutedWorkflow(owner, repo, run, token) {
  if (run?.head_branch !== DEFAULT_BRANCH || !oidPattern.test(run?.head_sha ?? "") || run?.workflow_id !== WORKFLOW_ID) {
    throw new Error("workflow run did not execute the registered workflow from the default branch at an identifiable commit");
  }
  const workflow = await github(`/repos/${owner}/${repo}/actions/workflows/${WORKFLOW_FILE}`, { token });
  if (workflow?.id !== WORKFLOW_ID || workflow?.path !== WORKFLOW_PATH || workflow?.state !== "active") {
    throw new Error("workflow run does not belong to the registered trusted workflow");
  }
  const content = await github(`/repos/${owner}/${repo}/contents/${WORKFLOW_PATH}?ref=${run.head_sha}`, { token });
  if (content?.type !== "file" || content?.path !== WORKFLOW_PATH || !oidPattern.test(content?.sha ?? "")) {
    throw new Error("executed workflow definition could not be read at the run commit");
  }
  const result = decodeAndVerifyBlob(
    { path: WORKFLOW_PATH, sha: content.sha },
    { sha: content.sha, encoding: content.encoding, content: content.content, size: content.size },
  );
  if (!sameIdentity(APPROVED_WORKFLOW, content.sha, result.bytes.length, result.sha256)) {
    throw new Error(`executed workflow identity is not approved; oid=${content.sha} sha256=${result.sha256}`);
  }
}

async function fetchAndVerifyWorkflowRun(owner, repo, webhookRun, token) {
  if (!Number.isSafeInteger(webhookRun?.id) || webhookRun.id < 1) throw new Error("workflow_run id is missing or malformed");
  const run = await github(`/repos/${owner}/${repo}/actions/runs/${webhookRun.id}`, { token });
  if (run?.id !== webhookRun.id || run?.path !== WORKFLOW_PATH ||
      run?.event !== WORKFLOW_EVENT || run?.status !== "completed" ||
      run?.repository?.full_name !== `${owner}/${repo}` ||
      run?.head_repository?.full_name !== `${owner}/${repo}` ||
      run?.actor?.login !== WORKFLOW_ACTOR ||
      run?.triggering_actor?.login !== WORKFLOW_ACTOR ||
      run?.name !== run?.display_title) {
    throw new Error("completed workflow run metadata is not the authorised trusted workflow execution");
  }
  await verifyExecutedWorkflow(owner, repo, run, token);
  const identity = parseRunTitle(run.display_title);
  const jobsResponse = await github(`/repos/${owner}/${repo}/actions/runs/${run.id}/jobs?filter=latest&per_page=100`, { token });
  const jobs = Array.isArray(jobsResponse?.jobs) ? jobsResponse.jobs : [];
  const names = jobs.map((job) => job?.name).sort();
  const expected = [...EXPECTED_JOBS].sort();
  if (jobsResponse?.total_count !== EXPECTED_JOBS.length || jobs.length !== EXPECTED_JOBS.length ||
      JSON.stringify(names) !== JSON.stringify(expected)) {
    throw new Error("trusted workflow did not report the exact required job set");
  }
  const failed = jobs.filter((job) => job?.status !== "completed" || job?.conclusion !== "success");
  const cancelled = run.conclusion === "cancelled" || jobs.some((job) => job?.conclusion === "cancelled");
  return { run, identity, jobs, cancelled, passed: run.conclusion === "success" && failed.length === 0, failed };
}

// ---- Diagnostics --------------------------------------------------------------------------------

function formatIdentity(files, targetPath) {
  const found = (files ?? []).find((file) => file.path === targetPath);
  return found ? `mode=${found.mode} type=${found.type} blob=${found.sha}` : "not present in the evaluated tree";
}

function buildDiagnostic({ prNumber, evaluatedSha, files, reason, basis }) {
  return [
    `Pull request: #${prNumber}`,
    `Evaluated commit: ${evaluatedSha}`,
    `Basis: ${basis ?? "none"}`,
    `Workflow (${WORKFLOW_PATH}): ${formatIdentity(files, WORKFLOW_PATH)}`,
    `Runner (${RUNNER_PATH}): ${formatIdentity(files, RUNNER_PATH)}`,
    `Reason: ${reason}`,
  ].join("\n");
}

function repositoryName(settings) {
  return `${settings.GITHUB_OWNER}/${settings.GITHUB_REPOSITORY}`;
}

// ---- Recovery ----------------------------------------------------------------------------------------
//
// Concludes the required check WITHOUT dispatching the workflow, so it works when
// the workflow on main cannot execute, and when main carries no recorded pair.
// Applies only when a valid recovery authorisation binds this repository, pull
// request and exact head; the merge snapshot is stable; the merge commit is exactly
// [live main head, PR head]; the merge tree carries the authorised recorded pair
// and satisfies that pair's generation policy; and, apart from the two pinned
// files, the merge tree equals the live main tree entry for entry.

function blobEntries(tree) {
  const map = new Map();
  for (const entry of tree?.tree ?? []) {
    if (entry?.type === "tree") continue;
    map.set(entry.path, `${entry.mode}:${entry.type}:${entry.sha}`);
  }
  return map;
}

function nonPinnedDifferences(baseTree, mergeTree) {
  const base = blobEntries(baseTree);
  const merge = blobEntries(mergeTree);
  const differences = [];
  for (const path of new Set([...base.keys(), ...merge.keys()])) {
    if (!PINNED_PATHS.includes(path) && base.get(path) !== merge.get(path)) differences.push(path);
  }
  return differences;
}

async function recover(context) {
  const { owner, repo, snapshot, main, recovery, settings, token, verifyBlob } = context;
  const { authorisation, digest } = recovery;
  const ownAppId = Number(settings.GITHUB_APP_ID);
  const { pr, mergeSha } = snapshot;
  const headSha = pr.head.sha;
  if (!snapshot.stable) {
    return { status: 202, body: "pull request merge commit is not yet stable; recovery will be evaluated on a later delivery" };
  }
  const externalId = correlationId(`R.${digest}`, pr.number, headSha, mergeSha);
  const existing = await existingCheckRuns(owner, repo, headSha, ownAppId, token);
  const idempotent = idempotencyOutcome(existing, externalId);
  if (idempotent === "already-succeeded") {
    return { status: 200, jsonBody: { accepted: true, idempotent: true, recovery: true, pull_request: pr.number, head: headSha, merge: mergeSha } };
  }
  if (idempotent === "already-in-progress") return { status: 202, body: "recovery evaluation is already in progress" };
  await finishStaleRuns(owner, repo, existing, token);
  const check = await createCheck(owner, repo, headSha, externalId, token);
  const basis = `recovery authorisation ${digest} to recorded pair ${authorisation.pair}, expires ${authorisation.expires_at}`;
  try {
    const merge = await evaluateCommit(owner, repo, mergeSha, token, verifyBlob);
    if (merge.pair.pair !== authorisation.pair) {
      throw failWith(`the merge tree carries pair ${merge.pair.pair}, not the authorised ${authorisation.pair}`, merge.files);
    }
    requireMergeParents(merge, main, headSha);
    const { tree: baseTree } = await fetchTree(owner, repo, main, token);
    if (baseTree?.truncated !== false || !Array.isArray(baseTree?.tree)) {
      throw failWith("main tree metadata is missing or truncated", merge.files);
    }
    const differences = nonPinnedDifferences(baseTree, merge.tree);
    if (differences.length > 0) {
      throw failWith(`recovery may change only the pinned workflow and runner; also changed: ${differences.slice(0, 20).join(", ")}`, merge.files);
    }
    await finishCheck(owner, repo, check.id, token, "success", "Trusted repository boundary accepted by recovery",
      buildDiagnostic({ prNumber: pr.number, evaluatedSha: mergeSha, files: merge.files, basis,
        reason: "the merge tree restores a recorded identity pair and is otherwise identical to main; concluded without dispatching the trusted workflow" }));
    return { status: 200, jsonBody: { accepted: true, recovery: true, pull_request: pr.number, head: headSha, merge: mergeSha } };
  } catch (error) {
    if (error instanceof InfrastructureError) {
      await finishCheck(owner, repo, check.id, token, "cancelled", "Trusted verifier infrastructure error (retryable)",
        `A GitHub or network condition prevented the recovery evaluation. No policy decision was made. Detail: ${error.message}`);
      return { status: 503, body: "retryable infrastructure error; no policy decision was made" };
    }
    await finishCheck(owner, repo, check.id, token, "failure", "Trusted repository boundary recovery rejected",
      buildDiagnostic({ prNumber: pr.number, evaluatedSha: mergeSha, files: error.files ?? null, basis, reason: error.message }));
    return { status: 422, body: "trusted repository boundary rejected the recovery candidate" };
  }
}

// ---- Normal evaluation ----------------------------------------------------------------------------------

// Evaluates base and merge and decides the basis. Never throws for an expected
// rejection: returns { decision, merge } or { error, files }.
async function evaluateCandidate({ owner, repo, pr, mergeSha, main, settings, token, verifyBlob }) {
  let merge;
  try {
    merge = await evaluateCommit(owner, repo, mergeSha, token, verifyBlob);
    requireMergeParents(merge, main, pr.head.sha);
  } catch (error) {
    rethrowInfrastructure(error);
    return { error: error.message, files: error.files ?? null };
  }
  let base;
  try {
    base = await evaluateCommit(owner, repo, main, token, verifyBlob, { pairOnly: true });
  } catch (error) {
    rethrowInfrastructure(error);
    base = null;
  }
  const transition = readAuthorisation(TRANSITION_SETTING, "transition", repositoryName(settings));
  const decision = decide(base, merge, transition, pr.number, pr.head.sha);
  if (decision.error) return { error: decision.error, files: merge.files };
  return { decision, merge };
}

async function beginVerification(candidate, settings, token) {
  try {
    return await beginVerificationInner(candidate, settings, token);
  } catch (error) {
    if (!(error instanceof InfrastructureError)) throw error;
    return reportInfrastructure(settings, token, candidate, error);
  }
}

// Publishes a cancelled check with an explicit retryable-infrastructure title (never a policy
// verdict), best effort, and answers 503 so the delivery can be retried.
async function reportInfrastructure(settings, token, candidate, error) {
  const headSha = candidate?.head?.sha;
  if (typeof headSha === "string" && oidPattern.test(headSha)) {
    try {
      const check = await createCheck(settings.GITHUB_OWNER, settings.GITHUB_REPOSITORY, headSha, correlationId("I", candidate.number, headSha, "0".repeat(40)), token);
      await finishCheck(settings.GITHUB_OWNER, settings.GITHUB_REPOSITORY, check.id, token, "cancelled", "Trusted verifier infrastructure error (retryable)",
        `A GitHub or network condition prevented evaluation. No policy decision was made. Re-trigger by editing the pull request description. Detail: ${error.message}`);
    } catch {
      // Reporting is best effort; the 503 below is the authoritative outcome of this delivery.
    }
  }
  return { status: 503, body: "retryable infrastructure error; no policy decision was made" };
}

async function beginVerificationInner(candidate, settings, token) {
  const owner = settings.GITHUB_OWNER;
  const repo = settings.GITHUB_REPOSITORY;
  const ownAppId = Number(settings.GITHUB_APP_ID);
  let snapshot;
  let main;
  try {
    snapshot = await fetchMergeSnapshot(owner, repo, candidate, token);
    main = await mainHead(owner, repo, token);
  } catch (error) {
    rethrowInfrastructure(error);
    return { status: 422, body: "trusted repository boundary rejected the associated pull request" };
  }
  const { pr, mergeSha } = snapshot;
  const headSha = pr.head.sha;
  const verifyBlob = blobVerifier(owner, repo, token);

  const recovery = readAuthorisation(RECOVERY_SETTING, "recovery", repositoryName(settings));
  if (recovery.authorisation && bindsTo(recovery.authorisation, pr.number, headSha)) {
    return recover({ owner, repo, snapshot, main, recovery, settings, token, verifyBlob });
  }

  const outcome = await evaluateCandidate({ owner, repo, pr, mergeSha, main, settings, token, verifyBlob });
  const kind = outcome.decision?.kind ?? "X";
  const externalId = correlationId(kind, pr.number, headSha, mergeSha);
  const existing = await existingCheckRuns(owner, repo, headSha, ownAppId, token);
  const idempotent = idempotencyOutcome(existing, externalId);
  if (idempotent === "already-succeeded") {
    return { status: 200, jsonBody: { accepted: true, idempotent: true, pull_request: pr.number, head: headSha, merge: mergeSha } };
  }
  if (idempotent === "already-in-progress") return { status: 202, body: "trusted-repository-boundary is already awaiting the trusted workflow" };
  await finishStaleRuns(owner, repo, existing, token);
  const check = await createCheck(owner, repo, headSha, externalId, token);

  if (outcome.error) {
    await finishCheck(owner, repo, check.id, token, "failure", "Trusted repository boundary rejected",
      buildDiagnostic({ prNumber: pr.number, evaluatedSha: mergeSha, files: outcome.files, basis: "rejected before dispatch", reason: outcome.error }));
    return { status: 422, body: "trusted repository boundary rejected the evaluated merge commit" };
  }

  try {
    await dispatchVerifiedWorkflow(owner, repo, pr, mergeSha, token);
  } catch (dispatchError) {
    if (dispatchError instanceof InfrastructureError) {
      await finishCheck(owner, repo, check.id, token, "cancelled", "Trusted verifier infrastructure error (retryable)",
        `A GitHub or network condition prevented the trusted workflow dispatch. No policy decision was made. Re-trigger by editing the pull request description. Detail: ${dispatchError.message}`);
      return { status: 503, body: "retryable infrastructure error; no policy decision was made" };
    }
    await finishCheck(owner, repo, check.id, token, "failure", "Trusted workflow dispatch failed",
      buildDiagnostic({ prNumber: pr.number, evaluatedSha: mergeSha, files: outcome.merge.files, basis: outcome.decision.basis,
        reason: `tree verification succeeded but the trusted repository dispatch was not accepted: ${dispatchError.message}` }));
    return { status: 502, body: "trusted repository boundary could not dispatch the verified workflow" };
  }
  return { status: 202, jsonBody: { accepted: true, awaiting_workflow: true, pull_request: pr.number, head: headSha, merge: mergeSha, basis: kind } };
}

async function handlePullRequest(payload, settings, token) {
  const candidate = payload.pull_request;
  if (!Number.isSafeInteger(payload.number) || payload.number < 1 ||
      candidate?.number !== payload.number || !oidPattern.test(candidate?.head?.sha ?? "")) {
    return { status: 422, body: "invalid pull request association" };
  }
  return beginVerification(candidate, settings, token);
}

async function handleWorkflowRun(payload, settings, token) {
  try {
    return await handleWorkflowRunInner(payload, settings, token);
  } catch (error) {
    if (!(error instanceof InfrastructureError)) throw error;
    return { status: 503, body: "retryable infrastructure error at completion; the check remains in progress" };
  }
}

async function handleWorkflowRunInner(payload, settings, token) {
  const owner = settings.GITHUB_OWNER;
  const repo = settings.GITHUB_REPOSITORY;
  const ownAppId = Number(settings.GITHUB_APP_ID);
  let verifiedRun;
  try {
    verifiedRun = await fetchAndVerifyWorkflowRun(owner, repo, payload.workflow_run, token);
  } catch (error) {
    rethrowInfrastructure(error);
    return { status: 422, body: "trusted verifier rejected the completed workflow run metadata" };
  }
  if (verifiedRun.cancelled) {
    return { status: 202, body: "the trusted workflow run was cancelled; the verifier check remains in progress for a later run" };
  }
  const { identity } = verifiedRun;
  let snapshot;
  try {
    snapshot = await fetchMergeSnapshot(owner, repo, { number: identity.prNumber, head: { sha: identity.headSha } }, token);
  } catch (error) {
    rethrowInfrastructure(error);
    return { status: 422, body: "trusted verifier rejected the workflow run pull request association" };
  }

  const existing = await existingCheckRuns(owner, repo, identity.headSha, ownAppId, token);
  const matching = existing.filter((run) => {
    const correlation = parseCorrelation(run.external_id);
    return correlation !== null && awaitsWorkflow(correlation.kind) &&
      correlation.prNumber === identity.prNumber && correlation.headSha === identity.headSha &&
      correlation.mergeSha === identity.mergeSha;
  });
  const inProgress = matching.filter((run) => run.status === "in_progress");
  if (inProgress.length === 0) {
    if (matching.some((run) => run.status === "completed" && run.conclusion === "success")) {
      return { status: 200, body: "trusted workflow completion was already recorded" };
    }
    return { status: 422, body: "trusted workflow has no matching in-progress verifier check" };
  }

  if (!snapshot.stable || snapshot.mergeSha !== identity.mergeSha) {
    for (const check of inProgress) {
      await finishCheck(owner, repo, check.id, token, "cancelled", "Evaluated merge changed",
        "GitHub recomputed the pull request merge commit while the trusted workflow was running. A replacement verification has started.");
    }
    return beginVerification({ number: snapshot.pr.number, head: { sha: snapshot.pr.head.sha } }, settings, token);
  }

  // Re-establish the basis from current state: live main, the merge tree, and the
  // current authorisation. A check completes only if that basis is unchanged.
  let main;
  try { main = await mainHead(owner, repo, token); } catch (error) { rethrowInfrastructure(error); return { status: 422, body: "default branch could not be read" }; }
  const verifyBlob = blobVerifier(owner, repo, token);
  const outcome = await evaluateCandidate({ owner, repo, pr: snapshot.pr, mergeSha: identity.mergeSha, main, settings, token, verifyBlob });

  let accepted = 0;
  for (const check of inProgress) {
    const kind = parseCorrelation(check.external_id).kind;
    if (outcome.error || outcome.decision.kind !== kind) {
      const reason = outcome.error ?? `the basis changed after verification started (started as ${kind}, now ${outcome.decision.kind})`;
      await finishCheck(owner, repo, check.id, token, "failure", "Trusted repository boundary rejected at completion",
        buildDiagnostic({ prNumber: identity.prNumber, evaluatedSha: identity.mergeSha, files: outcome.files ?? outcome.merge?.files ?? null, basis: kind, reason }));
      continue;
    }
    if (!verifiedRun.passed) {
      const failedNames = verifiedRun.failed.map((job) => job?.name ?? "malformed job").join(", ");
      await finishCheck(owner, repo, check.id, token, "failure", "Trusted repository controls failed",
        buildDiagnostic({ prNumber: identity.prNumber, evaluatedSha: identity.mergeSha, files: outcome.merge.files, basis: outcome.decision.basis,
          reason: `trusted workflow run ${verifiedRun.run.id} did not succeed; failed or incomplete jobs: ${failedNames || "workflow conclusion was not success"}` }));
      continue;
    }
    await finishCheck(owner, repo, check.id, token, "success", "Trusted repository boundary accepted",
      buildDiagnostic({ prNumber: identity.prNumber, evaluatedSha: identity.mergeSha, files: outcome.merge.files, basis: outcome.decision.basis,
        reason: `independently reverified ${outcome.merge.fileCount} regular blobs (${outcome.merge.contentVerified} content-verified, ${outcome.merge.bytes} bytes) and confirmed the exact ten-job trusted workflow run ${verifiedRun.run.id}, executed from the approved workflow on main, succeeded` }));
    accepted += 1;
  }
  return accepted > 0
    ? { status: 200, jsonBody: { accepted: true, pull_request: identity.prNumber, head: identity.headSha, merge: identity.mergeSha, workflow_run: verifiedRun.run.id } }
    : { status: 422, body: "trusted verifier did not accept the completion" };
}

module.exports = async function trustedRepositoryBoundary(context, req) {
  let body;
  let settings;
  try {
    settings = requiredEnvironment();
    body = rawRequestBody(req);
    if (!verifyWebhook(req, body, settings.GITHUB_WEBHOOK_SECRET)) {
      context.res = { status: 401, body: "invalid GitHub webhook signature" };
      return;
    }
  } catch (error) {
    context.log.error(error);
    context.res = { status: 500, body: "trusted verifier configuration or request-byte failure" };
    return;
  }

  let payload;
  try { payload = JSON.parse(body.toString("utf8")); }
  catch {
    context.res = { status: 400, body: "invalid JSON webhook payload" };
    return;
  }

  const event = req.headers?.["x-github-event"] ?? req.headers?.["X-GitHub-Event"];
  if (event === "ping") {
    context.res = { status: 200, body: "pong" };
    return;
  }
  if (event !== "workflow_run" && event !== "pull_request") {
    context.res = { status: 202, body: "authenticated webhook event ignored" };
    return;
  }
  if (payload.repository?.full_name !== `${settings.GITHUB_OWNER}/${settings.GITHUB_REPOSITORY}` ||
      String(payload.installation?.id) !== settings.GITHUB_INSTALLATION_ID) {
    context.res = { status: 403, body: "webhook repository or installation is not authorised" };
    return;
  }
  if (event === "pull_request" && !["opened", "reopened", "synchronize", "edited", "ready_for_review"].includes(payload.action)) {
    context.res = { status: 202, body: "pull request action ignored" };
    return;
  }
  if (event === "workflow_run" && payload.action !== "completed") {
    context.res = { status: 202, body: "workflow_run action ignored" };
    return;
  }

  let token;
  try {
    token = await installationToken(settings);
  } catch (error) {
    context.log.error(error);
    context.res = { status: 500, body: "trusted verifier could not obtain an installation access token" };
    return;
  }

  try {
    context.res = event === "pull_request"
      ? await handlePullRequest(payload, settings, token)
      : await handleWorkflowRun(payload, settings, token);
  } catch (error) {
    context.log.error(error);
    context.res = { status: 500, body: "trusted verifier encountered an unexpected webhook-processing error" };
  }
};
