"use strict";

// Polls the target repository and drives the unchanged v21p webhook handler (trusted-repository-boundary/index.js)
// with the same signed events GitHub would have delivered. This file is the only new logic; it makes no policy
// decision. Logs contain counts and status codes only: this repository is public, so no pull request numbers,
// commit identities, tokens or message bodies are printed.

const { createHmac, randomBytes } = require("node:crypto");
const { setTimeout: sleep } = require("node:timers/promises");

const CHECK_NAME = "trusted-repository-boundary";
const WORKFLOW_FILE = "repository-control-gates.yml";
const STALE_MS = 90 * 60 * 1000;
const COOLDOWN_MS = 2 * 60 * 1000;
const MAX_PR_PAGES = 3;
const MAX_CHECK_PAGES = 10;
const REJECTED_BACKOFF_MS = 15 * 60 * 1000;
const RETRY_CAP_MS = 60 * 60 * 1000;
// This many unhealthy cycles in a row (10 minutes at the default interval) fails the run, so GitHub sends a failure notice.
const MAX_FAILED_CYCLES = 20;
// A pull request whose events have failed at least this many times in a row, over at least this long, also fails the
// run. Cycles between retries send nothing and look healthy, so they cannot be what detects it.
const MAX_FAILED_SENDS = 3;
const FAILING_MS = 10 * 60 * 1000;
// Only these messages, all written by this file, are printed. Any other error shows its class name: a parser error
// can quote part of a private API response, and this log is public.
const SAFE_REASON = /^(?:GitHub API HTTP \d{3}|installation token HTTP \d{3}|no installation token returned|pull request listing is malformed|too many (?:open pull requests|check runs) to list completely)$/;
const CORRELATION = /^(?:v13:(P0|P1|P2|P3|P4|T\.[0-9a-f]{16}|R\.[0-9a-f]{16}|X|I)|(v11)):pr:([1-9][0-9]*):head:([0-9a-f]{40}):merge:([0-9a-f]{40})$/;
const RUN_TITLE = /^trusted-boundary-pr-([1-9][0-9]*)-head-([0-9a-f]{40})-merge-([0-9a-f]{40})$/;
const oid = /^[0-9a-f]{40}$/;

function parseCorrelation(externalId) {
  const m = CORRELATION.exec(externalId ?? "");
  if (!m) return null;
  return { kind: m[2] === "v11" ? "P0" : m[1], pr: Number(m[3]), head: m[4], merge: m[5] };
}

function awaitsWorkflow(kind) {
  return kind === "P0" || kind === "P1" || kind === "P2" || kind === "P3" || kind === "P4" || kind.startsWith("T.");
}

// Pure decision for one pull request. Returns { action: "none" | "wait" | "evaluate" | "complete", runId? }.
//   pr:        { number, head: { sha }, merge_commit_sha? }   (merge_commit_sha only needed for a failed check)
//   checks:    this App's check runs on the head commit
//   runs:      Map "pr:head:merge" -> completed workflow run id
function decide({ pr, checks, runs, now, force = false }) {
  const mine = checks
    .map((run) => ({ run, c: parseCorrelation(run.external_id) }))
    .filter(({ c }) => c !== null && c.pr === pr.number && c.head === pr.head.sha);
  if (mine.length === 0) return { action: "evaluate" };

  const started = (run) => Date.parse(run.started_at);
  const stale = (run) => Number.isFinite(started(run)) && now - started(run) >= STALE_MS;

  // Any check that has not completed (in progress, queued, pending) is still being worked on.
  const open = mine.filter(({ run }) => run.status !== "completed");
  if (open.length > 0) {
    for (const { run, c } of open) {
      // A check that is overdue is re-evaluated even if a finished workflow run exists: that run's completion was
      // rejected or left the check in progress (for example a cancelled run), and only a fresh evaluation expires it.
      if (stale(run)) return { action: "evaluate" };
      if (awaitsWorkflow(c.kind)) {
        const id = runs.get(`${c.pr}:${c.head}:${c.merge}`);
        if (id !== undefined) return { action: "complete", runId: id };
      }
    }
    return { action: "wait" };
  }

  if (mine.some(({ run }) => run.status === "completed" && run.conclusion === "success")) return { action: "none" };

  const latest = [...mine].sort((a, b) => Date.parse(b.run.completed_at ?? 0) - Date.parse(a.run.completed_at ?? 0))[0];
  // "failure" is a final policy verdict for this merge commit. Every other non-success conclusion (cancelled, timed_out,
  // neutral, skipped, action_required, stale, ...) is not a verdict: retry with exponential backoff so a persistent
  // infrastructure fault cannot flood the pull request with check runs.
  if (latest.run.conclusion !== "failure") {
    const attempts = mine.filter(({ run }) => run.conclusion !== "failure").length;
    const wait = Math.min(COOLDOWN_MS * 2 ** attempts, RETRY_CAP_MS);
    const finished = Date.parse(latest.run.completed_at ?? 0);
    return { action: Number.isFinite(finished) && now - finished < wait ? "none" : "evaluate" };
  }
  if (force) return { action: "evaluate" };
  // A failure is final for this merge commit; re-evaluate only when GitHub has produced a new one.
  if (oid.test(pr.merge_commit_sha ?? "") && pr.merge_commit_sha !== latest.c.merge) return { action: "evaluate" };
  return { action: "none" };
}

function makeApi(token, fetchImpl = fetch) {
  return async function api(path) {
    const response = await fetchImpl(`https://api.github.com${path}`, {
      signal: AbortSignal.timeout(20_000),
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "User-Agent": "coreplatform-verifier-poller/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    if (!response.ok) throw new Error(`GitHub API HTTP ${response.status}`);
    return response.json();
  };
}

async function listOpenPullRequests(api, owner, repo) {
  const all = [];
  for (let page = 1; ; page++) {
    const batch = await api(`/repos/${owner}/${repo}/pulls?state=open&base=main&per_page=100&page=${page}`);
    if (!Array.isArray(batch)) throw new Error("pull request listing is malformed");
    all.push(...batch);
    if (batch.length < 100) break;
    if (page >= MAX_PR_PAGES) {
      const next = await api(`/repos/${owner}/${repo}/pulls?state=open&base=main&per_page=100&page=${page + 1}`);
      if (Array.isArray(next) && next.length > 0) throw new Error("too many open pull requests to list completely");
      break;
    }
  }
  return all.filter((pr) => Number.isSafeInteger(pr?.number) && oid.test(pr?.head?.sha ?? "") && pr?.head?.repo?.full_name === `${owner}/${repo}`);
}

async function completedRuns(api, owner, repo) {
  const response = await api(`/repos/${owner}/${repo}/actions/workflows/${WORKFLOW_FILE}/runs?event=repository_dispatch&status=completed&per_page=100`);
  const map = new Map();
  for (const run of Array.isArray(response?.workflow_runs) ? response.workflow_runs : []) {
    const m = RUN_TITLE.exec(run?.display_title ?? "");
    const key = m ? `${m[1]}:${m[2]}:${m[3]}` : null;
    // The API lists newest first: keep the newest run for a title.
    if (key !== null && Number.isSafeInteger(run.id) && !map.has(key)) map.set(key, run.id);
  }
  return map;
}

async function ownChecks(api, owner, repo, head, appId) {
  const runs = [];
  for (let page = 1; ; page++) {
    const response = await api(`/repos/${owner}/${repo}/commits/${head}/check-runs?check_name=${CHECK_NAME}&app_id=${appId}&filter=all&per_page=100&page=${page}`);
    const batch = Array.isArray(response?.check_runs) ? response.check_runs : [];
    runs.push(...batch);
    if (batch.length < 100) break;
    // Fail closed rather than decide on a partial listing.
    if (page >= MAX_CHECK_PAGES) throw new Error("too many check runs to list completely");
  }
  return runs.filter((run) => run?.app?.id === appId && run?.name === CHECK_NAME);
}

function eventFor(kind, target, pr, runId) {
  const base = { repository: { full_name: `${target.owner}/${target.repo}` }, installation: { id: Number(target.installationId) } };
  if (kind === "pull_request") {
    return { event: "pull_request", payload: { ...base, action: "synchronize", number: pr.number, pull_request: { number: pr.number, head: { sha: pr.head.sha, repo: { name: target.repo } } } } };
  }
  return { event: "workflow_run", payload: { ...base, action: "completed", workflow_run: { id: runId } } };
}

// One polling cycle. `send(event, payload)` delivers a signed event to the handler and resolves to { status }.
async function runCycle({ api, send, target, appId, now = Date.now(), force = false, dryRun = false, lastSent = new Map(), failures = new Map() }) {
  const stats = { open: 0, evaluate: 0, complete: 0, wait: 0, none: 0, skipped: 0, rejected: 0, errors: 0, stuck: 0 };
  const prs = await listOpenPullRequests(api, target.owner, target.repo);
  stats.open = prs.length;
  const runs = await completedRuns(api, target.owner, target.repo);
  // Forget pull requests that have closed or moved to a new head.
  const current = new Set(prs.map((pr) => `${pr.number}:${pr.head.sha}`));
  for (const key of failures.keys()) if (!current.has(key)) failures.delete(key);
  for (const listed of prs) {
    try {
      const checks = await ownChecks(api, target.owner, target.repo, listed.head.sha, appId);
      let pr = listed;
      const needsMerge = checks.length > 0 && checks.every((run) => run.status === "completed" && run.conclusion !== "success");
      if (needsMerge) pr = await api(`/repos/${target.owner}/${target.repo}/pulls/${listed.number}`);
      const verdict = decide({ pr, checks, runs, now, force });
      stats[verdict.action] += 1;
      if (verdict.action === "none" || verdict.action === "wait") continue;
      const key = `${verdict.action}:${listed.number}:${listed.head.sha}:${verdict.runId ?? ""}`;
      if (!force && now - (lastSent.get(key) ?? -Infinity) < COOLDOWN_MS) { stats.skipped += 1; continue; }
      lastSent.set(key, now);
      if (dryRun) continue;
      const { event, payload } = verdict.action === "complete"
        ? eventFor("workflow_run", target, listed, verdict.runId)
        : eventFor("pull_request", target, listed);
      let result = null;
      try { result = await send(event, payload); } catch { /* counted below like any other failed send */ }
      // No response or a server error means this pull request was not evaluated.
      const subject = `${listed.number}:${listed.head.sha}`;
      if (!result || result.status === 0 || result.status >= 500) {
        stats.errors += 1;
        const failure = failures.get(subject) ?? { count: 0, since: now };
        failure.count += 1;
        failures.set(subject, failure);
        // The handler answers 502 only when GitHub refused to start the gate workflow. It then records a final failure for the
        // merge commit, so there is no retry to count: report it at once.
        if (result?.status === 502 || (failure.count >= MAX_FAILED_SENDS && now - failure.since >= FAILING_MS)) stats.stuck += 1;
      } else failures.delete(subject);
      // The handler refused this pull request (for example it is not mergeable yet). Do not ask again for a while.
      if (result && result.status >= 400 && result.status < 500) { stats.rejected += 1; lastSent.set(key, now + REJECTED_BACKOFF_MS - COOLDOWN_MS); }
    } catch {
      stats.errors += 1;
    }
  }
  return stats;
}

function makeSender(handler, secret) {
  return async function send(event, payload) {
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const signature = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
    const context = { log: { error() { console.log("handler reported an internal error"); } }, res: null };
    await handler(context, { rawBody: body, headers: { "x-hub-signature-256": signature, "x-github-event": event } });
    return { status: context.res?.status ?? 0 };
  };
}

async function installationToken(appId, installationId, privateKey, fetchImpl = fetch) {
  const { appJwt } = require("./trusted-repository-boundary/github-auth");
  const response = await fetchImpl(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    signal: AbortSignal.timeout(20_000),
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${appJwt(appId, privateKey)}`,
      "User-Agent": "coreplatform-verifier-poller/1.0",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: "{}",
  });
  if (!response.ok) throw new Error(`installation token HTTP ${response.status}`);
  const data = await response.json();
  if (typeof data?.token !== "string" || data.token.length === 0) throw new Error("no installation token returned");
  return data.token;
}

// Seconds to poll, from MAX_RUNTIME_MINUTES (Actions expressions cannot multiply). Throws on a missing, non-numeric or
// non-positive value so a typo cannot silently turn into a no-op run; capped at 350 minutes, inside the job's 355-minute timeout.
function budgetSeconds(env) {
  const raw = env.MAX_RUNTIME_MINUTES ?? "345";
  const minutes = Number(raw);
  if (typeof raw !== "string" || raw.trim() === "" || !Number.isFinite(minutes) || minutes < 1) throw new Error("MAX_RUNTIME_MINUTES must be a number of at least 1");
  return Math.min(minutes, 350) * 60;
}

function safeReason(error) {
  return SAFE_REASON.test(error?.message ?? "") ? error.message : String(error?.name ?? "Error");
}

// Runs cycles until the time budget ends. Resolves to false (the run must fail) after too many unhealthy cycles in a
// row, as soon as one pull request keeps failing (stats.stuck), or if no cycle was healthy. A cycle is unhealthy if it
// threw or any pull request could not be processed.
// A forced re-evaluation stays requested until one cycle has completed healthily.
async function pollLoop({ cycle, force, budgetMs, pollMs, clock = Date.now, wait = sleep, log = console.log }) {
  const started = clock();
  let count = 0, healthy = 0, failedInARow = 0, forcePending = force;
  while (clock() - started < budgetMs) {
    count += 1;
    let ok = false, stuck = false;
    try {
      const stats = await cycle({ force: forcePending });
      log(`cycle ${count}: ${JSON.stringify(stats)}`);
      ok = stats.errors === 0;
      stuck = stats.stuck > 0;
    } catch (error) {
      log(`cycle ${count}: failed (${safeReason(error)})`);
    }
    if (stuck) { log("poller stopping: a pull request keeps failing to be processed"); return false; }
    if (ok) { healthy += 1; failedInARow = 0; forcePending = false; } else failedInARow += 1;
    if (failedInARow >= MAX_FAILED_CYCLES) { log(`poller stopping: ${failedInARow} unhealthy cycles in a row`); return false; }
    await wait(pollMs);
  }
  log(`poller finished its time budget (${healthy} of ${count} cycles healthy)`);
  return healthy > 0;
}

function required(name) {
  const value = process.env[name];
  if (typeof value !== "string" || value.length === 0) throw new Error(`missing ${name}`);
  return value;
}

async function main() {
  const appId = required("APP_ID");
  const installationId = required("APP_INSTALLATION_ID");
  const privateKey = required("APP_PRIVATE_KEY");
  const target = { owner: required("TARGET_OWNER"), repo: required("TARGET_REPOSITORY"), installationId };
  if (!/^\d+$/.test(appId) || !/^\d+$/.test(installationId)) throw new Error("APP_ID and APP_INSTALLATION_ID must be decimal integers");
  const force = process.env.FORCE === "true";
  const dryRun = process.env.DRY_RUN === "true";
  const pollMs = Math.max(15, Number(process.env.POLL_SECONDS ?? 30)) * 1000;
  const budgetMs = budgetSeconds(process.env) * 1000;

  // The handler reads its configuration from these names. GITHUB_REPOSITORY is a reserved runner variable that names
  // this verifier repository, so it is overwritten in-process only; the webhook secret is random and never leaves the process.
  const secret = randomBytes(32).toString("hex");
  Object.assign(process.env, {
    GITHUB_APP_ID: appId, GITHUB_INSTALLATION_ID: installationId, GITHUB_APP_PRIVATE_KEY: privateKey,
    GITHUB_OWNER: target.owner, GITHUB_REPOSITORY: target.repo, GITHUB_WEBHOOK_SECRET: secret,
  });
  const handler = require("./trusted-repository-boundary/index.js");
  const send = makeSender(handler, secret);
  const lastSent = new Map();
  const failures = new Map();
  console.log(`poller started (dry_run=${dryRun}, force=${force}, poll=${pollMs / 1000}s)`);
  const cycle = async ({ force: forceNow }) => {
    const token = await installationToken(appId, installationId, privateKey);
    // Runtime values are not masked by Actions unless asked: mask the token in case anything ever prints it.
    console.log(`::add-mask::${token}`);
    return runCycle({ api: makeApi(token), send, target, appId: Number(appId), force: forceNow, dryRun, lastSent, failures });
  };
  if (!(await pollLoop({ cycle, force, budgetMs, pollMs }))) process.exitCode = 1;
}

module.exports = { decide, runCycle, makeSender, parseCorrelation, budgetSeconds, pollLoop, safeReason };

if (require.main === module) main().catch((error) => { console.log(`fatal: ${error?.message ?? "error"}`); process.exit(1); });
