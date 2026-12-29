"use strict";
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");
const { decide, runCycle, makeSender, parseCorrelation, budgetSeconds, pollLoop, safeReason } = require(path.join(__dirname, "..", "poll.cjs"));

const H = "a".repeat(40), M1 = "b".repeat(40), M2 = "c".repeat(40), APP = 5006219, NOW = Date.parse("2026-12-10T12:00:00Z");
const id = (kind, pr = 7, head = H, merge = M1) => `v13:${kind}:pr:${pr}:head:${head}:merge:${merge}`;
const chk = (kind, o = {}) => ({ app: { id: APP }, name: "trusted-repository-boundary", external_id: id(kind, 7, o.head ?? H, o.merge ?? M1),
  status: o.status ?? "completed", conclusion: o.conclusion ?? null, started_at: o.started ?? "2026-12-10T11:59:00Z", completed_at: o.completed ?? "2026-12-10T11:59:30Z" });
const pr = (merge = M1) => ({ number: 7, head: { sha: H }, merge_commit_sha: merge });
const runs = (...entries) => new Map(entries);
const d = (o) => decide({ pr: pr(), checks: [], runs: runs(), now: NOW, ...o });

const tests = [];
const test = (n, f) => tests.push([n, f]);

test("no check yet: evaluate", () => assert.equal(d({}).action, "evaluate"));
test("success exists: none", () => assert.equal(d({ checks: [chk("P2", { conclusion: "success" })] }).action, "none"));
test("an old success stays final regardless of how long ago it completed", () => {
  assert.equal(d({ checks: [chk("P2", { conclusion: "success", completed: "2026-12-09T08:00:00Z" })] }).action, "none");
});
test("success on same head but other merge: still none", () => assert.equal(d({ checks: [chk("P2", { conclusion: "success", merge: M2 })] }).action, "none"));
test("in progress, workflow still running: wait", () => assert.equal(d({ checks: [chk("P2", { status: "in_progress" })] }).action, "wait"));
test("in progress, run completed: complete with that run id", () => {
  const v = d({ checks: [chk("P2", { status: "in_progress" })], runs: runs([`7:${H}:${M1}`, 99]) });
  assert.deepEqual(v, { action: "complete", runId: 99 });
});
test("in progress, completed run belongs to another merge: wait", () => assert.equal(d({ checks: [chk("P2", { status: "in_progress" })], runs: runs([`7:${H}:${M2}`, 99]) }).action, "wait"));
test("in progress, no run, older than 90 minutes: evaluate (stale)", () => assert.equal(d({ checks: [chk("P2", { status: "in_progress", started: "2026-12-10T10:00:00Z" })] }).action, "evaluate"));
test("in progress recovery check (no workflow) is never completed from a run", () => assert.equal(d({ checks: [chk("R.0123456789abcdef", { status: "in_progress" })], runs: runs([`7:${H}:${M1}`, 99]) }).action, "wait"));
test("failure, same merge: none (no hot loop)", () => assert.equal(d({ checks: [chk("X", { conclusion: "failure" })] }).action, "none"));
test("failure, new merge commit: evaluate", () => assert.equal(decide({ pr: pr(M2), checks: [chk("X", { conclusion: "failure" })], runs: runs(), now: NOW }).action, "evaluate"));
test("failure, same merge, force: evaluate", () => assert.equal(d({ checks: [chk("X", { conclusion: "failure" })], force: true }).action, "evaluate"));
test("in progress and overdue, with a finished (cancelled) run: evaluate, not complete forever", () => {
  const v = d({ checks: [chk("P2", { status: "in_progress", started: "2026-12-10T10:00:00Z" })], runs: runs([`7:${H}:${M1}`, 99]) });
  assert.equal(v.action, "evaluate");
});
test("queued or pending status counts as still open", () => assert.equal(d({ checks: [chk("P2", { status: "queued" })] }).action, "wait"));
test("unknown conclusions are retried like cancelled, not final", () => {
  for (const conclusion of ["timed_out", "neutral", "skipped", "action_required", "stale"]) {
    assert.equal(d({ checks: [chk("I", { conclusion, completed: "2026-12-10T10:00:00Z" })] }).action, "evaluate", conclusion);
  }
});
test("cancelled retries back off exponentially and are capped", () => {
  const at = (n, ageSeconds) => d({ checks: Array.from({ length: n }, (_, i) => chk("I", { conclusion: "cancelled", merge: M1, completed: new Date(NOW - ageSeconds * 1000 - i * 1000).toISOString().replace(".000Z", "Z") })) }).action;
  assert.equal(at(1, 60), "none");        // wait is 4 min after one
  assert.equal(at(1, 300), "evaluate");
  assert.equal(at(4, 600), "none");       // 32 min after four
  assert.equal(at(4, 2400), "evaluate");
  assert.equal(at(20, 3000), "none");     // capped at 60 min
  assert.equal(at(20, 3700), "evaluate");
});
test("failure with merge not yet computed: none", () => assert.equal(decide({ pr: { number: 7, head: { sha: H }, merge_commit_sha: null }, checks: [chk("X", { conclusion: "failure" })], runs: runs(), now: NOW }).action, "none"));
test("cancelled (retryable infrastructure): retried after a backoff, not immediately", () => {
  assert.equal(d({ checks: [chk("I", { conclusion: "cancelled" })] }).action, "none");
  assert.equal(d({ checks: [chk("I", { conclusion: "cancelled", completed: "2026-12-10T11:50:00Z" })] }).action, "evaluate");
});
test("checks of another head or PR or app id are ignored", () => {
  assert.equal(d({ checks: [chk("P2", { conclusion: "success", head: "d".repeat(40) })] }).action, "evaluate");
  assert.equal(d({ checks: [{ ...chk("P2", { conclusion: "success" }), external_id: "garbage" }] }).action, "evaluate");
});
test("a failure then a later success: none", () => assert.equal(d({ checks: [chk("X", { conclusion: "failure" }), chk("P2", { conclusion: "success" })] }).action, "none"));
test("correlation parser accepts v11 and refuses junk", () => {
  assert.equal(parseCorrelation(`v11:pr:7:head:${H}:merge:${M1}`).kind, "P0");
  assert.equal(parseCorrelation("v13:Z:pr:7"), null);
});

// ---- runCycle with a stub api and sender ----
function stubApi({ prs = [pr()], checks = {}, runList = [], detail = {} } = {}) {
  const calls = [];
  const api = async (p) => {
    calls.push(p);
    if (p.includes("/pulls?")) return prs.map((x) => ({ ...x, head: { ...x.head, repo: { full_name: "o/r" } } }));
    if (/\/pulls\/\d+$/.test(p)) return detail[p.split("/").pop()] ?? pr();
    if (p.includes("/actions/workflows/")) return { workflow_runs: runList };
    if (p.includes("/check-runs")) return { check_runs: checks[p.split("/commits/")[1].split("/")[0]] ?? [] };
    throw new Error("unexpected " + p);
  };
  return { api, calls };
}
const target = { owner: "o", repo: "r", installationId: "42" };
async function cycle(stub, extra = {}) {
  const sent = [];
  const stats = await runCycle({ api: stub.api, send: async (e, p) => { sent.push([e, p]); return { status: 200 }; }, target, appId: APP, now: NOW, ...extra });
  return { stats, sent };
}

test("cycle: PR without a check sends one signed-shape pull_request event", async () => {
  const { stats, sent } = await cycle(stubApi());
  assert.equal(stats.evaluate, 1); assert.equal(sent.length, 1);
  const [event, payload] = sent[0];
  assert.equal(event, "pull_request");
  assert.deepEqual(payload.pull_request, { number: 7, head: { sha: H, repo: { name: "r" } } });
  assert.equal(payload.repository.full_name, "o/r"); assert.equal(payload.installation.id, 42); assert.equal(payload.action, "synchronize");
});
test("cycle: completed run sends a workflow_run event", async () => {
  const stub = stubApi({ checks: { [H]: [chk("P2", { status: "in_progress" })] }, runList: [{ id: 99, display_title: `trusted-boundary-pr-7-head-${H}-merge-${M1}` }] });
  const { sent } = await cycle(stub);
  assert.deepEqual(sent[0], ["workflow_run", { repository: { full_name: "o/r" }, installation: { id: 42 }, action: "completed", workflow_run: { id: 99 } }]);
});
test("cycle: run titles that do not parse are ignored", async () => {
  const stub = stubApi({ checks: { [H]: [chk("P2", { status: "in_progress" })] }, runList: [{ id: 5, display_title: "something else" }] });
  assert.equal((await cycle(stub)).sent.length, 0);
});
test("cycle: dry run sends nothing but counts", async () => {
  const { stats, sent } = await cycle(stubApi(), { dryRun: true });
  assert.equal(sent.length, 0); assert.equal(stats.evaluate, 1);
});
test("cycle: cooldown stops a resend within two minutes; force overrides", async () => {
  const lastSent = new Map();
  assert.equal((await cycle(stubApi(), { lastSent })).sent.length, 1);
  const again = await cycle(stubApi(), { lastSent, now: NOW + 60_000 });
  assert.equal(again.sent.length, 0); assert.equal(again.stats.skipped, 1);
  assert.equal((await cycle(stubApi(), { lastSent, now: NOW + 60_000, force: true })).sent.length, 1);
  assert.equal((await cycle(stubApi(), { lastSent, now: NOW + 200_000 })).sent.length, 1);
});
test("cycle: fork PRs and malformed entries are not evaluated", async () => {
  const stub = stubApi({ prs: [pr(), { number: 8, head: { sha: "zz" } }] });
  const { stats } = await cycle(stub);
  assert.equal(stats.open, 1);
  const forkApi = async (p) => (p.includes("/pulls?") ? [{ number: 9, head: { sha: H, repo: { full_name: "x/y" } } }] : p.includes("/actions/") ? { workflow_runs: [] } : { check_runs: [] });
  const out = await runCycle({ api: forkApi, send: async () => assert.fail("must not send"), target, appId: APP, now: NOW });
  assert.equal(out.open, 0);
});
test("cycle: an error on one PR does not stop the others", async () => {
  const prs = [pr(), { number: 8, head: { sha: "e".repeat(40) } }];
  const stub = stubApi({ prs });
  const real = stub.api;
  stub.api = async (p) => { if (p.includes("e".repeat(40))) throw new Error("boom"); return real(p); };
  const { stats, sent } = await cycle(stub);
  assert.equal(stats.errors, 1); assert.equal(sent.length, 1);
});
test("cycle: failed check fetches the PR detail only for failures", async () => {
  const stub = stubApi({ checks: { [H]: [chk("X", { conclusion: "failure" })] } });
  await cycle(stub);
  assert.ok(stub.calls.some((c) => /\/pulls\/7$/.test(c)));
  const ok = stubApi({ checks: { [H]: [chk("P2", { conclusion: "success" })] } });
  await cycle(ok);
  assert.ok(!ok.calls.some((c) => /\/pulls\/7$/.test(c)));
});
test("cycle: a check posted by another app with our name and a valid id is ignored", async () => {
  const forged = { ...chk("P2", { conclusion: "success" }), app: { id: 15368 } };
  const { stats, sent } = await cycle(stubApi({ checks: { [H]: [forged] } }));
  assert.equal(stats.evaluate, 1); assert.equal(sent.length, 1);
});
test("logging: a cycle prints nothing, and the stats object carries counts only", async () => {
  const lines = []; const orig = console.log; console.log = (...a) => lines.push(a.join(" "));
  let stats; try { stats = (await cycle(stubApi())).stats; } finally { console.log = orig; }
  assert.deepEqual(lines, []);
  assert.ok(Object.values(stats).every((v) => Number.isInteger(v)));
});
test("cycle: duplicate run titles resolve to the newest run", async () => {
  const title = `trusted-boundary-pr-7-head-${H}-merge-${M1}`;
  const stub = stubApi({ checks: { [H]: [chk("P2", { status: "in_progress" })] }, runList: [{ id: 100, display_title: title }, { id: 50, display_title: title }] });
  const { sent } = await cycle(stub);
  assert.equal(sent[0][1].workflow_run.id, 100);
});
test("cycle: check runs are paginated, a success on page 2 is seen", async () => {
  const page1 = Array.from({ length: 100 }, () => chk("X", { conclusion: "failure" }));
  const page2 = [chk("P2", { conclusion: "success" })];
  const stub = stubApi();
  const base = stub.api;
  stub.api = async (p) => (p.includes("/check-runs") ? { check_runs: p.includes("page=2") ? page2 : page1 } : base(p));
  const { stats, sent } = await cycle(stub);
  assert.equal(stats.none, 1); assert.equal(sent.length, 0);
});
test("cycle: more than 1000 check runs fails closed", async () => {
  const full = Array.from({ length: 100 }, () => chk("X", { conclusion: "failure" }));
  const stub = stubApi(); const base = stub.api;
  stub.api = async (p) => (p.includes("/check-runs") ? { check_runs: full } : base(p));
  const { stats, sent } = await cycle(stub);
  assert.equal(stats.errors, 1); assert.equal(sent.length, 0);
});
test("cycle: a 4xx answer from the handler backs the pull request off for 15 minutes", async () => {
  const lastSent = new Map(); const sent = [];
  const run = (now) => runCycle({ api: stubApi().api, send: async (e, p) => { sent.push(e); return { status: 422 }; }, target, appId: APP, now, lastSent });
  const first = await run(NOW); assert.equal(first.rejected, 1);
  await run(NOW + 5 * 60_000); await run(NOW + 14 * 60_000);
  assert.equal(sent.length, 1);
  await run(NOW + 16 * 60_000);
  assert.equal(sent.length, 2);
});
test("cycle: exactly 300 open pull requests is accepted, 301 is refused", async () => {
  const mk = (n) => Array.from({ length: n }, (_, i) => ({ number: i + 1, head: { sha: H, repo: { full_name: "o/r" } } }));
  const make = (total) => async (p) => {
    if (p.includes("/pulls?")) { const page = Number(/[&?]page=(\d+)/.exec(p)[1]); return mk(total).slice((page - 1) * 100, page * 100); }
    return p.includes("/actions/") ? { workflow_runs: [] } : { check_runs: [chk("P2", { conclusion: "success" })] };
  };
  const ok = await runCycle({ api: make(300), send: async () => ({}), target, appId: APP, now: NOW });
  assert.equal(ok.open, 300);
  await assert.rejects(runCycle({ api: make(301), send: async () => ({}), target, appId: APP, now: NOW }), /too many open pull requests/);
});
test("budget: non-numeric, empty and tiny values throw; large values are capped", () => {
  for (const bad of ["NaN", "abc", "", " ", "0", "0.5", "-3"]) assert.throws(() => budgetSeconds({ MAX_RUNTIME_MINUTES: bad }), /at least 1/, JSON.stringify(bad));
  assert.equal(budgetSeconds({}), 20700);
  assert.equal(budgetSeconds({ MAX_RUNTIME_MINUTES: "999999" }), 21000);
  assert.equal(budgetSeconds({ MAX_RUNTIME_MINUTES: "10" }), 600);
});
test("workflow: triggers, permissions, secret handling and concurrency are as designed", () => {
  const y = fs.readFileSync(path.join(__dirname, "..", ".github", "workflows", "verifier.yml"), "utf8");
  assert.match(y, /^on:\n  schedule:\n(.*\n)*?  workflow_dispatch:/m);
  assert.ok(!/pull_request|push:|workflow_run|issue_comment/.test(y.replace(/#.*$/gm, "")), "no event that carries foreign content");
  assert.match(y, /^permissions: \{\}$/m);
  // Actions expressions support only comparison, logical and function operators: arithmetic made the first push invalid.
  for (const m of y.replace(/#.*$/gm, "").matchAll(/${{([sS]*?)}}/g)) assert.ok(!/[*+/]/.test(m[1].replace(/'[^']*'/g, "''")), `unsupported operator in expression: ${m[1].trim()}`);
  assert.ok(y.includes("MAX_RUNTIME_MINUTES: ${{ github.event_name == 'workflow_dispatch' && inputs.minutes || '345' }}"));
  assert.match(y, /CPTV_RECOVERY_AUTHORISATION: \$\{\{ secrets\.CPTV_RECOVERY_AUTHORISATION \}\}/);
  assert.ok(!/vars\.CPTV/.test(y), "the authorisation must not be a variable (public logs)");
  assert.match(y, /APP_PRIVATE_KEY: \$\{\{ secrets\.APP_PRIVATE_KEY \}\}/);
  assert.match(y, /environment: verifier/);
  assert.match(y, /cancel-in-progress: \$\{\{ github\.event_name == 'workflow_dispatch' && !inputs\.dry_run \}\}/);
  assert.match(y, /dry_run:[\s\S]*?default: true/);
  assert.ok(y.includes("DRY_RUN: ${{ github.event_name == 'workflow_dispatch' && format('{0}', inputs.dry_run) || format('{0}', vars.LIVE != 'true') }}"), "dry run is the default; live is opt-in");
  assert.ok(!y.includes("vars.LIVE == "), "live must be opt-in, never opt-out");
  assert.match(y, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(y, /actions\/setup-node@[0-9a-f]{40}/);
  assert.ok(!/PIN_REQUIRED/.test(y));
  for (const line of y.split("\n")) {
    const m = /^\s*- uses: (\S+)/.exec(line);
    if (m) assert.match(m[1], /@[0-9a-f]{40}$/, `unpinned action ${m[1]}`);
  }
});
test("cycle: pagination refuses an unbounded listing", async () => {
  const full = Array.from({ length: 100 }, (_, i) => ({ number: i + 1, head: { sha: H, repo: { full_name: "o/r" } } }));
  const api = async (p) => (p.includes("/pulls?") ? full : { workflow_runs: [], check_runs: [] });
  await assert.rejects(runCycle({ api, send: async () => ({}), target, appId: APP, now: NOW }), /too many open pull requests/);
});

// ---- the real v21p handler accepts our signed events (wiring only) ----
test("sender: the unchanged handler authenticates a signed event and does not answer 401/400", async () => {
  const secret = "s".repeat(64);
  const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  Object.assign(process.env, { GITHUB_APP_ID: "1", GITHUB_INSTALLATION_ID: "42", GITHUB_APP_PRIVATE_KEY: keys.privateKey.export({ type: "pkcs8", format: "pem" }),
    GITHUB_OWNER: "o", GITHUB_REPOSITORY: "r", GITHUB_WEBHOOK_SECRET: secret });
  const realFetch = global.fetch;
  global.fetch = async () => new Response("{}", { status: 404 });
  try {
    const handler = require(path.join(__dirname, "..", "trusted-repository-boundary", "index.js"));
    const send = makeSender(handler, secret);
    const bad = makeSender(handler, "wrong-secret");
    const good = await send("pull_request", { action: "synchronize", number: 7, pull_request: { number: 7, head: { sha: H, repo: { name: "r" } } }, repository: { full_name: "o/r" }, installation: { id: 42 } });
    assert.ok(![401, 400, 403, 0].includes(good.status), `unexpected status ${good.status}`);
    const rejected = await bad("pull_request", { action: "synchronize", number: 7, pull_request: { number: 7, head: { sha: H, repo: { name: "r" } } }, repository: { full_name: "o/r" }, installation: { id: 42 } });
    assert.equal(rejected.status, 401);
    const wrongRepo = await send("pull_request", { action: "synchronize", number: 7, pull_request: { number: 7, head: { sha: H, repo: { name: "r" } } }, repository: { full_name: "evil/r" }, installation: { id: 42 } });
    assert.equal(wrongRepo.status, 403);
    const wf = await send("workflow_run", { action: "completed", workflow_run: { id: 99 }, repository: { full_name: "o/r" }, installation: { id: 42 } });
    assert.ok(![401, 400, 403, 0].includes(wf.status), `unexpected workflow_run status ${wf.status}`);
  } finally { global.fetch = realFetch; }
});

// ---- pollLoop: a broken poller must not report success ----
function loop(outcomes, { force = false, cycles = outcomes.length } = {}) {
  let t = 0, i = 0;
  const seen = [], lines = [];
  const cycle = async ({ force: f }) => {
    seen.push(f);
    const o = outcomes[Math.min(i++, outcomes.length - 1)];
    if (o instanceof Error) throw o;
    return { errors: o };
  };
  return pollLoop({ cycle, force, budgetMs: cycles, pollMs: 1, clock: () => t, wait: async () => { t += 1; }, log: (l) => lines.push(l) })
    .then((ok) => ({ ok, seen, lines }));
}

test("loop: healthy cycles end successfully", async () => {
  assert.equal((await loop([0, 0, 0])).ok, true);
});
test("loop: a run with no healthy cycle fails, whether cycles throw or report errors", async () => {
  assert.equal((await loop([new Error("x"), new Error("x")])).ok, false);
  assert.equal((await loop([1, 1])).ok, false);
});
test("loop: twenty unhealthy cycles in a row stop the run early", async () => {
  const r = await loop([0, new Error("x")], { cycles: 100 });
  assert.equal(r.ok, false);
  assert.equal(r.seen.length, 21);
});
test("loop: nineteen in a row followed by a healthy one carries on", async () => {
  const r = await loop([...Array(19).fill(1), 0, ...Array(19).fill(1), 0]);
  assert.equal(r.ok, true);
  assert.equal(r.seen.length, 40);
});
test("loop: force stays requested until one cycle is healthy, then stops", async () => {
  assert.deepEqual((await loop([new Error("x"), 1, 0, 0], { force: true })).seen, [true, true, true, false]);
  assert.deepEqual((await loop([0, 0])).seen, [false, false]);
});
test("loop: only this poller's own error messages reach the log", async () => {
  for (const m of ["GitHub API HTTP 502", "installation token HTTP 401", "no installation token returned", "too many check runs to list completely"]) assert.equal(safeReason(new Error(m)), m);
  const leak = new SyntaxError('Unexpected token < in "private-branch-name"');
  assert.equal(safeReason(leak), "SyntaxError");
  assert.equal(safeReason(new Error("GitHub API HTTP 502 private-branch-name")), "Error");
  const r = await loop([leak]);
  assert.ok(!r.lines.join(" ").includes("private-branch-name"));
});
test("runCycle: no response or a server error from the handler counts as an error", async () => {
  for (const [status, errors] of [[0, 1], [500, 1], [503, 1], [200, 0], [202, 0], [422, 0]]) {
    const stats = await runCycle({ api: stubApi().api, send: async () => ({ status }), target, appId: APP, now: NOW });
    assert.equal(stats.errors, errors, String(status));
  }
});
test("workflow: a manual run polls for the full budget by default", () => {
  const yml = fs.readFileSync(path.join(__dirname, "..", ".github", "workflows", "verifier.yml"), "utf8");
  assert.match(yml, /minutes:\r?\n\s+description: [^\n]+\r?\n\s+type: string\r?\n\s+default: "345"/);
});

test("P3: its check ids are parsed and completed from a finished run", () => {
  assert.equal(parseCorrelation(id("P3")).kind, "P3");
  const out = d({ checks: [chk("P3", { status: "in_progress", conclusion: null })], runs: runs([`7:${H}:${M1}`, 55]) });
  assert.deepEqual(out, { action: "complete", runId: 55 });
});
test("P3: every pair the handler records is known to the poller", () => {
  const { PAIRS } = require(path.join(__dirname, "..", "trusted-repository-boundary", "policy.js"));
  assert.deepEqual(PAIRS.map((p) => p.pair), ["P0", "P1", "P2", "P3", "P4"]);
  for (const { pair } of PAIRS) assert.equal(parseCorrelation(id(pair))?.kind, pair);
});

// A handler that keeps failing, polled every 30 seconds as in production. checksFor(minute) gives the check runs.
async function persistent({ status = () => 503, checksFor = () => [], minutes = 30, force = false, prsFor = () => [pr()] }) {
  const lastSent = new Map(), failures = new Map(), sent = [];
  for (let t = 0; t <= minutes * 60; t += 30) {
    const now = NOW + t * 1000;
    const stub = stubApi({ prs: prsFor(t / 60), checks: { [H]: checksFor(t / 60) } });
    const stats = await runCycle({ api: stub.api, target, appId: APP, now, lastSent, failures, force, send: async () => { sent.push(t / 60); const s = status(t / 60); if (s === "throw") throw new Error("x"); return { status: s }; } });
    if (stats.stuck > 0) return { stuckAt: t / 60, sent };
  }
  return { stuckAt: null, sent };
}
test("persistent failure: detected although the cycles between retries look healthy", async () => {
  for (const status of [0, 500, 503, "throw"]) {
    const r = await persistent({ status: () => status });
    assert.equal(r.stuckAt, 10, String(status));
    assert.equal(r.sent.length, 6);
  }
});
test("persistent failure: detected when each attempt leaves a cancelled check and retries back off", async () => {
  const done = [];
  const checksFor = () => done.map((minute) => chk("I", { conclusion: "cancelled", completed: new Date(NOW + minute * 60_000).toISOString() }));
  const r = await persistent({ status: (minute) => { done.push(minute); return 503; }, checksFor });
  assert.ok(r.stuckAt !== null && r.stuckAt <= 15, String(r.stuckAt));
  assert.equal(r.sent.length, 3);
});
test("persistent failure: forced resends do not trip it before ten minutes", async () => {
  assert.equal((await persistent({ force: true })).stuckAt, 10);
});
test("persistent failure: two failures far apart are not enough, the third is", async () => {
  const failures = new Map();
  const at = async (minute) => (await runCycle({ api: stubApi().api, send: async () => ({ status: 503 }), target, appId: APP, now: NOW + minute * 60_000, failures })).stuck;
  assert.equal(await at(0), 0);
  assert.equal(await at(11), 0);
  assert.equal(await at(22), 1);
});
test("persistent failure: a refused workflow start (502) is reported at once, other server errors are not", async () => {
  const at = async (status) => (await runCycle({ api: stubApi().api, send: async () => ({ status }), target, appId: APP, now: NOW })).stuck;
  assert.equal(await at(502), 1);
  for (const status of [0, 500, 503]) assert.equal(await at(status), 0, String(status));
});
test("persistent failure: a success or a refusal in between starts the count again", async () => {
  for (const good of [202, 422]) {
    const r = await persistent({ status: (minute) => (minute === 8 ? good : 503), minutes: good === 422 ? 28 : 16 });
    assert.equal(r.stuckAt, null, String(good));
  }
});
test("persistent failure: a closed or updated pull request is forgotten", async () => {
  const failures = new Map();
  const run = (prs) => runCycle({ api: stubApi({ prs }).api, send: async () => ({ status: 503 }), target, appId: APP, now: NOW, failures });
  await run([pr()]); assert.equal(failures.size, 1);
  await run([]); assert.equal(failures.size, 0);
});
test("loop: a pull request that keeps failing fails the run at once, without printing details", async () => {
  const lines = [];
  let calls = 0;
  const ok = await pollLoop({ cycle: async () => { calls += 1; return { errors: calls === 2 ? 1 : 0, stuck: calls === 2 ? 1 : 0 }; }, force: false, budgetMs: 10_000, pollMs: 0, wait: async () => {}, clock: () => calls * 100, log: (l) => lines.push(l) });
  assert.equal(ok, false); assert.equal(calls, 2);
  assert.ok(lines.at(-1).includes("keeps failing"));
});

test("P4: its check ids are parsed and completed from a finished run", () => {
  assert.equal(parseCorrelation(id("P4")).kind, "P4");
  const out = d({ checks: [chk("P4", { status: "in_progress", conclusion: null })], runs: runs([`7:${H}:${M1}`, 55]) });
  assert.deepEqual(out, { action: "complete", runId: 55 });
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok   ${name}`); } catch (e) { failed += 1; console.log(`FAIL ${name}\n     ${e.message}`); }
  }
  console.log(`\ntested: ${tests.length}  passed: ${tests.length - failed}  failed: ${failed}`);
  process.exit(failed ? 1 : 0);
})();
