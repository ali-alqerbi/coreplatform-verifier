#!/usr/bin/env bash
# Focused mutations of poll.cjs: every mutant must make the suite fail. Usage: bash test/mutate-poll.sh <scratch dir>
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd); W=$1; rm -rf "$W"; mkdir -p "$W"
run() { # id description sed-expression
  rm -rf "$W/m"; mkdir "$W/m"; cp -r "$HERE/poll.cjs" "$HERE/test" "$HERE/trusted-repository-boundary" "$HERE/.github" "$W/m/"
  node -e 'const fs=require("fs");const [f,from,to]=process.argv.slice(1);let s=fs.readFileSync(f,"utf8");if(!s.includes(from)){console.log("ANCHOR MISSING");process.exit(3)}fs.writeFileSync(f,s.replace(from,to))' "$W/m/${FILE:-poll.cjs}" "$3" "$4" || { echo "$1 $2 :: anchor missing"; return; }
  out=$(node "$W/m/test/run-poll-tests.cjs" 2>&1 | tail -1)
  case "$out" in *"failed: 0"*) echo "$1 $2 :: SURVIVED ($out)";; *) echo "$1 $2 :: caught ($out)";; esac
}
run G00 "control (unmutated)" "const COOLDOWN_MS" "const COOLDOWN_MS"
run G01 "failed check re-evaluated every cycle" 'pr.merge_commit_sha !== latest.c.merge) return' 'true) return'
run G02 "cooldown disabled" '< COOLDOWN_MS) { stats.skipped' '< 0) { stats.skipped'
run G03 "dry run still sends" 'if (dryRun) continue;' ''
run G04 "fork filter removed" 'pr?.head?.repo?.full_name === `${owner}/${repo}`)' 'true)'
run G05 "success no longer stops evaluation" 'run.conclusion === "success")) return { action: "none" };' 'run.conclusion === "never")) return { action: "none" };'
run G06 "run lookup ignores merge commit" '${m[1]}:${m[2]}:${m[3]}` : null' '${m[1]}:${m[2]}:x` : null'
run G07 "stale threshold ignored" 'Number.isFinite(started(run)) && now - started(run) >= STALE_MS' 'true'
run G08 "check app id not filtered" 'run?.app?.id === appId && run?.name === CHECK_NAME' 'run?.name === CHECK_NAME'
run G09 "signature over a different body" 'createHmac("sha256", secret).update(body)' 'createHmac("sha256", secret).update("x")'
run G10 "workflow_run action wrong" 'action: "completed", workflow_run' 'action: "requested", workflow_run'
run G11 "pagination guard removed" 'if (page >= MAX_PR_PAGES) {' 'if (false) {'
run G12 "non-failure results never retried" 'return { action: Number.isFinite(finished) && now - finished < wait ? "none" : "evaluate" };' 'return { action: "none" };'
run G13 "recovery check completed from a run" 'if (awaitsWorkflow(c.kind)) {' 'if (true) {'
run G14 "wrong installation id in event" 'installation: { id: Number(target.installationId) }' 'installation: { id: 0 }'
run G15 "head repo name dropped from event" 'head: { sha: pr.head.sha, repo: { name: target.repo } }' 'head: { sha: pr.head.sha }'
run G16 "overdue check not re-evaluated when a run exists" 'if (stale(run)) return { action: "evaluate" };' ''
run G17 "duplicate titles keep the oldest run" '&& !map.has(key)' ''
run G18 "cancelled retry backoff removed" 'const wait = Math.min(COOLDOWN_MS * 2 ** attempts, RETRY_CAP_MS);' 'const wait = 0;'
run G19 "cancelled retry cap removed" 'Math.min(COOLDOWN_MS * 2 ** attempts, RETRY_CAP_MS)' 'COOLDOWN_MS * 2 ** attempts'
run G20 "check runs read from one page only" 'if (page >= MAX_CHECK_PAGES) throw new Error("too many check runs to list completely");' 'break;'
run G21 "4xx answer does not back off" 'if (result && result.status >= 400 && result.status < 500) {' 'if (false) {'
run G22 "runtime budget unchecked" 'minutes < 1) throw' 'false) throw'
run G23 "unknown conclusions treated as final" 'if (latest.run.conclusion !== "failure") {' 'if (latest.run.conclusion === "cancelled") {'
run G24 "queued status treated as completed" 'run.status !== "completed");' 'run.status === "in_progress");'
run G25 "exactly 300 pull requests refused" 'if (Array.isArray(next) && next.length > 0) throw' 'if (true) throw'
FILE=.github/workflows/verifier.yml
run G26 "recovery authorisation passed as a public variable" 'secrets.CPTV_RECOVERY_AUTHORISATION' 'vars.CPTV_RECOVERY_AUTHORISATION'
run G27 "manual runs live by default" 'default: true' 'default: false'
run G28 "pull_request trigger added" 'workflow_dispatch:' 'pull_request:'
run G29 "manual live run does not replace the poller" "&& !inputs.dry_run }}" "&& inputs.dry_run }}"
run G30 "permissions widened" 'permissions: {}' 'permissions: write-all'
run G31 "setup-node unpinned" 'setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020' 'setup-node@v4'
run G32 "scheduled runs live by default" "vars.LIVE != 'true'" "vars.LIVE == 'true'"
run G33 "manual dry_run input ignored" "format('{0}', inputs.dry_run) ||" "'true' ||"
run G34 "arithmetic back in an expression" "inputs.minutes || '345'" "inputs.minutes * 60 || '345'"
FILE=poll.cjs
run G35 "runtime cap removed" 'return Math.min(minutes, 350) * 60;' 'return minutes * 60;'
run G36 "failing run reports success" 'return healthy > 0;' 'return true;'
run G37 "never stops on repeated failure" 'if (failedInARow >= MAX_FAILED_CYCLES) {' 'if (false) {'
run G38 "failure streak not reset" 'healthy += 1; failedInARow = 0;' 'healthy += 1;'
run G39 "server errors ignored" 'if (!result || result.status === 0 || result.status >= 500) {' 'if (!result) {'
run G40 "force lost on a failed first cycle" 'cycle({ force: forcePending });' 'cycle({ force: forcePending && count === 1 });'
run G41 "raw error message logged" 'return SAFE_REASON.test(error?.message ?? "") ? error.message : String(error?.name ?? "Error");' 'return error?.message;'
FILE=.github/workflows/verifier.yml
run G42 "manual runs short by default" 'default: "345"' 'default: "10"'
FILE=poll.cjs
run G43 "stuck pull request never reported" 'now - failure.since >= FAILING_MS)) stats.stuck += 1;' 'false)) stats.stuck += 1;'
run G44 "one failed send is enough" 'failure.count >= MAX_FAILED_SENDS &&' 'true &&'
run G45 "ten minute floor removed" '&& now - failure.since >= FAILING_MS' ''
run G46 "success does not reset the count" '} else failures.delete(subject);' '}'
run G47 "loop ignores a stuck pull request" 'stuck = stats.stuck > 0;' 'stuck = false;'
run G48 "closed pull requests kept" 'if (!current.has(key)) failures.delete(key);' 'if (false) failures.delete(key);'
run G49 "refused workflow start not reported at once" 'result?.status === 502 || (failure.count' 'false || (failure.count'
