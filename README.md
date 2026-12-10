# CorePlatform trusted verifier (poller)

Runs the reviewed v21p verifier handler (`trusted-repository-boundary/`, byte-identical to the reviewed release) as a
scheduled GitHub Actions job. `poll.cjs` is the only new logic. It lists open pull requests, drives the handler with
signed events, and prints counts only. This repository is public: it holds code and policy hashes, never secrets.
The GitHub App private key is an environment secret; the App id and installation id are environment variables.

## Hardening checklist for this repository (owner)
- Keep it free of collaborators and deploy keys; the App key can write to the CorePlatform repository.
- Settings, Actions, General: "Fork pull request workflows" require approval; workflow permissions read-only.
- Settings, Rules: a ruleset on `main` blocking force-push and deletion.
- Two-factor authentication on the owning account.
- The recovery authorisation is an environment secret named `CPTV_RECOVERY_AUTHORISATION` (never a variable): step logs here are public.

## Going live
Scheduled and manual runs are **read-only dry runs** until the environment variable `LIVE` is set to exactly `true` (scheduled) or a manual run unticks `dry_run`. Setting `LIVE` is the go-live switch; remove it to stop evaluating.
