# The service_role key: usable from `main` only

## The gap
`SUPABASE_SERVICE_ROLE_KEY` was a repository Actions secret. GitHub gives a repository secret to any workflow run in this repo,
including a workflow file added or edited on a branch by anyone with write access. Branch protection on `main` does not stop that,
because nothing has to be merged. The workflows' own triggers do not help either: the branch brings its own triggers.

Not tested on purpose (testing it would mean reading the key). On 2026-12-10 the visible run history showed no push or scheduled run
from a branch other than `main`. Runs can be deleted, so that is not proof.

## The fix (this PR does half; Dad does the half that matters)
Merging alone changes nothing. **The gap closes only when the repository secret is deleted.** Dad, as repo admin, in this order:

1. Settings -> Environments -> New environment, named exactly `publish`.
2. In it: "Deployment branches and tags" -> "Selected branches and tags" -> add the branch rule `main`. Add no tag rule.
   Add NO required reviewers and no wait timer: publishing must stay automatic, or the manifest lags and tamper alerts fire.
3. In it: add environment secret `SUPABASE_SERVICE_ROLE_KEY` (value from the Supabase dashboard).
4. Merge the PR. The merge runs "Purge old review frames" once; it must be green.
5. Settings -> Secrets and variables -> Actions -> delete the REPOSITORY secret `SUPABASE_SERVICE_ROLE_KEY`.
6. Next day, check the scheduled purge run is green. That run proves the environment secret works on its own. If it fails with
   "secret is not set", add the environment secret again; do not put the repository secret back.

`FRAME_PURGE_ENABLED` is a repository variable and stays where it is.

## What stays true
Code merged to `main` can use the key, so Dad's review of every change under `.github/` is still the control.
