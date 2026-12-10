# Question for Dad: may my private git server push branches to this repository?

Nothing is built. Nothing will be built until Dad answers in writing on this pull request. Merging this file is not an answer.

## Jonah's question
My home server runs my own private git service. I would like the EyeGuard agent to work there and push its branches from there to this
repository, so you can review them as pull requests like today. May the server have push access?

## What stays the same
- Nothing reaches `main` without a pull request and your review: no direct push, force push or deletion of `main`, and no bypass.
- The database key is now usable by `main` only, so a pushed branch cannot read it.

## What changes
A credential that can write to this repository would sit on a server that I administer. Anyone controlling that server could create,
change or delete branches other than `main`, including ones that are not theirs.

## Two ways to do it
**A. A deploy key (recommended).** You add it yourself (Settings -> Deploy keys, "Allow write access"), and you can remove it any time.
It works for this repository only and can only move git branches. It **cannot** comment, review, open or merge pull requests, or change
settings, so nothing on the server can write in my name or yours. Opening the pull request is then one click by me on GitHub.

**B. A token from my account**, limited to this repository (code and pull requests, no workflow permission). The server can open pull
requests by itself. It could also **post comments as me**, and my written comments are used as proof of my approvals, so those would
no longer prove I wrote them.

**C. No.** Branches are pushed from the Mac, as today.

## Condition on the setup (A or B)
The git service's "push mirror" feature must **not** be used: it overwrites the destination to match, and would delete branches here
that it does not have. Only the agent's own new branches are pushed.

Please comment **A**, **B** or **C**.
