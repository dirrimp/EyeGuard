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

## Asking again, in plain words (2026-12-10)

You answered "Yes the private git server can push branches". That did not say which of the choices you meant, so please pick one.

**1.** The server may send code changes to GitHub. Jonah clicks one button to turn each into a pull request for you. *(choice A above)*

**2.** The server may send code changes **and open the pull requests itself**. It would use a login from Jonah's account, limited to
this project, so it could also write comments under Jonah's name. *(choice B above)*

**3.** Neither. Changes keep coming from Jonah's Mac. *(choice C above)*

**A correction to what the first version said:** the agent **can already** write comments under Jonah's name today, from his Mac, because
it uses his GitHub login there. So choice 2 does not give it a new power; it puts that login on the server as well. It also means a
comment under Jonah's name does not prove Jonah typed it. Your own account is the one the agent cannot write from.

With 1 or 2, nothing changes the real system until you review and merge it.

Please comment **1**, **2** or **3**.
