# Question for Dad: may the EyeGuard agent move to my home server?

Nothing here is built. Nothing will be built until Dad answers in writing on this pull request. Merging this file is not an answer.

## Jonah's question
> "I want to move the EyeGuard agent to my home server so it keeps working when my laptop is closed. The server would get a key to my
> Mac and router. Screen monitoring would not see what is done through it. Are you OK with that?"

## What changes
- Today the agent works on the monitored Mac, on its screen.
- The agent itself gains no new ability. What changes is **where the keys sit**: a session on the server could change the monitored Mac
  or the router, and screen monitoring would not see it. That includes anyone else who controls the server, and I control it.
- Remote login to the Mac is being switched off today. A key to the Mac would mean switching it on again.
- "Keeps working when my laptop is closed" covers code, tests and reviews. It does not cover the Mac itself: a closed, sleeping
  laptop cannot be checked from anywhere.

## Safeguards proposed by the setup side (not built)
1. The agent gets its own account on the server.
2. It is not offered in the web terminal my phone can open.
3. Each use of those keys is logged.

**Limit, stated plainly:** that log would live on the server. Dad cannot see the server today, and I administer it, so I could change or
delete the log. Getting the log to Dad as it happens (for example into Dad's database) is **still open**: it has not been designed.

## The agent's conditions and recommendation
- **No general key to the Mac or the router.** If any access is wanted, each key runs one fixed, read-only check script and nothing
  else (no shell, no arguments, usable only from the server). The scripts go through a pull request Dad reviews. They print health
  facts only: never captured content, titles or secrets.
- **No write access to this repository from the server.** It opens pull requests from a separate copy (a fork) under its own separate
  login, so nothing on the server can push here or write comments in my name. My written comments are used as proof of my approvals.
- **No secrets:** not Dad's database admin key, not Dad's private key, not review images or anything captured.
- Router changes still go through a pull request and Dad.

**Recommendation:** move only the parts that need no key to the Mac or router (reviewing pull requests, writing code and running
tests), and keep Mac and router checks on the Mac. If Dad wants the checks moved too, only with the fixed read-only scripts above.
I do not recommend a general key.

## The alternative
Nothing changes. The agent stays on the Mac.

## How to answer
Please comment with one of:
- **A.** No. Everything stays on the Mac.
- **B.** Move only the parts that need no key to the Mac or router (recommended).
- **C.** B, plus the read-only check scripts.
- **D.** Yes to keys as in the question, with the three safeguards.

## Follow-up question (2026-12-10): one safeguard Jonah wants changed

Dad answered **D**. D includes safeguard 2, "not offered in the web terminal my phone can open". Jonah now asks to drop that one:
the agent **would** be offered in that web terminal. It stays in force until Dad says otherwise on this pull request.

**What changes if Dad says yes:** Jonah could give the agent instructions from his phone, including work that uses the keys to the Mac
and router, and nothing would appear on a screen that screen monitoring watches. The other two safeguards stay (the agent's own account;
a log of each use of the keys). The log still lives on the server and Dad still cannot see it.

**The agent's view:** this is the safeguard that mostly limits how easily that unseen route can be used. If the answer is yes, I suggest
getting the key-use log to Dad should be built first.

Please comment **yes** or **no**. Merging is not an answer.
