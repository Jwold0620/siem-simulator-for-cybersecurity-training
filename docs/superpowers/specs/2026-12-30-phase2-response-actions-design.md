# Phase 2 — Response actions (containment) design

**Status:** Approved — approach and the three open decisions resolved (see "Resolved decisions" at the end).
**Supersedes nothing.** Builds on the Phase 1 core loop (`docs/superpowers/specs/2026-12-29-siem-simulator-design.md`).

## Intent and why

Phase 1 lets an analyst *detect* an incident — triage an alert, pivot to Splunk, look up Intel, build a case,
and get graded on the verdict, scope, techniques, initial access and speed. It gives them nothing to *do* about a
true positive. The only actions on an alert are "open in Splunk" and "close as false positive." The moment a trainee
correctly identifies a live attack, the tool goes quiet — there is no containment, so the most important SOC muscle,
*response*, goes untrained.

Phase 2 adds **containment**: the analyst isolates hosts, locks accounts, revokes sessions and blocks IPs, and
those actions **change the scenario** — a containment taken in time stops the attacker's next stage from ever
reaching the logs. Grading rewards the right containment of the right entities at the right time, and penalizes
needless containment (isolating a clean host is business disruption). Investigation depth (richer pivoting,
attack-path views) is explicitly a *later* slice; this design is containment only.

The why, in one line: **make a true positive mean something** — give the analyst a decision with consequences and a
score that reflects how well they limited the damage.

## Goals

1. Four containment actions, each mapping to an attack surface one of the three families uses:
   - **Isolate host** — endpoint/server containment (phish_endpoint, exposed_service).
   - **Lock account** — disable an on-prem or cloud account (all families).
   - **Revoke sessions** — kill active cloud sessions/tokens (identity_m365).
   - **Block IP** — drop an attacker's external address at the firewall (exposed_service, C2/exfil).
2. **Reactive consequence:** a containment recorded at time *T* suppresses any *not-yet-emitted* stage whose
   entities it covers. The attack visibly stops when contained in time, and the analyst sees it stop.
3. **Response grading:** a new `response_points` dimension in `CaseGrade`, comparing the entities the analyst
   contained (and when) against the incident's truly-compromised entities and the stage timeline.
4. **Legibility:** acting gives immediate, visible feedback ("Contained MFG-FS01 — persistence stage prevented"),
   and the actions roll into the existing shift debrief.
5. The three existing families work with the new system **without re-authoring their scenarios** — the truth sets
   (`hosts`, `users`, `external`) and per-stage `entities` they already carry are the grading and suppression target.

## Non-goals (this slice)

- Investigation/enrichment upgrades: entity timelines, attack-path graphs, guided pivoting. Deferred to Phase 2b.
- More attack families. Deferred (roadmap Phase 2, separate plan).
- The stall-coach. Deferred (roadmap Phase 2, separate plan).
- Reversing a containment (un-isolate, unlock). One-way for v1; see Open decisions.
- New attacker *reactions* to containment (the attacker noticing and changing tactics). Suppression only: a
  contained stage does not fire; the attacker does not re-route around it within this slice.

## Anti-goals (ways this fails even if it "works")

- **Containment as an "I-win button."** If isolating entities raised the score without requiring correct detection
  first, the game degrades to "contain everything." Mitigation: you can only contain an entity you have identified
  in the case; and over-containment is penalized (below).
- **The action set as an answer-key tell.** Containment controls must appear on *every* entity, never only on the
  truly-compromised ones — otherwise which buttons are live leaks the answer, exactly the tell Phase 1's twin
  parity work removed. The twins must offer the same actions as real incidents.
- **Punishing the analyst for the engine's catch-up.** Backfilled historical stages (before the shift's "now")
  cannot be contained — they already happened. The grade must only hold the analyst responsible for stages that
  were still preventable when they had the alert.

## Constraints (inherited Phase 1 invariants — must not break)

- **No ground truth in Splunk.** Containment state lives in the console's SQLite store, never written to Splunk.
- **Determinism and restart.** The incident runner replans active incidents from their seeds after a restart and
  refuses to continue one whose stages no longer match (`runner._replan`). Containment state must persist and be
  re-applied on restart so a suppressed stage stays suppressed and `_replan`'s stage-equality check still holds
  (suppression must not alter the *planned* stage list, only whether a stage emits).
- **Tests run without Splunk.** All response logic (suppression, grading, persistence) must be unit-testable with
  no Splunk; only end-to-end tests may need it (marked `splunk`).
- **Grading stays additive and bounded.** `CaseGrade` sums independent per-dimension maxes and clamps the total;
  the response dimension slots in the same way.
- **Single process, locked runner.** The console and the generator run in one process; shift controls already call
  `IncidentRunner.activate()/end_shift()` from the web thread under `IncidentRunner._lock`. Containment reaches the
  runner the same way; every new runner method takes the lock.
- **Line length ≤ 120; Starlette `TemplateResponse(request, name, context)`; Jinja autoescaping on.**

## Approaches considered

1. **Graded-decision-only.** Record the analyst's actions and score them at debrief; the scenario is unchanged.
   Cheapest. Rejected as the primary model: in a log-replay trainer the attack's later events still stream in after
   you "contain," which reads as fake and teaches the wrong lesson (that response is cosmetic).
2. **Fully scripted branches.** Each family authors explicit alternate timelines per possible containment.
   Most controllable, but combinatorial authoring cost across families × actions × timing, and it re-writes every
   scenario. Rejected: does not meet the "families work without re-authoring" goal.
3. **Reactive via emit-suppression (chosen).** Stages already carry their `entities` and emit lazily — the runner
   calls `stage.emit()` only when a stage comes due (`engine/runner.py:137`). A containment that covers a stage's
   entities and predates its scheduled time makes the runner skip that emit. The attack stage never reaches the
   logs. No per-family authoring; the consequence falls out of the existing entity model. This is the design.

Within the chosen approach, build in **two steps** so value lands early:
- **Step 1 — actions are real and graded.** The four actions exist in the console, persist, and feed a
  `response_points` grade computed against the truth and the stage schedule (did you contain the right entities
  before their next stage's time?). The runner does **not** yet suppress. High value, no engine risk.
- **Step 2 — suppression.** The runner consults containment before `stage.emit()` and skips covered stages, and the
  console surfaces "stage prevented." This is the payoff and the only part that touches the generator loop.

## The design (decided)

### Actions and UX

- A containment action is `(incident_id, entity, kind, action, at, shift_id)` where `kind ∈ {host, account, ip}`
  and `action ∈ {isolate_host, lock_account, revoke_sessions, block_ip}`. `at` is the world-clock time the analyst
  acted (the runner's clock, so it is comparable to stage times).
- Actions are offered **on the entities inside a case** (the users/hosts/IPs the analyst has added while scoping),
  and on an alert's entities. They are offered for every entity regardless of truth (anti-goal: no tell). A matrix
  of which action applies to which `kind`: host → isolate_host; account → lock_account and/or revoke_sessions
  (revoke_sessions meaningful for cloud/M365 accounts); ip → block_ip.
- Acting POSTs to a console route (e.g. `POST /cases/{id}/contain` with `entity`, `kind`, `action`), which records
  the containment in the store and calls a new `IncidentRunner.contain(...)` under the lock. The response re-renders
  the case with the action marked taken and, in Step 2, a note of any stage it prevented.
- A containment is **one-way** in v1 (see Open decisions).

### Consequence model (Step 2 suppression semantics)

- A stage is **suppressed** iff an active containment covers it: the containment's entity is in the stage's
  `entities`, the containment's `at` is `≤` the stage's scheduled time, and the action matches the entity kind
  (isolate_host/lock_account/revoke_sessions for an account, block_ip for an IP).
- Suppression is checked in `_due`, immediately before `stage.emit()` (`engine/runner.py:135-137`): a suppressed
  stage is skipped, recorded as `prevented` (distinct from `ran`), and its held/future events are dropped.
- **Partial containment falls out for free:** if the attacker has already pivoted to host B, the stage on B lists B
  in its `entities`, so isolating A does not cover it and it still fires. Containing the right entities, early, is
  the skill.
- **Only not-yet-emitted stages are affected.** A stage already emitted (in `_out_stages`, or historical from
  backfill) cannot be un-done. This is correct and is also what keeps the analyst from being graded on
  pre-shift history.
- **Restart safety:** containments persist; on `restore()` the runner re-applies them so suppressed stages are not
  re-emitted. Suppression never mutates the planned stage list, so `_replan`'s stage-equality check is unaffected.

### Grading — the `response_points` dimension

- Added to `CaseGrade` alongside the existing five. Computed only for a malicious incident the analyst called a
  true positive (benign incidents and false-positive verdicts score response as N/A / full, mirroring how
  scope/technique are handled for benign cases today).
- **Target:** the incident's truly-compromised entities — `truth.hosts ∪ truth.users ∪ truth.external` — each with
  the time of the earliest *later* stage it could still have protected (its next pending stage at the moment the
  analyst had the linking alert).
- **Credit:** proportion of preventable entities the analyst contained with the correct action **before** that
  entity's next stage fired (prevented = full credit; contained-but-late = partial; never contained = none),
  analogous to `scope_points`' proportion-found.
- **Collateral penalty:** entities the analyst contained that are **not** in the truth (a clean host, a benign
  twin's entity) subtract from `response_points` — isolating production needlessly is a real cost. The penalty
  floors the dimension at 0 (never negative total contribution).
- **Weight and the /100 ceiling:** `RESPONSE_MAX = 20`; the five existing maxes rebalance to keep a perfect score
  at 100 — `VERDICT 35, SCOPE 20, TECHNIQUE 10, INITIAL_ACCESS 5, SPEED 10, RESPONSE 20`.
- The debrief lists, per entity: compromised? contained? in time? and the resulting response subtotal, plus the
  family's existing human-readable `ideal_response` prose as the "what good looked like" explanation.

### Persistence and wiring

- New store table `containment` keyed by shift/incident, with the tuple above; methods to add one and to read a
  shift's or incident's containments (for the runner's suppression check, the grade, and the debrief).
- `IncidentRunner` gains `contain(incident_id, entity, kind, action, at)` (takes the lock, persists, updates an
  in-memory index) and, in Step 2, a `_suppressed(plan, stage)` predicate consulted in `_due`. `restore()` reloads
  containments.
- Console: a contain route on cases (and alerts), the entity-action UI, and the debrief additions. No new Splunk
  interaction.

### What the families must provide

Essentially nothing new. They already populate `truth.hosts`, `truth.users`, `truth.external`, per-stage
`entities`, and prose `ideal_response`. The only possible addition (see Open decisions) is tagging which accounts
are cloud accounts, so the grade can prefer `revoke_sessions` over `lock_account` for M365 — otherwise both count
as "account contained" and the distinction is cosmetic in v1.

## What's left to the builder

- Exact store schema and migration for the `containment` table.
- Exact `CaseGrade` field name/order and the `_response` helper, mirroring `_speed`'s structure and tests.
- The `_suppressed` predicate's exact matching (kind↔action table) and how a prevented stage is recorded so
  `sent()`/`record_sent()` stays consistent (prevented stages produce no events and no held events).
- The console route shapes, the entity-action partial template, and the debrief additions.
- Whether twins need any change beyond offering the same actions (they should already, via the same entity UI).
- Test seams: unit tests for suppression (a stage with a contained entity does not emit; an uncovered stage still
  does; late containment does not suppress), for grading (prevented/late/missed/collateral), and for persistence +
  restart (a containment survives `restore()` and the stage stays suppressed). One `splunk` e2e: contain mid-shift
  and assert the prevented stage's events never land in Splunk.

## Slices / sequencing

- **2a-1:** actions + persistence + `response_points` grade + debrief, runner **not** suppressing. Shippable.
- **2a-2:** runner suppression + "stage prevented" surfacing. The payoff.
- **2b (separate plan, later):** investigation depth. Out of scope here.

## Resolved decisions

All three were decided as recommended (sign-off 2026-12-30):
- **Response weight:** `RESPONSE_MAX = 20`; rebalance the five existing dimensions to keep the ceiling at 100
  (`VERDICT 35, SCOPE 20, TECHNIQUE 10, INITIAL_ACCESS 5, SPEED 10`).
- **One-way containment in v1:** yes — un-isolate/unlock deferred to a later slice.
- **Cloud-account tagging:** skipped for v1 — `lock_account` and `revoke_sessions` count as the same
  "account contained" for grading; a session-specific suppression split is only made in Step 2 if a family needs it.

The original options, for the record:

1. **How much is response worth, and do we keep the ceiling at 100?** Recommendation: `RESPONSE_MAX = 20`, and
   rebalance the five existing maxes to keep a perfect score at 100 — e.g. `VERDICT 35, SCOPE 20, TECHNIQUE 10,
   INITIAL_ACCESS 5, SPEED 10, RESPONSE 20`. The alternative is to leave detection untouched and let the ceiling
   rise to 120 (response purely additive). Rebalancing says "response is half as important as the verdict";
   additive says "response is a bonus on top of detection." I recommend rebalancing — response is the point of
   Phase 2, and a 120 ceiling muddies the existing /100 debrief.
2. **One-way containment in v1?** Recommendation: yes. Un-isolate/unlock (and the judgment of *when* to lift
   containment) is its own lesson; defer it. Confirm you are fine shipping without it.
3. **Cloud-account tagging for revoke-vs-lock.** Recommendation: skip for v1 — treat lock_account and
   revoke_sessions as equivalent "account contained" for grading, and only make them distinct in Step 2 suppression
   if a family has a session-specific stage that lock alone should not stop. Confirm, or ask for the finer grade now.
