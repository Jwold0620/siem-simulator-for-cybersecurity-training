# Phase 2 — Response actions (containment) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an analyst contain an incident from the console — isolate hosts, lock accounts, revoke sessions, block IPs — with those actions suppressing not-yet-emitted attack stages and feeding a new response grade.

**Architecture:** A pure containment model (`engine/containment.py`) describes actions and whether one covers a stage. The store persists containments in an additive table. The in-process `IncidentRunner` (held as `app.state.incidents`) records containments under its lock and, before emitting a due stage, skips any stage a containment covers. `grade_case` gains a `response_points` dimension computed from containments vs. the incident truth and the stage timeline. The console offers actions on a case's entities and shows the result in the debrief.

**Tech Stack:** Python 3.13, FastAPI + Jinja2 + Starlette, SQLite (one connection, one RLock, `transaction()`), pytest. Tests run without Splunk except those marked `splunk`.

**Spec:** `docs/superpowers/specs/2026-12-30-phase2-response-actions-design.md`

## Global Constraints

- No ground truth is written to Splunk; containment lives only in the SQLite store.
- Determinism/restart: suppression must be re-derived from persisted containments each `_due`, never by mutating a plan's stage list; `IncidentRunner._replan`'s stage-equality check must still pass after a restart with active containments.
- All containment, grading and suppression logic is unit-testable with no Splunk; only `tests/e2e/*` may need it (mark `splunk`).
- `CaseGrade` stays additive and clamped; after this change a perfect score is still 100: `VERDICT 35, SCOPE 20, TECHNIQUE 10, INITIAL_ACCESS 5, SPEED 10, RESPONSE 20`.
- Single process, locked runner: every new `IncidentRunner` method takes `self._lock`. The console reaches it as `request.app.state.incidents`.
- No answer-key tell: containment controls appear on every entity the analyst holds, never only on truly-compromised ones; twins offer the same controls.
- Line length ≤ 120. Starlette `TemplateResponse(request, name, context)` (request first; `status_code=` for 400/404). Jinja autoescaping on — no `| safe`.
- Containment is one-way in v1 (no un-isolate). `lock_account` and `revoke_sessions` both count as "account contained" for grading.

## Review Focus

- **Containing a benign twin's entity:** a benign incident has no preventable stages; the grade must give full response base minus the collateral penalty, not divide by zero. (Task 3 tests.)
- **Late containment:** a containment with `at` after a stage's `at` must neither suppress that stage (Task 6) nor count as neutralizing it (Task 3).
- **Restart with active containments:** after `restore()`, a covered stage stays suppressed and `_replan` still matches the planned stages. (Task 6 tests.)
- **An entity shared across two incidents in one case:** a containment on that entity covers the matching stages in each incident, and collateral is not charged. (Task 3 tests.)
- **`block_ip` vs a domain in `truth.external`:** only IP-shaped externals are blockable targets; a domain in `external` is neither a preventable target nor collateral. (Task 3 tests.)

---

## File Structure

- Create `src/siemsim/engine/containment.py` — `ContainmentAction`, action/kind tables, `covers()`.
- Modify `src/siemsim/db.py` — `containment` table in the schema list; `add_containment`, `containments_for_incident`, `mark_stage_prevented`; `StageRecord.status` gains `"prevented"`.
- Modify `src/siemsim/engine/runner.py` — `contain()`, suppression in `_due`, `restore()` reload.
- Modify `src/siemsim/grading/grade.py` — rebalanced maxes, `RESPONSE_MAX`, `CaseGrade.response_points` (+counters), `_response()`, `grade_case(..., containments=())`.
- Modify `src/siemsim/console/routes/cases.py` — `POST /cases/{id}/contain`; pass containments to `grade_case`.
- Modify `src/siemsim/console/templates/case.html`, `debrief.html` — action controls and the response breakdown.
- Create `tests/engine/test_containment.py`, `tests/store/test_containment.py`, `tests/e2e/test_response_e2e.py`; extend `tests/grading/test_grade.py`, `tests/engine/test_runner.py`, `tests/console/test_cases.py`, `tests/console/test_debrief.py`.

---

## Task 1: Containment model (pure)

**Files:**
- Create: `src/siemsim/engine/containment.py`
- Test: `tests/engine/test_containment.py`

**Interfaces:**
- Consumes: `StageRecord`/`PlannedStage` (both expose `.at: datetime` and `.entities: frozenset[str]`).
- Produces: `ACTIONS: tuple[str,...]`, `KINDS: tuple[str,...]`, `ACTION_KIND: dict[str,str]`, `fits(action,kind)->bool`, `ContainmentAction(incident_id:str, entity:str, kind:str, action:str, at:datetime)` (frozen), `covers(c: ContainmentAction, stage) -> bool`.

- [ ] **Step 1: Write the failing test** (`tests/engine/test_containment.py`)

```python
def test_action_kind_mapping():
    assert fits("isolate_host", "host") and fits("block_ip", "ip")
    assert fits("lock_account", "account") and fits("revoke_sessions", "account")
    assert not fits("isolate_host", "ip")

def test_covers_requires_entity_and_timing():
    stage = _stage(at=T(10, 0), entities={"MFG-FS01", "jdoe"})
    assert covers(_c("MFG-FS01", "host", "isolate_host", at=T(9, 0)), stage)      # before -> covers
    assert not covers(_c("MFG-FS01", "host", "isolate_host", at=T(10, 30)), stage)  # after -> no
    assert not covers(_c("OTHER", "host", "isolate_host", at=T(9, 0)), stage)       # wrong entity
```
(`_stage` = a tiny stub with `.at`/`.entities`; `_c` builds a `ContainmentAction`; `T` makes a datetime.)

- [ ] **Step 2: Run to verify it fails** — `pytest tests/engine/test_containment.py -v` → FAIL (module missing).
- [ ] **Step 3: Implement** `containment.py`: the tables, `fits`, the frozen dataclass, and `covers(c, stage) = c.entity in stage.entities and c.at <= stage.at`.
- [ ] **Step 4: Run to verify it passes.**
- [ ] **Step 5: Commit** (`containment.py` + its test).

## Task 2: Store — containment table, methods, prevented status

**Files:**
- Modify: `src/siemsim/db.py`
- Test: `tests/store/test_containment.py` (create `tests/store/__init__.py`)

**Interfaces:**
- Consumes: the schema list and `transaction()` in `db.py`; `ContainmentAction` from Task 1.
- Produces: `Store.add_containment(incident_id, entity, kind, action, at, shift_id) -> None`; `Store.containments_for_incident(incident_id) -> list[ContainmentAction]`; `Store.mark_stage_prevented(incident_id, seq) -> None` (sets `stages.status='prevented'`). `StageRecord.status` doc now lists `planned|ran|skipped|prevented`.

- [ ] **Step 1: Write the failing test** — add a containment for an incident, read it back as a `ContainmentAction`; mark a stage prevented and confirm the stage row's status reads `prevented`. Use a temp `Store` like the other store tests.
- [ ] **Step 2: Run to verify it fails.**
- [ ] **Step 3: Implement** — add `"CREATE TABLE IF NOT EXISTS containment (id INTEGER PRIMARY KEY AUTOINCREMENT, shift_id INTEGER, incident_id TEXT NOT NULL, entity TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, at TEXT NOT NULL)"` to the schema list; implement the three methods (times stored ISO, parsed back as the store does elsewhere).
- [ ] **Step 4: Run to verify it passes.** Also run `pytest tests/ -q -k "db or store or incident"` so no existing store test broke.
- [ ] **Step 5: Commit.**

## Task 3: Grade — the response dimension

**Files:**
- Modify: `src/siemsim/grading/grade.py`
- Test: `tests/grading/test_grade.py`

**Interfaces:**
- Consumes: `ContainmentAction`/`covers` (Task 1); `IncidentRecord`, `StageRecord`, `AlertRecord`, `CaseRecord`.
- Produces: `RESPONSE_MAX = 20`; rebalanced `VERDICT_MAX=35, SCOPE_MAX=20, TECHNIQUE_MAX=10, INITIAL_ACCESS_MAX=5`; `CaseGrade` gains `response_points:int, stages_neutralized:int, stages_preventable:int, collateral_actions:int`; `grade_case(case, incidents, alerts, world, containments: Sequence[ContainmentAction] = ()) -> CaseGrade`; helper `_response(incidents, alerts, containments) -> tuple[int,int,int,int]`.

**`_response` semantics (decided):**
- `truth_entities` = union over incidents of `truth.users ∪ truth.hosts ∪ {e for e in truth.external if _is_ip(e)}` (`_is_ip`: parses as an IPv4/IPv6 address).
- `collateral` = count of containments whose `entity` is not in `truth_entities`.
- `earliest_at` per incident = min linked `alert.created_at` (fall back to `incident.start_at` if none).
- `preventable` = `[(inc, stage)]` over malicious incidents where `stage.status in {"ran","prevented"}` and `stage.at > earliest_at(inc)`.
- `neutralized` = count of preventable `(inc, stage)` for which some containment `c` has `covers(c, stage)`.
- `base = RESPONSE_MAX if not preventable else round(RESPONSE_MAX * neutralized / len(preventable))`.
- `response_points = _clamp(base - COLLATERAL_COST * collateral, 0, RESPONSE_MAX)` with `COLLATERAL_COST = 5`.
- `total` now sums the six dimensions (ceiling 100).

- [ ] **Step 1: Write the failing tests** (extend `tests/grading/test_grade.py`), each naming the production change that makes it fail:

```python
def test_rebalanced_maxes_still_total_100():
    assert VERDICT_MAX + SCOPE_MAX + TECHNIQUE_MAX + INITIAL_ACCESS_MAX + SPEED_MAX + RESPONSE_MAX == 100

def test_response_full_when_every_preventable_stage_is_contained():
    # two-stage malicious incident; isolate the stage-2 host before stage 2's time
    g = grade_case(case, [inc], alerts, world, containments=[_c("MFG-FS01","host","isolate_host", at=STAGE2_AT - MIN)])
    assert g.stages_preventable == 1 and g.stages_neutralized == 1 and g.response_points == RESPONSE_MAX

def test_late_containment_earns_no_response():
    g = grade_case(case, [inc], alerts, world, containments=[_c("MFG-FS01","host","isolate_host", at=STAGE2_AT + MIN)])
    assert g.stages_neutralized == 0 and g.response_points == 0

def test_containing_a_clean_entity_is_collateral():
    g = grade_case(case, [inc], alerts, world, containments=[_c("CLEAN-PC","host","isolate_host", at=STAGE2_AT - MIN)])
    assert g.collateral_actions == 1 and g.response_points < RESPONSE_MAX

def test_benign_incident_full_response_unless_contained():
    assert grade_case(benign_case, [benign_inc], alerts, world, containments=()).response_points == RESPONSE_MAX
    assert grade_case(benign_case, [benign_inc], alerts, world,
                      containments=[_c(TWIN_HOST,"host","isolate_host", at=STAGE_AT)]).response_points < RESPONSE_MAX

def test_domain_in_external_is_not_a_blockable_target():
    # external has a domain; blocking the domain string is neither credit nor collateral
    g = grade_case(case, [inc_with_domain_external], alerts, world, containments=[_c(DOMAIN,"ip","block_ip", at=T0)])
    assert g.collateral_actions == 0
```
Also update existing grade tests that assert old max-based point values to the rebalanced numbers (they will fail until updated — that is expected and part of this task).

- [ ] **Step 2: Run to verify the new tests fail** and confirm which existing tests the rebalance breaks.
- [ ] **Step 3: Implement** the max changes, `CaseGrade` fields, `_response`, the `grade_case` signature and `total`; update the broken existing assertions to the rebalanced values.
- [ ] **Step 4: Run to verify** `pytest tests/grading -q` is green.
- [ ] **Step 5: Commit.**

## Task 4: Runner — record containment (no suppression yet)

**Files:**
- Modify: `src/siemsim/engine/runner.py`
- Test: `tests/engine/test_runner.py`

**Interfaces:**
- Consumes: `Store.add_containment`/`containments_for_incident` (Task 2); `ContainmentAction` (Task 1).
- Produces: `IncidentRunner.contain(incident_id, entity, kind, action, at) -> None` (takes the lock, persists, adds to an in-memory `self._containments: dict[str, list[ContainmentAction]]`); `restore()` also fills `self._containments` from the store for active incidents.

- [ ] **Step 1: Write the failing test** — on a runner with one active incident (use the existing `tests/engine/dummy.py` family), `contain(...)` then assert `containments_for_incident` returns it; build a fresh runner, `restore()`, and assert the containment is back in `self._containments`.
- [ ] **Step 2: Run to verify it fails.**
- [ ] **Step 3: Implement** `contain()` and the `restore()` addition. No change to `_due` yet.
- [ ] **Step 4: Run to verify it passes** (`pytest tests/engine/test_runner.py -q`).
- [ ] **Step 5: Commit.**

## Task 5: Console — contain route, case UI, wired grade (Step 1 ships here)

**Files:**
- Modify: `src/siemsim/console/routes/cases.py`, `src/siemsim/console/templates/case.html`, `src/siemsim/console/templates/debrief.html`
- Test: `tests/console/test_cases.py`, `tests/console/test_debrief.py`

**Interfaces:**
- Consumes: `app.state.incidents.contain` (Task 4); `Store.containments_for_incident` (Task 2); `grade_case(..., containments=...)` (Task 3).
- Produces: `POST /cases/{case_id}/contain` with form fields `entity`, `kind`, `action`; the case page lists each entity (case scope ∪ the entities of alerts linked to the case) with the action(s) that fit its kind; the debrief shows `response_points` and the neutralized/preventable/collateral counts.

- [ ] **Step 1: Write the failing tests** — POST `/cases/{id}/contain` with a valid `(entity, kind, action)` returns 303 and the containment is stored and reaches `app.state.incidents`; an action that does not fit the kind returns 400; the case page renders a contain control for a scoped entity; closing the case and viewing the debrief shows a response subtotal. Use the `tests/console/conftest.py` fixtures.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement** the route (validate with `fits`, call `store.add_containment` and `app.state.incidents.contain`), the `case.html` controls (every entity; no tell), the `grade_case` call at `cases.py:185` passing `[c for inc in incidents for c in store.containments_for_incident(inc.id)]`, and the `debrief.html` response section.
- [ ] **Step 4: Run to verify** `pytest tests/console -q` is green.
- [ ] **Step 5: Commit.** *(Step 1 of the slice is now shippable: actions are real and graded; the world does not yet change.)*

## Task 6: Runner — suppression (Step 2)

**Files:**
- Modify: `src/siemsim/engine/runner.py`
- Test: `tests/engine/test_runner.py`

**Interfaces:**
- Consumes: `covers` (Task 1), `self._containments` (Task 4), `Store.mark_stage_prevented` (Task 2).
- Produces: `IncidentRunner._suppressed(plan, stage) -> bool`; `_due` skips a suppressed stage before `stage.emit()` and records it prevented instead of ran.

- [ ] **Step 1: Write the failing tests** — a stage whose entity is contained before the stage's `at` does not emit and its store status becomes `prevented`; an uncovered stage still emits; a containment recorded after the stage's `at` does not suppress it; after `restore()` on a new runner, a previously covered future stage is still suppressed and `_replan` still matches (the planned stage list is unchanged).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement** `_suppressed` (any `c` in `self._containments[incident_id]` with `covers(c, stage)`), the skip + `mark_stage_prevented` in `_due` (a prevented stage contributes no groups and no held events, keeping `sent()`/`record_sent()` balanced), and ensure `due()`'s handout accounting treats prevented stages as not-run.
- [ ] **Step 4: Run to verify** `pytest tests/engine -q` is green, then `pytest -q` (whole default suite) is green.
- [ ] **Step 5: Commit.**

## Task 7: Console — surface "prevented"

**Files:**
- Modify: `src/siemsim/console/routes/cases.py`, `src/siemsim/console/templates/case.html`, `src/siemsim/console/templates/debrief.html`
- Test: `tests/console/test_cases.py`, `tests/console/test_debrief.py`

**Interfaces:**
- Consumes: stage status `prevented` (Task 6) via the incident records the console already reads.
- Produces: after a containment, the case view notes which stage(s) it prevented; the debrief lists prevented stages alongside the response subtotal.

- [ ] **Step 1: Write the failing tests** — with a contained incident whose later stage is prevented, the debrief page shows that stage as prevented and attributes it to the analyst's action.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement** the template/route additions (read stage status from the incident records; no new Splunk calls).
- [ ] **Step 4: Run to verify** `pytest tests/console -q` is green.
- [ ] **Step 5: Commit.**

## Task 8: End-to-end — containment suppresses real Splunk events

**Files:**
- Create: `tests/e2e/test_response_e2e.py`

**Interfaces:**
- Consumes: the running stack (the `tests/e2e/conftest.py` fixtures and the `splunk` marker, as `tests/e2e/test_families_e2e.py` uses them).
- Produces: one `@pytest.mark.splunk` test.

- [ ] **Step 1: Write the test** — start a shift with a multi-stage incident and a short first-incident delay; after the first stage's events land, isolate the stage-2 host via the console; advance past stage 2's time; assert a search for the stage-2 key events returns zero rows (the stage never reached Splunk), while an uncontained control incident's later stage does land.
- [ ] **Step 2: Run it** against the dev stack (`-m splunk`), reading credentials from the container as `tests/e2e` does; confirm it passes.
- [ ] **Step 3: Commit.**

## Closing checks

- [ ] `pytest -q` (whole default suite) is green.
- [ ] `grep -rn "RESPONSE_MAX\|response_points" src/siemsim/grading` shows the dimension wired into `total`.
- [ ] No `| safe` added to templates; all new lines ≤ 120 chars.

## Self-review notes (for the author)

- Spec coverage: actions (T1,T5), reactive consequence (T6), response grade (T3), legibility (T5,T7), families unchanged (truth already carries entities/externals — T3 only reads them). All design goals map to a task.
- Non-goals respected: no un-isolate, no new families, no coach, no investigation view.
- Type consistency: `ContainmentAction` fields and `covers()` are used identically in grade (T3) and runner (T6); `grade_case`'s new param defaults to `()` so existing callers/tests compile before T5 wires it.
