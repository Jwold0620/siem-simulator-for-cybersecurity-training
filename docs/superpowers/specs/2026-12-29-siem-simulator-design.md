# SIEM Simulator: Design

**Date:** 2026-12-29
**Status:** Draft, waiting for approval
**Built for:** one person: an IT professional moving deeper into cybersecurity, training on their own computer.

**Decided by the user:** who it's for (themselves), the approach (real Splunk plus our own console; see section 6), and the computer it runs on (a Windows PC with 16 GB of memory or more). Their original request set the brief: realistic enterprise and MSP events, and an experience like Splunk and ThreatLocker.

Everything else is Claude's design. The biggest of those calls are marked *(my call)*, and every one of them is open to challenge.

---

## 1. What this is and why

A personal training range that runs on your own computer. A made-up MSP and its four client companies produce realistic logs around the clock. During a **shift**, attacks and harmless lookalikes are hidden in that noise. You investigate in **real Splunk**. You work alerts, app-approval requests and cases in a small **console** of our own. After each case, a **debrief** shows what really happened and what you missed.

**Why:** to build the defender's skills on logs that look like a real enterprise or MSP environment: spotting an attack among normal logs, working out how far it got, and deciding what to do about it. Searching happens in real Splunk because Splunk search skills are what carry over to a job.

**What success looks like:** after a few weeks of shifts, you can:

- triage an alert to a verdict quickly
- write the Splunk searches that scope an incident across several log sources
- recognize the common attack chains from the traces they leave
- justify each app-approval decision

The searches you write here also work unchanged on a real Splunk deployment.

## 2. Goals

1. **Consistent, realistic logs** from a fictional world that persists between sessions. The same people, machines and habits look the same in every log source.
2. **Incidents randomized every run**, so knowing the attack families doesn't tell you which one happened, to whom, when, or how.
3. **Real Splunk is the only place you search.** Each source's data is shaped the way that source really looks in Splunk.
4. **A console for what free Splunk lacks:** an alert queue, a ThreatLocker-style approval queue, cases, response actions, and debriefs graded against what really happened.
5. **One command to start**, and it stays within Splunk's free license.
6. **Teaching as it grades:** each debrief explains every key event, the search that finds it, the MITRE ATT&CK technique, and what a real responder would do.

## 3. Non-goals

- **Not a real SIEM.** It collects nothing from real machines.
- **Nothing malicious ever runs.** Attacks exist only as log lines. There is no malware, no exploit code and no real attacker tooling.
- **One user on one computer.** No accounts, no classrooms, no cloud hosting.
- **Not a copy of Splunk's or ThreatLocker's screens, names or branding.** The console borrows their workflows only. For example, ThreatLocker's "ringfencing" becomes "approve with restrictions".
- **No paid Splunk apps** (Enterprise Security and the like) and **no live threat-intelligence feeds**.

## 4. Anti-goals (failures even if everything runs)

- **Leaky data.** Anything in Splunk that gives away the answer. Examples:
  - a field that names the scenario
  - villain-sounding machine or file names
  - attack events landing on round-second timestamps
  - attackers always coming from a recognizable range of addresses
  - attacks being the only unusual thing in the logs
- **Predictability.** The same victim, time or indicators, run after run.
- **Fake formats.** Event IDs, logon types, status codes or field names that no real system produces. Skills learned on those don't carry over.
- **Breaking the license.** Splunk Free turns off search after 3 license warnings (days over 500 MB) in any 30-day window.
- **Fussy setup.** Needing more than one command to start, or needing a Splunk account.
- **Grading that rewards guessing.**

## 5. Constraints

- **Runs locally on the user's Windows PC** (16 GB of memory or more) with Docker Desktop and Docker Compose. Linux machines and Intel Macs should work too, but the Windows PC is the target. Splunk's stored data is capped (default about 20 GB, adjustable).
- **Splunk's container is built for Intel and AMD processors only** (checked against version 10.9, December 2026). That suits the target PC.
- **Splunk Free license by default:**
  - At most 500 MB of data a day. The generator aims for 400 MB a day or less, enforced by a hard daily budget that also counts backfilled history (see 7.5).
  - Under the free license, Splunk alerts don't fire, though scheduled searches still run. So the console runs the detections itself.
  - The free license has no login, so Splunk and the console listen on localhost only.
  - Splunk 10.x container images need `SPLUNK_START_ARGS=--accept-license` and `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com`. `SPLUNK_LICENSE_URI=Free` selects the free license.
- **No Splunk account needed.** Field definitions ship in our own Splunk app, bundled with the project, so Splunk's official add-ons aren't required.
- **Everything is fictional:** companies, people, domains, attacker infrastructure and file hashes.
  - Well-known real services (Microsoft 365, public DNS, Zoom) can appear as destinations, and real tool names (PowerShell, PsExec, AnyDesk) appear in process logs.
  - Attacker addresses and ordinary unknown addresses (staff home connections, travel) are drawn from the same pool, so an address range never gives the answer away.
  - Reputation lookups on the simulation's indicators go to a built-in Intel page, not the internet.
- **The answer key stays out of sight:**
  - Scenario definitions live in one folder (`scenarios/`) that the user stays out of.
  - Ground truth is stored outside Splunk and shown only in debriefs.
  - Plans, commit messages and this document describe scenario work at the family level only. This document deliberately doesn't list the full library.
- **Python** for the generator and the console *(my call: an IT professional who wants to tinker can read it, and it's the most common language in security tooling)*.
- **Tested against real Splunk during development.** The build workspace can run the Splunk container: Docker is installed and the 2.3 GB image can be downloaded.

## 6. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Everything in one browser page, with a homemade Splunk-style search | Nothing to install. But the search language only partly carries over to real Splunk, a browser can hold days of logs rather than weeks, and the homemade search engine is the largest and riskiest piece. |
| B | The generator feeding real Splunk, plus a page that grades your answers | The least custom software. But there's no alert queue under the free license, and the ThreatLocker-style approvals have nowhere to live. |
| **C** | **Real Splunk plus a small console of our own** | Real Splunk search skills, plus the alert queue, approvals, cases and debriefs. Costs: Docker, about 16 GB of memory, and two programs running (started together). |

**Picked: C** (the user's choice). Search skill is what carries over to a job, and the queues and debriefs are what no free tool provides.

## 7. Design

### 7.1 The world

One fictional MSP manages four clients *(my call on the mix)*:

| Client | Size | Setup |
|---|---|---|
| Dental practice | about 15 staff | Microsoft 365 only |
| Law firm | about 40 staff | Microsoft 365 plus a small on-site server |
| Nonprofit | about 25 staff | Microsoft 365; many volunteers and shared accounts |
| Manufacturer (the enterprise) | about 1,500 staff | Its own Active Directory synced to Microsoft 365, file and application servers, a VPN, and shop-floor machines |

- **Each client has:**
  - people, each with a name, role, department, working hours, usual locations, devices and normal apps
  - administrators and service accounts
  - workstations and servers
  - a FortiGate-style firewall and a Microsoft 365 tenant
- **The MSP** has its own technicians, who sign in to client systems.
- **The world is generated once from a seed** and kept between sessions, so you learn each client's normal over time. A command resets it.
- **Which machines send logs** *(my call)*: the manufacturer can't log every workstation within 500 MB a day. Its domain controllers and servers send everything, and only a subset of its workstations send endpoint logs, as many real MSPs do to keep SIEM costs down. Incidents always land on machines that send logs, but not always the obvious ones.

### 7.2 Log sources

| Source | What it covers | Phase |
|---|---|---|
| Windows Security log | Logons and failed logons, privileged logons, process creation, account and group changes, Kerberos, new services and scheduled tasks, log clearing | 1 |
| Sysmon | Process starts with command lines and hashes, network connections, file and registry changes, process access, DNS lookups | 1 |
| PowerShell script block logging | The content of the scripts that ran | 1 |
| Firewall (FortiGate-style) | Allowed and denied traffic, VPN logins, web filter and intrusion prevention hits | 1 |
| Entra ID sign-ins and Microsoft 365 audit | Sign-ins with location, MFA and conditional access results; mailbox rules and forwarding, file access, admin changes | 1 |
| App control audit (ThreatLocker-style, our own format) | Program runs, installs, elevations, USB storage and network events, each marked permitted, denied or restricted; approval requests | 2 |
| EDR alerts, remote-access and RMM tool logs, DNS server logs | | 2 |
| Email gateway and message trace, Linux SSH logs | | 3 |

**The shape rule:** every source looks the way it does in a typical Splunk deployment. That means the same sourcetype names and, for the fields that matter, the same field names as Splunk's official add-ons. Searches from tutorials and from Splunk's published detection library should run against this data. Our bundled Splunk app does the field work.

### 7.3 Normal activity

- **A workday rhythm** in the world's time zone: logons from about 8 a.m., a lunch dip, an evening tail and quiet weekends.
  - The default time zone is yours *(my call)*.
  - A setting moves the world into another time zone so its workday lines up with when you practice *(my call)*. Events always carry the real current time; only the world's working hours move. Splunk and the console both show times in the world's time zone. Left alone, an evening shift is a realistic quiet night shift.
- **People behave like people:** mistyped passwords, lockouts, password resets, travel, new hires and leavers, printers, file shares, Teams and web browsing.
- **IT behaves like IT:**
  - Patch Tuesday and software rollouts
  - RMM scripts, often encoded PowerShell
  - backups and vulnerability scans
  - MSP technicians signing in to servers
  - legitimate remote-support sessions
- **Deliberate lookalikes in the noise:** activity that looks like an attack and isn't.
- **Consistency across sources:** one action shows up in every source that would really see it, with matching machines, addresses and times.

### 7.4 Incidents

- **A scenario** is a multi-stage attack, or a harmless lookalike. Its details are randomized every run: the client, the victim accounts and machines, the timing within the shift, the technique used at each stage, the indicators, and the pace.
- **Each stage** writes events into several sources, and checks for containment before it runs (see 7.8).
- **The attack families include:**
  - identity attacks on Microsoft 365
  - phishing that leads to a compromised computer and spreads
  - brute force against exposed services
  - remote-access tool abuse through approval requests
  - data theft
  - Active Directory attacks at the manufacturer

  The full list is deliberately left out.
- **Every family has harmless twins** that trip the same detections.
- **Ground truth for each incident:** which stages ran or were blocked, the entities involved, the timeline, references to the key events, the ATT&CK techniques, and the ideal response.
- **Phase 1** ships at least 3 families with their twins. None of them may depend on approvals or response actions, which arrive in phase 2. Later phases grow the library.

### 7.5 Shifts (the core loop)

- **The world runs whenever the stack is up,** with normal activity only. Incidents happen only during a shift.
- **Starting a shift:** you choose a length (60, 90 or 120 minutes) and a tier. By default a shift brings roughly 4 to 6 alerts an hour, a mix of real attacks and lookalikes *(my call; the builder tunes it)*.
- **After downtime,** startup backfills the missing time (up to 24 hours) within the day's budget. That way, questions like "is this normal for this user?" have history to answer them.
- **Ending a shift** produces a shift debrief covering every incident, including the ones you never noticed.
- **Tiers** *(my call; you pick any tier freely, nothing is locked)*:
  1. **Triage:** single-stage incidents, mostly verdict calls, with hints available.
  2. **Investigation:** multi-stage incidents that you must scope across sources.
  3. **Hunt** (phase 3): quiet incidents that trip no alert. An intel bulletin in the console is your starting point.

### 7.6 Detections and the alert queue

- **Detection rules are plain files.** Each holds a name, severity, schedule, how far back it looks, an ATT&CK mapping, a description and the search itself (SPL).
- **The console runs the rules on a schedule** through Splunk's search API. It turns the results into alerts, without duplicates. Each alert shows the client and the entities involved, plus a link that opens that exact search in Splunk.
- **Rules fire on what's really in the logs.** So lookalikes produce genuine false positives, and quiet attacks produce nothing.
- **You can read the rules and add your own,** which is practice in writing detections.

### 7.7 Approval queue (phase 2)

- **A request shows:** the client, computer and user; the file path and hash; the publisher and signature status; how widely the file has been seen; and the user's stated reason.
- **Your options:**
  - approve for this computer
  - approve for the whole client
  - approve with restrictions (no internet, no file shares)
  - deny
  - open a case
- **Decisions have consequences:**
  - Approving something malicious lets its scenario continue.
  - Restricting it blocks its network stage, and the deny events appear in the logs.
  - Denying something legitimate earns a follow-up complaint from the user, and it counts in the debrief.
- **Most requests are legitimate:** updates, business applications, drivers. Some are not: unsigned files, renamed tools, cracked software, lookalike installers.
- **Every decision is also written to the app-control log** in Splunk.

### 7.8 Cases and response actions

- **A case holds:**
  - linked alerts and notes
  - pinned events, as Splunk links
  - a verdict: true positive, benign true positive or false positive
  - the scope (users and machines) and the initial access
  - the ATT&CK techniques and how far the attack got
- **Response actions (phase 2):** isolate a machine, disable an account, revoke sessions or reset a password, block an address or domain at the firewall, quarantine a file.
  - Each action is timestamped, and the generator obeys it.
  - A blocked stage leaves the evidence a real block would: firewall denies, logons failing because the account is disabled, an isolated machine going quiet.
  - Unnecessary actions show up in the debrief, with their business impact.

### 7.9 Debrief and grading

- **When:** at case close and at shift end.
- **It shows:**
  - the real timeline
  - each key event with the search that finds it, one click from Splunk
  - what you found and what you missed
  - the ATT&CK techniques, explained in plain language
  - what a real responder would do next
- **It grades:**
  - the verdict
  - how complete your scope was: you type the users and machines, and they're compared with the truth
  - your speed compared with the attack's progress
  - unnecessary actions and hints used

  It avoids multiple choice wherever possible.
- **A progress page** tracks your trends across shifts (phase 3).

### 7.10 What you'll see

The console has six tabs: Alerts, Approvals, Cases, Intel, Detections and Shift. Splunk opens in a separate browser tab at its usual address.

```
 Alerts (4)  Approvals (2)  Cases  Intel  Detections             Shift 0:42 / 1:30 · Tier 2
 ──────────────────────────────────────────────────────────────────────────────────────────
 SEV    TIME   CLIENT         ALERT                                           STATUS
 High   19:42  Manufacturer   Many failed logons followed by a success        New
 Med    19:37  Law firm       Sign-in from a country not seen for this user   New
 Low    19:21  Manufacturer   Encoded PowerShell command line                 Triaged
 Low    19:05  Dental         New service installed on a workstation          Closed · FP
 ──────────────────────────────────────────────────────────────────────────────────────────
 Many failed logons followed by a success · Manufacturer · 2 hosts · 1 account
 [Open search in Splunk]   [Add to case]   [New case]   [Close as false positive]
```

```
 Approval request · Law firm · LAW-WS-014 · 2 min ago
 File        C:\Users\<user>\Downloads\ZoomInstaller.exe
 Publisher   Zoom Video Communications, Inc. (signature valid)
 SHA-256     3f9a…c21e   ·   seen on 6 computers across 3 clients
 Reason      "Need this for a client call at 3"
 [Approve: this computer]  [Approve: whole client]  [Approve + restrict]  [Deny]  [Open case]
```

```
 Debrief · Case 14 · Verdict: true positive (correct)
 Scope        hosts 2 of 3 (one missed) · accounts 1 of 1
 Contained    after stage 3 of 5 · the attacker never reached the file server
 Key events   7 · you pinned 5        [show each with its Splunk search]
 Techniques   T1110 Brute Force · T1078 Valid Accounts · …
```

### 7.11 Setup

- **One `docker compose up`** starts Splunk, the generator and the console.
  - Splunk is at http://localhost:8000 and the console at http://localhost:8080.
  - The first start downloads about 2.3 GB for Splunk.
- **One settings file** holds the time zone and workday shift, the daily data budget, shift defaults, the world seed and the storage cap.
- **Commands** reset the world and wipe Splunk's data.

## 8. Build order

1. **Core loop:**
   - the world, and normal activity for the phase-1 sources
   - Splunk with the bundled app, data intake and the daily data budget
   - 3 attack families with their twins
   - detections, the alert queue, cases and debriefs
   - the Intel page, for looking up the simulation's addresses, domains and file hashes *(my call: investigations need it from day one; intel bulletins wait for phase 3)*
   - shifts with tiers 1 and 2
2. **MSP half:**
   - the app-control log, and the approval queue with its consequences
   - response actions with containment
   - EDR, RMM and DNS sources
   - more attack families
3. **Depth:**
   - the Hunt tier with intel bulletins
   - email and Linux sources
   - more attack families
   - writing your own scenarios
   - progress trends

*(My call: the approval queue depends on the scenario engine and on cases, so the core loop comes first.)*

## 9. Left to the builder

- Web framework, storage, project layout, scenario format, and how the generator and the console share state (approvals, response actions, ground truth).
- Exact client sizes, names, volumes within the budget and event mix; detection rule content; field-extraction details; the UI layout within the sketches above.
- Windows specifics: keep Splunk's data in Docker named volumes rather than in folders on the Windows drive (much faster under WSL 2), and use LF line endings for anything that runs inside a container.
- Format references: use public sample data as the yardstick for what each source looks like. Good sources are Splunk's attack_data and Boss of the SOC sets, OTRF Security-Datasets, and Microsoft's event documentation.
- The testing approach, which must include:
  - checks that each source's events match its real-world format
  - seeded runs, so tests repeat exactly
  - end-to-end runs against real Splunk
  - a leak check that searches Splunk data for anything revealing ground truth

## 10. Verify first (risks)

- **Data intake and the search API under the free license, without a login.** On day one, confirm in the build workspace that Splunk's HTTP Event Collector accepts data and that the search API answers under the Free license. Fallbacks, in order:
  1. Write events to files that Splunk watches.
  2. Use Splunk's trial license, or a developer license if Splunk still offers one.
  3. Run detections in Python instead of SPL. This is the last resort, because it loses SPL detection rules.
- **Matching field names** with the official add-ons is real work. Start with the fields that detections and debriefs use.
- **The budget and backfill:** license usage counts when data is indexed, not by the event's own timestamp. So backfilled history spends today's budget.
- **Memory on Windows:** by default, Docker Desktop's WSL 2 backend gets only part of the PC's memory (often half). Check that Splunk, the generator and the console fit within that, and document how to raise the limit if needed.
