# exposed_service: password guessing against an internet-facing Remote Desktop port

Two servers accept Remote Desktop straight from the internet through a port forward on the client's firewall:

| Server | Client | Accounts | Lockout |
|---|---|---|---|
| LAW-SRV01 | law | its own local accounts (no domain) | none on local accounts |
| MFG-APP01 | mfg | IRONVALE domain accounts | the domain locks an account after 5 bad passwords |

Nothing in the baseline reaches either server from the internet, so every connection here is new to the logs.

## The real incident

The account that gets in is one with admin rights on the server, so what follows is possible:

- LAW-SRV01: the server's built-in Administrator, a local account that is no one person.
- MFG-APP01: one of mfg's IT admins or privileged service accounts.

### Stage 1: guessing the password

Every try is one connection to port 3389 through the firewall (a `fortigate_traffic` line naming the server as
`tranip`). Every miss is a 4625, logon type 3 over NTLM, from the attacker's address; at mfg the domain controller
also writes 4776. The last try works: a 4624, logon type 3, from the same address.

Variants:

- **guess** (law only): 12–30 tries at the one account. The local account has no lockout, so the guessing goes on.
  Fires `win_failed_then_success`.
- **spray** (both servers): one try each at 15–24 account names: staff accounts, a few names that don't exist on
  the server (SubStatus 0xc0000064), and the account that works. At mfg one try per account stays under the
  lockout. Fires `win_password_spray`.

Key events: the first miss and the success.

### Stage 2: the Remote Desktop sign-in

A 4624, logon type 10, from the same address (with 4672, as the account is an admin), then 3–5 commands opened from
a command prompt in that session, each a 4688 and a Sysmon 1: `whoami /all`, `net localgroup administrators`,
`ipconfig /all`, `systeminfo`, and at mfg also `net group "domain admins" /domain`. Fires `rdp_from_internet`.

Key events: the type 10 logon and the first command.

### Stage 3: keeping a way back in

Variants:

- **account**: a new local account on the server (`net user <name> * /add`: 4720, 4724, 4722) added to
  Administrators (4732). Fires `win_admin_group_add`.
- **service**: a program copied into a public folder through the Remote Desktop session (Sysmon 11 by the
  session's explorer.exe), then installed as a service that starts with Windows (`sc.exe create`, 4697 with
  ServiceStartType 2). Fires `win_service_installed`.

Then the attacker disconnects and the firewall logs the Remote Desktop connection with its duration and totals.

Key events: the account's creation and its addition to Administrators; or the copied file and the service.

### Tier 1

One stage: the guessing, then the Remote Desktop sign-in and a `whoami /all` a minute or two later.

## The twin: a technician's direct Remote Desktop session

One of Ridgeline's technicians connects straight to the server's Remote Desktop port instead of through the SSL
VPN, with their own account (a local account on LAW-SRV01, their IRONVALE account at mfg). Where they connect from
is decided per stage when the stage plays, from the technician's own baseline workday: the MSP's office during it,
their home otherwise. The truth's wording names neither.

- Stage 1: 1–3 misses (4625, an out-of-date saved password), then the Remote Desktop sign-in (4624 type 10).
  Fires `rdp_from_internet`.
- Stage 2: one to three admin consoles. Half the time they also install the server's application update, which
  registers its service under Program Files (4697 by the computer itself). Fires `win_service_installed` then.
- Stage 3: they sign off (4647, 4634) and the firewall logs the whole connection.

Tier 1 is stage 1 and one admin console.

The real incident and the twin always share `rdp_from_internet`.

## Randomized

The server (and so the client), the account that gets in (at mfg), the guessing variant (at law), the number and
order of tries and the names tried, the commands and their order, the persistence variant, the new account's or
service's name and the program's folder, every gap, and the attacker's address (never anyone's home or an office).
The twin: the technician, the number of misses, the consoles, and whether the update is installed.

## Techniques

- Stage 1: T1110.001 (guess) or T1110.003 (spray).
- Stage 2: T1133 (initial access), T1021.001 (as `rdp_from_internet` maps it), T1078.003 (law's local account) or
  T1078.002 (mfg's domain account), and per command T1033, T1069.001, T1016, T1082, T1069.002.
- Stage 3: T1136.001 and T1098 (account); T1105 and T1543.003 (service).
- The twin: none.

## Truth

- users: the mfg account's person; none at law, where the account is the built-in Administrator. hosts: the server.
- external: the attacker's address. Intel reports it for Remote Desktop password guessing.
- The twin: users are the technician, hosts the server, external none, as the address is chosen at play time.
  Intel knows both of the technician's addresses as clean.
- Hints read the same for the real incident and the twin.
