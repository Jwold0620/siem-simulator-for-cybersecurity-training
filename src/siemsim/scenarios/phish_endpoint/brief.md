# phish_endpoint: a phishing email leads to a compromised computer that spreads within the client

Any client is eligible (all four have at least two logging workstations). The victim is a person whose workstation
runs Sysmon. The spread goes to a second logging host in the same client — a server or another workstation, chosen
at random for variety. The baseline never spawns a shell from an Office app, so the chain's first step is new to
the logs.

## The real incident

### Stage 1: the phish and the foothold (on the victim's workstation)

The person opens a malicious document and its macro runs. An Office app (WINWORD or EXCEL) spawns PowerShell with
an encoded command (Sysmon 1 and 4688, parent the Office app). Script-block logging records the decoded downloader
(4104). The payload then beacons to a command-and-control address: 30 or more short HTTPS sessions to one external
host within a few minutes, from this workstation alone, each a FortiGate session and a Sysmon 3 by powershell.exe.

Delivery variants:

- **attachment**: Outlook opens the document straight from its attachment cache. Technique T1566.001.
- **link**: Outlook opens a browser on a link, the browser fetches the document into Downloads, and the person
  opens it there. Technique T1566.002.

Fires `office_child_shell`, `ps_encoded_command` and `fw_rare_destination`.

Key events: the Office app spawning PowerShell; the first beacon.

### Stage 2: stealing credentials (on the same workstation)

The payload opens LSASS with the access rights a memory dump needs (Sysmon 10, GrantedAccess among the dumping
set, SourceImage a program outside the rule's known-good list), then runs a few read-only discovery commands
(`whoami /all`, `systeminfo`, `net view`, `ipconfig /all`, `tasklist`), each a child of the shell.

Fires `lsass_access`.

Key events: the LSASS access; the first discovery command.

### Stage 3: spreading within the client (to the second host)

With the stolen credentials the payload reaches the second host: a network logon (4624 type 3) to that host from
the workstation, a tool copied across (Sysmon 11 on the second host), and persistence left behind.

Persistence variants:

- **service**: a service installed on the second host whose program sits in a public folder (4697). Fires
  `win_service_installed`.
- **admin**: the compromised account added to the second host's local Administrators group (4732). Fires
  `win_admin_group_add`.

Key events: the network logon to the second host; the persistence.

### Tier 1

One stage: the document spawns the encoded PowerShell and it beacons out.

## The twin: a reporting macro that launches PowerShell

An analyst's workbook runs a macro that launches an encoded PowerShell to refresh a report. Excel spawns
PowerShell with an encoded command, exactly as the real foothold does, so it trips `office_child_shell` and
`ps_encoded_command`. But the script only reads: it fetches from a well-known Microsoft endpoint that many of the
client's computers talk to (so `fw_rare_destination` does not fire — the destination is neither rare nor
single-homed), never opens LSASS, and never leaves the workstation.

- Stage 1: Excel spawns the encoded PowerShell, which connects to the Microsoft endpoint.
- Stage 2: the PowerShell reads local data (a registry query and a file read) and writes the refreshed workbook.
- Stage 3: Excel saves the report to the person's OneDrive folder and connects once more to the same endpoint.

Tier 1 is stage 1 alone.

The real incident and the twin always share `office_child_shell` and `ps_encoded_command`.

## Randomized

The client, the victim and their workstation, the second host, the Office app, the delivery variant, the C2
address and its host name, the beacon count and spacing, the discovery commands and their order, the persistence
variant, the new service's or account's name and the program's public folder, and every gap. The attacker's C2
address is never anyone's home or an office. The twin: the analyst and their workstation, the report name, and the
Microsoft endpoint.

## Techniques

- Stage 1: T1566.001 (attachment) or T1566.002 (link), T1204.002, T1059.001, T1027, T1105, T1071.001.
- Stage 2: T1003.001, and discovery T1033, T1082, T1016, T1057.
- Stage 3: T1021.002, T1570, and T1543.003 (service) or T1098 (admin).
- The twin: none.

## Truth

- users: the victim. hosts: the victim's workstation and the second host. external: the C2 address.
- initial_access: T1566.001 or T1566.002 (grading matches on the parent, T1566).
- The twin: users the analyst, hosts their workstation, external none; its intel knows the Microsoft endpoint as
  clean.
- Hints read the same for the real incident and the twin.
