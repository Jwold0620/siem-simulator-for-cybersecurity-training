# identity_m365: a Microsoft 365 account taken over (answer key)

Any of the four clients. Everything happens in the cloud: each stage pairs Entra sign-ins (`azure_eventhub`) with
Microsoft 365 audit records (`o365_management_activity`), so every stage writes two sources. The family writes
only audit operations the baseline also writes (file operations) plus the inbox rule and mailbox operations that
are the point of it; it never writes `UserLoggedIn`, `UserLoginFailed` or `MailItemsAccessed`, which the baseline
doesn't, so their mere presence can't give an incident away.

## Real (malicious)

One victim: a staff member with a workstation. The attacker works from one address (`attacker_ip`, never anyone's
home or office address) and receives mail at a lookalike of the client's domain.

| Stage | Variants (technique) | What it writes |
|---|---|---|
| 1. Access | **spray** (T1110.003, T1078.004): one wrong-password sign-in (50126) for each of 10 to 15 other staff, spread over a few minutes, from a scripting user agent; the victim's sign-in succeeds with a single factor. **fatigue** (T1621, T1078.004): 3 to 6 sign-ins refused at the MFA step (500121) from a desktop browser, then one the victim approves. **token** (T1539, T1550.004, T1078.004): one successful sign-in with MFA that carries the victim's own browser, relayed by a phishing proxy; only the address and country differ. | Then a file opened in the victim's OneDrive from the same address. |
| 2. Mailbox | **forward** (T1114.003): `New-InboxRule` that forwards, redirects or forwards as attachment, all mail or mail about invoices and payments, under a junk name. **forward and hide** (T1114.003, T1564.008): the same rule plus a second one moving mail from the MSP or about passwords and odd sign-ins to RSS Feeds or Conversation History, marked read. **mailbox** (T1114.003): `Set-Mailbox -ForwardingSmtpAddress`, keeping a copy. | A non-interactive Outlook on the web sign-in from the address first. |
| 3. Collection | **sharepoint** or **onedrive** (T1213.002): 12 to 40 documents downloaded in a few minutes from the victim's department site or OneDrive. | A non-interactive SharePoint sign-in from the address first. |

Tier 1 is one stage: the access variant, then the Outlook on the web sign-in and the forward rule.

Initial access: T1078.004. Expected detections: `o365_external_forward_rule` always; `entra_password_spray`
(spray); `entra_mfa_denied_then_success` (fatigue); `entra_new_country` when the victim has a week of sign-ins and
the address is in another country (only with baseline history).

Key events: the first spray failure and the victim's success; the first MFA refusal and the approval; the token
sign-in; the first file opened; each rule; the first and last download.

Intel: the address and the lookalike domain, through `attacker_intel` (known in 60% of cases).

## Twin (benign): an approved forward to an outside firm

The victim works in the department that deals with the client's outside firm (dental: Front Office and a billing
service; law: Accounting or Administration and an accounting firm; nonprofit: Finance and Operations or
Development and a bookkeeper; mfg: Finance or Purchasing and a freight audit service). Everything comes from the
person's own office or home address on their usual device.

| Stage | Variants | What it writes |
|---|---|---|
| 1. Signs in | **office**: Outlook on the web from the office address, no second factor (as the baseline in the office). **phone away**: from home, 3 or 4 MFA refusals over a few minutes, then the approval (trips `entra_mfa_denied_then_success`). | A file opened or edited. |
| 2. Forward | `New-InboxRule` or `Set-InboxRule` forwarding only the firm's kind of mail (named words) to the firm's intake address, under a descriptive name (trips `o365_external_forward_rule`). | An Outlook on the web sign-in first. |
| 3. Files | 2 to 6 documents downloaded from the department site. | A SharePoint sign-in first. |

Tier 1 is one stage: the sign-in and the forward. Techniques: none (nothing here is an attack). Intel: the firm's
domain is clean.

## Randomized

Client; victim; for real incidents the sprayed accounts, the address, the user agents, the lookalike domain and
mailbox name, the rule's name, action, conditions and hiding folder; the stage gaps (lead 0.3 to 2 minutes, then 4
to 25 and 4 to 30 minutes, compressed with each stage's own span when the window is short); the access, mailbox and
collection variants; for twins the sign-in variant, the rule operation and the number of files.
