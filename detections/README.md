# Detection rules

Each `.toml` file here is one detection rule. Docker Compose mounts this folder at `/app/detections`, and the
console reads it again at every check, so a rule you add or edit runs from the next check. A file that isn't a
usable rule is skipped and reported with the reason.

```toml
id = "win_failed_then_success"           # lower-case letters, digits, _ or -; unique across the folder
name = "Many failed logons followed by a success"
severity = "high"                        # low, medium, high or critical
schedule_minutes = 5                     # how often it runs
lookback_minutes = 35                    # how far back each run searches
mitre = ["T1110"]                        # current Enterprise ATT&CK technique IDs
description = "What it looks for, in plain language, and how it commonly misfires."
entity_fields = ["user", "dest", "src_ip"]
spl = '''
index=wineventlog EventCode=4625
| stats count, min(_time) AS first_seen, max(_time) AS last_seen by client, user, dest, src_ip
| where count >= 10
'''
```

- **What the search must output.** `client`, `first_seen` and `last_seen` (epoch seconds, as `min(_time)` and
  `max(_time)` give) and a column for each of `entity_fields`, with one value per row: group by them. A missing
  column, or several values in one cell, makes that run an error, shown with the rule.
- **The time it searches.** From `lookback_minutes` ago up to one minute ago, so events still being indexed aren't
  missed. Make the lookback longer than the schedule, or activity between runs goes unseen.
- **One row, one detection.** A row with the same rule, client and entity values as an open alert last seen within
  twice the lookback updates that alert. Anything else raises a new one.
- **Each alert links to its search.** The link opens your rule's search in Splunk, narrowed to that alert's client
  and entities, over every run that saw it.
- **Write the SPL as a literal string** (`'''…'''`), so backslashes such as `IRONVALE\rvasquez` reach Splunk
  unchanged.
