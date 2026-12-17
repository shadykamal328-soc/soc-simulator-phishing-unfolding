# Lessons learned (including my mistakes)

Mistakes are part of learning. These are the ones I made in this run and what I do differently now.

| # | What I did | Why it was wrong | What I do now |
|---|---|---|---|
| 1 | Closed alerts 1000–1003 together in one false-positive case report | 1001 and 1002 were **process** alerts I had not investigated, and the report text only described the email in 1000 | Group alerts only when they share the same root cause and evidence; investigate every alert before closing it |
| 2 | Looked up `10.114.189.3` in threat intel | That is the internal log collector (`host` field), not an attacker IP; private IPs have no reputation | Use `host.name` for the endpoint; only check external IPs and domains |
| 3 | Entered a full email address in the URL/IP checker | The tool checks domains/URLs/IPs; the address may not be parsed | Check the domain part only |
| 4 | Filtered with `NOT sourcetype=*mail*` | Every event here is `sourcetype=_json`, so the filter removed nothing | Inspect field values first; filter on `datasource=email` |
| 5 | My host query showed rows with empty fields | They were non-process events (registry, file) without `process.*` fields | Add `event.code` to the table to see the event type |
| 6 | First instinct on every email was "phishing" | Most suspicious-looking emails were plain spam with no payload | Ask: is there a payload (attachment/URL)? did anyone interact? is there activity on a host afterwards? |
| 7 | Was about to close process alerts one by one | Ten `nslookup` alerts were one attack | Pivot on the parent PID and close related alerts with one incident narrative |

## What worked
- Building a host timeline first, then pivoting on PID 3728.
- Linking the email to the host activity by time and user.
- Recognising Base64/ZIP data inside DNS queries.
- Checking parent process, path and command line before calling a Windows binary malicious.

## Next practice
- More SOC Simulator scenarios and TryHackMe SOC Level 1 rooms on Splunk and phishing.
- PowerShell logging (4104) and DNS analysis.
- Writing shorter, clearer case reports under time pressure.
