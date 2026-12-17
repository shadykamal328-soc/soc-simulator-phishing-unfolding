# Splunk queries for alert triage

Reusable SPL from this investigation. Set the time picker to **All time** in the simulator. Field names follow this dataset (`host.name`, `process.*`, `datasource`); in a real Splunk you may see `ComputerName`, `Image`, `ParentImage`, `CommandLine` instead.

## Email alerts

```spl
# Everything about one sender domain: has the company talked to it before?
index=* "trendymillineryco"
| table _time datasource sender recipient subject attachment direction

# Who else received the same email or attachment? (scope)
index=* datasource=email (sender="*hatmakereurope.xyz" OR attachment="ImportantInvoice*")
| table _time sender recipient subject attachment

# A user's inbox around the alert
index=* datasource=email recipient="michael.ascot*"
| table _time sender subject attachment direction

# Anything on endpoints that touched the domain (did anyone click?)
index=* "fashionindustrytrends" NOT datasource=email
| table _time host.name process.name process.command_line

# All emails with attachments
index=* datasource=email attachment!="None"
| table _time sender recipient subject attachment
```

## Process alerts (Sysmon)

```spl
# Full timeline of one host: the single most useful query
index=* "host.name"="win-3450"
| sort _time
| table _time event.code process.parent.name process.name process.command_line process.working_directory

# What did one process do? (the process and all its children)
index=* "process.pid"=3728 OR "process.parent.pid"=3728
| sort _time
| table _time process.parent.name process.name process.command_line

# Office / mail / explorer spawning shells
index=* process.name IN ("powershell.exe","cmd.exe","wscript.exe","mshta.exe")
  process.parent.name IN ("outlook.exe","winword.exe","excel.exe","explorer.exe")
| table _time host.name process.parent.name process.command_line

# PowerShell download cradles and encoded commands
index=* process.name="powershell.exe"
  (process.command_line="*DownloadString*" OR process.command_line="*IEX*" OR process.command_line="*-enc*" OR process.command_line="*-ExecutionPolicy Bypass*")
| table _time host.name process.parent.name process.command_line

# Share mapping, copying and cleanup
index=* "host.name"="win-3450" (process.name="net.exe" OR process.name="Robocopy.exe" OR "FinancialRecords")
| table _time process.name process.command_line

# DNS exfiltration: many lookups to one domain
index=* process.name="nslookup.exe"
| rex field=process.command_line "\.(?<domain>[\w-]+\.\w+)$"
| stats count dc(process.command_line) AS unique_queries BY host.name domain
| sort - count

# Was a host part of the incident? (quick yes/no for false positives)
index=* "host.name"="win-3451" ("powershell" OR "nslookup" OR "net.exe" OR "ngrok" OR "haz4rdw4re")

# Spread of an IOC across the estate
index=* "haz4rdw4re.io" | stats count BY host.name
```

## Habits

- Always `table` the fields you care about; raw events hide the story.
- Pivot on **PID** and **parent PID**, not only on process names.
- `host` in this dataset is the log collector; the endpoint is `host.name`.
- `sourcetype` here is `_json` for everything; filter on `datasource` instead.
