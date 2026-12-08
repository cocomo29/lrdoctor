<p align="center">
  <img src="assets/logo.png" alt="LR Doctor" width="460">
</p>

Read-only health check for the LogRhythm System Monitor Agent. Runs on the agent host, reads the agent's own files, prints one verdict and the causes underneath it.

The agent already logs why a log source is failing, which Data Processor it is talking to and whether its heartbeats are answered. On a busy host that is thirty lines a second into `scsm.log`, every collection failure logged twice, with the hostname in the middle of the sentence. `lrdoctor healthcheck` reads `scsm.ini` and `scsm.log`, live-tests the Data Processor addresses it finds there, and turns all of it into a short report: what is working, which log sources are failing and why, and what to do about each cause.

It changes nothing. No service restarts, no config edits, no registry writes.

## Run it

Download `lrdoctor.exe` from the [latest release](https://github.com/cocomo29/lrdoctor/releases/latest), copy it anywhere on the agent host and run it from PowerShell or cmd:

```
lrdoctor.exe healthcheck
```

Or from source, with Python 3.10 or newer:

```
pip install -r requirements.txt
python -m lrdoctor healthcheck
```

There is nothing to configure. The install directory comes from the `scsm` service's registry entry; everything else comes from the agent's own `config\scsm.ini` and `logs\scsm.log`.

<p align="center">
  <img src="assets/healthcheck-1.png" alt="lrdoctor healthcheck: verdict, agent, working, log sources" width="900">
</p>

<p align="center">
  <img src="assets/healthcheck-2.png" alt="lrdoctor healthcheck: issues and checklist" width="900">
</p>

## What it checks

| Area | What is checked | Taken from |
|---|---|---|
| Data Processor address | Primary and secondary address, each live-tested with a TCP connect. The "primary" is often a private address the agent cannot actually reach. | `[Mediator 1]` in scsm.ini |
| Heartbeats | Sent against answered, time of the last reply, average and worst round-trip | heartbeat lines in scsm.log |
| Log delivery | Logs and MB flushed, number of batches, average batch time, last flush | `FlushMessageQueue` lines |
| Local backlog | `InQueue` at the last maintenance pass, TCP and TLS frame queues | `End Maintenance` lines |
| Collection | Cycles and average logs per second, agent memory over the window | collection and memory lines |
| Log sources | Delivering, quiet (read but returning nothing), failing by cause, never seen; compared with the agent's own source count and with scsm.ini | per-source `Read N entries` lines, `N log source ids` lines, `[Message Source]` sections |
| Remote event log collection | RPC server unavailable, access denied, expired collection password, subscription, open and read failures, grouped by cause with the hosts and sources affected | `***ERROR***` lines |
| File, share and Office 365 sources | Path access denied, invalid Office 365 config file | `***ERROR***` lines |
| Data Processor connection | Failed connection attempts, "no longer accepting logs", Data Processor unavailable, reconnect pauses | `***WARNING***` lines |
| Agent acceptance | Agent still pending acceptance in Deployment Manager | `Pending Acceptance` lines |
| Spooling | `CanLoadSpoolFiles=False` | scsm.log |
| Pending syslog devices | Devices already sending data that are not accepted as log sources yet, with DNS name, type, first and last seen | acceptance-pending and virtual source lines |
| Stale log | No log activity for a day or more | last timestamp in scsm.log |
| Everything else | Any other error or warning, collapsed by message shape so one message about thirty hosts is one row, with a note naming the known cause that shares its hosts | `***ERROR***` and `***WARNING***` lines |
| Notices | Event text that could not be rendered, quiet sources, sources that keep overrunning the collection cycle | scsm.log |

The steps under each issue come from LogRhythm's documentation and knowledge base articles. When lrdoctor has no cause for a message it shows the message as the agent wrote it and says so. It does not guess.

## Reading the output

- **VERDICT** comes first: `HEALTHY`, `DEGRADED`, `BROKEN` or `UNKNOWN`, with the reasons in one sentence. `BROKEN` means the agent cannot talk to the Data Processor at all. `DEGRADED` means anything in ISSUES. `UNKNOWN` means the log has nothing recognisable in it.
- **AGENT** shows what the agent says about itself (host, version, OS), the scsm.ini settings, and the live probe of each Data Processor address.
- **WORKING** is the evidence that things are fine: heartbeats answered, logs delivered, no backlog, collection rate, memory.
- **LOG SOURCES** splits the agent's own source count into delivering, quiet, failing by cause, and not seen.
- **PENDING LOG SOURCES** appears only when a device is sending data that has not been accepted yet, with the accept steps.
- **ISSUES** is one row per cause, not per message, with the line count, when it was last seen and what is affected.
- **CHECKLIST** lists the affected hosts and sources under each issue and the `[ ]` steps to take.
- **NOTICES** holds the things that look alarming and usually are not.
- **SUMMARY** gives the line and issue counts.

## Flags

| Flag | Effect |
|---|---|
| `--lines N` | Analyse only the last N lines of scsm.log. The default is the whole file. |
| `--full` | List every affected host and log source instead of the first few with `+N more`. |
| `--save PATH` | Also write an uncoloured copy of the report to that file, for a ticket or an email. Give a folder instead (`--save .`) and it writes `lrdoctor-healthcheck-<date>.txt` inside it. |

## Worth knowing

- `lrdoctor.exe` is an unsigned PyInstaller build. Some endpoint protection products flag unsigned single-file Python executables the first time they see one. Whitelist it, or run from source.
- Elevation is usually not needed: it reads the `scsm` service's registry key and the agent's own files. If the logs folder is locked down on your build, run it from an elevated prompt.

## Planned

- Network-side checks from the agent to the Data Processor and to collection targets (DNS, TCP, TLS, RPC)
- RPC automation
- Automated deployments
- A GUI
