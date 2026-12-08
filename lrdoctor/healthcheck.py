# `lrdoctor healthcheck`: verdict, agent facts and cause-grouped issues from the real scsm.log.

import re
import textwrap
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from enum import Enum

from termcolor import colored

from lrdoctor.discovery import AgentConfigSnapshot, decodeLogBytes, tcpConnect

_ErrorMarker = "***ERROR***"
_WarningMarker = "***WARNING***"

# Confirmed-significant substrings; they count as warnings even without a ***WARNING*** marker.
_NeedsAttentionSubstrings = (
    "CanLoadSpoolFiles=False",
    "Received Data Processor unavailable message from mediator",
    "before attempting reconnect",
    "Pending Acceptance",
)

# Observed on real agents: routine health lines only appear at LogLevel=4; at 2 only warnings/errors are written.
_VerboseLogLevel = "4"

DefaultMaxLines = 0

_WIDTH = 100


class LineState(Enum):
    OK = "ok"
    FAIL = "fail"
    WARN = "warn"
    NA = "na"


_StateColor: dict[LineState, tuple[str | None, list[str] | None]] = {
    LineState.OK: ("green", None),
    LineState.FAIL: ("red", None),
    LineState.WARN: ("yellow", None),
    LineState.NA: (None, ["dark"]),
}


def _c(text: str, fg: str | None, color: bool, attrs: list[str] | None = None) -> str:
    if not color:
        return text
    return colored(text, fg, attrs=attrs)


def classifyLogLine(line: str) -> LineState:
    if _ErrorMarker in line:
        return LineState.FAIL
    if _WarningMarker in line:
        return LineState.WARN
    if any(substring in line for substring in _NeedsAttentionSubstrings):
        return LineState.WARN
    return LineState.OK


@dataclass
class _Probe:
    label: str
    host: str | None
    port: int | None
    reachable: bool | None
    note: str


def _parsePort(rawPort: str | None) -> int | None:
    if not rawPort:
        return None
    try:
        return int(rawPort)
    except ValueError:
        return None


def _probeAddresses(snapshot: AgentConfigSnapshot) -> list[_Probe]:
    probes = []
    for label, host, rawPort, isPlaceholder in (
        ("Primary", snapshot.rawHost, snapshot.rawPort, snapshot.hostIsPlaceholder),
        ("Secondary", snapshot.rawSecondaryHost, snapshot.rawSecondaryPort, False),
    ):
        if not host or isPlaceholder:
            probes.append(_Probe(label, None, None, None, "(not configured)"))
            continue
        port = _parsePort(rawPort)
        if port is None:
            probes.append(_Probe(label, host, None, None, "port not set, cannot test"))
            continue
        probes.append(_Probe(label, host, port, tcpConnect(host, port), ""))
    return probes


_LogLinePrefixRe = re.compile(
    r"^(?P<timestamp>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[[^\]]*\]\s*(?P<message>.*)$"
)
_TimestampFormats = ("%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S")
_TrailingAddressRe = re.compile(r"\s+\d{1,3}(?:\.\d{1,3}){3}:\d+\s*$")

_HostChannelRe = re.compile(r"\(([^():\s]+):[^()]*\): ")
_SourceRe = re.compile(r"Failed to (?:open|read) log source \(?(?P<source>.+?)\)?: ")
_PathDeniedRe = re.compile(r"Access to the path '([^']+)' is denied")
_O365FileRe = re.compile(r"Invalid Office365 Config File (.+)$")
_VirtualSourceRe = re.compile(
    r"(?:Failed to resolve virtual source identifier|Acceptance pending message received for identifier) ([^\s:]+)"
)
_PendingAcceptRe = re.compile(r"Acceptance pending message received for identifier (\S+) \(([^)]*)\)")
_ResolveFailRe = re.compile(r"Failed to resolve virtual source identifier ([^\s:]+): (.+)$")
_VirtualInfoRe = re.compile(
    r"Sent virtual source info request for identifier (\S+) \(([^)]*)\) - Server Type: (\S+) to mediator (\S+)"
)
_MediatorAttemptRe = re.compile(r"Failed connection attempt to (Mediator \d+ Alias \d+ \([^)]+\)): (Error #\d+.*)$")
_ParensAddressRe = re.compile(r"\(([^)]+)\)")
_FormatFailRe = re.compile(r"Failed to format event log message - ([^:]+):.*?(ErrorCode:\d+.*)$")

_HbSentRe = re.compile(r"Sent heartbeat to mediator to (\S+)")
_HbReplyRe = re.compile(r"Heartbeat reply received from mediator to (\S+)")
_HbTimeRe = re.compile(r"Heartbeat time from mediator \S+: ([\d.]+)")
_FlushRe = re.compile(r"FlushMessageQueue Sent (\d+) logs \((\d+) bytes\) to Data Processor & Indexer (\S+) in ([\d.]+) ms")
_MaintRe = re.compile(
    r"End Maintenance: Log Totals: Read=(\d+) Flushed=(\d+) Flushed in session=(\d+) InQueue=(\d+) "
    r"TCP Frame Queue Count= ?(\d+) TLS Frame Queue Count= ?(\d+)"
)
_MemoryRe = re.compile(r"Agent service private memory usage=(\d+) MB")
_AgentInfoRe = re.compile(r"SendHeartbeat agent info: (.+)$")
_AgentInfoFields = {
    "hostname": re.compile(r"(?:^|,)HOSTNAME=([^,]*)"),
    "version": re.compile(r"(?:^|,)VERSION=([^,]*)"),
    "os_version": re.compile(r"(?:^|,)OSVERSION=([^,]*)"),
    "os_type": re.compile(r"(?:^|,)OSTYPE=([^,]*)"),
    "ips": re.compile(r"(?:^|,)IPS=\[([^\]]*)\]"),
}
_ReadRe = re.compile(r"Read (\d+) entries from (.+?) in [\d.]+s$")
_SourceIdsRe = re.compile(r"^(\d+) log source ids to attempt reading\.$")
_MarkUnreachableRe = re.compile(r"^Marking log source: \d+, (.+?) as unreachable\.$")
_NotCompletedRe = re.compile(r"^Log message source \((.+?)\) has not completed - duration: ")
_CollectRateRe = re.compile(r"^Took \d+ sources [\d.]+ seconds to collect \d+ logs - avg ([\d.]+) logs/sec$")

# Message fragments are verbatim from real scsm.log files; the steps come from LogRhythm's documentation and knowledge base, never our own theories.
_KnownErrors: tuple[tuple[tuple[str, ...], str, str, str, tuple[str, ...]], ...] = (
    (("Access to the path",), "file_share_denied",
     "File/share log source access denied", "",
     ("Grant the Agent's service account read access to the path shown, or correct the path/credentials on that log source.",)),
    (("Invalid Office365 Config File",), "o365_config",
     "Office 365 log source config file invalid", "",
     ("Fix or recreate the config file shown -- the agent refuses to open this source until it parses.",)),
    (("The password for this account has expired",), "password_expired",
     "Collection account password expired", "",
     ("Reset/renew the password for the account used to collect from these hosts, then update it on the affected log sources' Event Log Credentials.",)),
    (("The RPC server is unavailable",), "rpc_unavailable",
     "Remote host unreachable (RPC server unavailable)", "",
     ("Confirm each host is up, then check TCP 135 and the dynamic RPC range (default 49152-65535) from this agent to it.",
      "On the host, confirm the 'Remote Event Log Management' Windows Firewall rule group is enabled and the RPC and Remote Registry services are running.",
      "From this agent, test one of the hosts: Resolve-DnsName <host> and Test-NetConnection <host> -Port 135.")),
    (("Access is denied",), "access_denied",
     "Remote event log access denied (credentials)", "",
     ("Confirm the collecting account is in each host's Event Log Readers group (the *domain* group for Domain Controllers).",
      "If only one channel fails (commonly Security), check that channel's SDDL: wevtutil gl <channel>.",
      "Check the LogRhythm Console's Entity/Host record for an Entity Host credential override first -- it silently supersedes the Agent's own account.")),
    (("Failed to parse log data",), "parse_failure",
     "Failed to parse log data (source not named)",
     "The agent does not name the log source in this message, so it can't be attributed here.",
     ()),
)

_PendingAcceptStep = "Accept it in Deployment Manager -> Log Sources tab -> New Log Sources grid (LogRhythm docs: 'Accept New Log Sources')."
_PendingDnsStep = "If the agent also reports 'No such host is known' for the identifier, add a DNS record so it resolves."

_KnownWarnings: tuple[tuple[tuple[str, ...], str, str, str, tuple[str, ...]], ...] = (
    (("Failed to resolve virtual source identifier", "Acceptance pending message received for identifier"), "virtual_source_pending",
     "Syslog source not yet accepted (data rejected)",
     "A syslog/virtual log source is sending data; the agent rejects it until the log source is accepted.",
     (_PendingAcceptStep, _PendingDnsStep)),
    (("Failed connection attempt to Mediator", "Failed to complete heartbeat communication", "no longer accepting logs",
      "Unable to get host entry information for mediator", "Received Data Processor unavailable message from mediator",
      "before attempting reconnect"), "dp_connection",
     "Data Processor connection failures", "",
     ("From this agent, test the Data Processor port: Test-NetConnection <Data Processor host> -Port 443 (40000 for unidirectional mode).",
      "Confirm the Mediator service is listening on the Data Processor: netstat -ano | findstr :443 (or :40000 for unidirectional mode).",
      "Review scmedsvr.log on the Data Processor for inbound connection attempts/rejections.")),
    (("Pending Acceptance",), "agent_pending",
     "Agent pending acceptance in Deployment Manager", "",
     ("In Deployment Manager, check the System Monitors tab's 'New System Monitor Agents' grid for this host by name/GUID.",
      "If found there, accept it: System Monitors tab -> New System Monitor Agents grid -> select -> right-click -> Actions -> Accept.")),
    (("CanLoadSpoolFiles=False",), "spooling",
     "Logs spooling locally (CanLoadSpoolFiles=False)",
     "A symptom layer on top of an intermittent Data Processor connection, not primarily a disk-space problem.",
     ("Re-check the Data Processor connection: the Primary/Secondary DP probe under AGENT and any Data Processor connection failures under ISSUES.",
      "Confirm antivirus/endpoint protection is excluding the documented state/suspense file paths.")),
)

_CauseShort = {
    "rpc_unavailable": "RPC unreachable",
    "access_denied": "access denied",
    "password_expired": "password expired",
    "file_share_denied": "file/share access denied",
    "o365_config": "O365 config invalid",
    "subscription": "subscription failed",
    "open_event_log": "could not be opened",
    "read_source": "read failed",
}

# Variable parts of otherwise-unknown messages are replaced so per-host / per-ID variants collapse into one row.
_Placeholders = (
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<ip>"),
    (re.compile(r"\bS-1-\d+(?:-\d+)+\b"), "<sid>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"), "<guid>"),
    (re.compile(r"\b(MsgSrcID|Log Source) \d+\b"), r"\1 <n>"),
    (re.compile(r"# \d+\b"), "# <n>"),
)

# Agent messages that embed a host, log source or MsgSrcID: one family per message shape, titled with the agent's own
# fixed wording (no cause is implied); the variable parts become the affected hosts/sources and the detail breakdown.
_HostChannel = r"(?P<host>[^:()\s]+):(?P<channel>.+?)"
_SubscriptionHint = "make sure the FilePath and/or Event Log Credentials for this source are correct"
_Families: tuple[tuple[re.Pattern, str, str, str], ...] = (
    (re.compile(rf"^MsgSrcID \d+\. Failed to render publisher name - {_HostChannel} - (?P<detail>.+)$"),
     "publisher_name", "Failed to render publisher name", ""),
    (re.compile(rf"^MsgSrcID \d+\. Failed to render event log message - {_HostChannel} - (?P<detail>.+)$"),
     "message_render", "Failed to render event log message", ""),
    (re.compile(rf"^MsgSrcID \d+\. Failed to retrieve next event logs \(Number Read = \d+\) - {_HostChannel} - (?P<detail>.+)$"),
     "retrieve_next", "Failed to retrieve next event logs", ""),
    (re.compile(r"^MsgSrcID \d+\. Failed to read event log message # \d+: (?P<detail>.+)$"),
     "read_message", "Failed to read event log message", ""),
    (re.compile(r"^MsgSrcID \d+\. Error getting SID # \d+: (?P<detail>.+?)(?:\. Key in dictionary: .*)?$"),
     "sid_lookup", "Error getting SID", ""),
    (re.compile(r"^LogonUser call failed with error while getting Machine OS version for machine: (?P<host>\S+)\s*\. "
                r"Exception msg::(?P<detail>.+)$"),
     "logon_user", "LogonUser call failed while getting the machine OS version", ""),
    (re.compile(rf"^(?:Failed to open log source (?P<source>.+?): )?Failed to open event log: Failed to create event log "
                rf"subscription - {_SubscriptionHint} \({_HostChannel}\): (?P<detail>.+)$"),
     "subscription", "Failed to create event log subscription",
     f"The agent's own hint on this message: {_SubscriptionHint}."),
    (re.compile(r"^(?:Failed to open log source (?P<source>.+?): )?Failed to open event log: (?P<detail>.+)$"),
     "open_event_log", "Failed to open event log", ""),
    (re.compile(r"^Failed to read log source \((?P<source>.+?)\): (?P<detail>.+)$"),
     "read_source", "Failed to read log source", ""),
    (re.compile(r"^Couldn't remove message source: (?P<source>.+?) from the tracking collection\.?$"),
     "tracking_remove", "Couldn't remove message source from the tracking collection", ""),
    (re.compile(r"^Unable to get Operating System version for log source (?P<source>.+)$"),
     "os_version", "Unable to get Operating System version for log source", ""),
    (re.compile(r"^Failed to obtain remote clock information for remote Event Log source (?P<source>.+?) "
                r"\((?P<host>[^()]*?)\s*\) - (?P<detail>.+)$"),
     "remote_clock", "Failed to obtain remote clock information for remote Event Log source", ""),
    (re.compile(r"^Log Source \d+, (?P<source>.+?) was not found in the Tasks Collection\.?$"),
     "tasks_collection", "Log Source was not found in the Tasks Collection", ""),
    (re.compile(rf"^Error while closing {_HostChannel} for message source (?P<source>.+?): (?P<detail>.+)$"),
     "close_error", "Error while closing a channel for message source", ""),
)


def _splitLogLine(line: str) -> tuple[str | None, str]:
    match = _LogLinePrefixRe.match(line)
    if not match:
        return None, line
    return match.group("timestamp"), match.group("message")


def _parseTimestamp(text: str | None) -> datetime | None:
    if not text:
        return None
    for fmt in _TimestampFormats:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def _groupKey(message: str) -> str:
    text = _TrailingAddressRe.sub("", message).strip()
    for pattern, placeholder in _Placeholders:
        text = pattern.sub(placeholder, text)
    return text


def _first(pattern: re.Pattern, text: str) -> str | None:
    match = pattern.search(text)
    return match.group(1).strip() if match else None


@dataclass
class _Finding:
    key: str
    title: str
    note: str = ""
    whatToDo: tuple[str, ...] = ()
    count: int = 0
    lastTimestamp: str | None = None
    hosts: Counter = field(default_factory=Counter)
    sources: Counter = field(default_factory=Counter)
    details: Counter = field(default_factory=Counter)

    def add(self, timestamp: str | None, host: str | None = None, source: str | None = None,
            detail: str | None = None) -> None:
        self.count += 1
        if timestamp:
            self.lastTimestamp = timestamp
        if host:
            self.hosts[host] += 1
        if source:
            self.sources[source] += 1
        if detail:
            self.details[detail] += 1


@dataclass
class _PendingSource:
    identifier: str
    name: str | None = None
    serverType: str | None = None
    resolveError: str | None = None
    mediator: str | None = None
    firstTimestamp: str | None = None
    lastTimestamp: str | None = None
    reports: int = 0

    def seen(self, timestamp: str | None) -> None:
        if timestamp:
            self.firstTimestamp = self.firstTimestamp or timestamp
            self.lastTimestamp = timestamp


@dataclass
class _LogAnalysis:
    totalLines: int = 0
    analyzedLines: int = 0
    firstTimestamp: str | None = None
    lastTimestamp: str | None = None
    errors: dict[str, _Finding] = field(default_factory=dict)
    warnings: dict[str, _Finding] = field(default_factory=dict)
    notices: dict[str, _Finding] = field(default_factory=dict)
    errorLines: int = 0
    warningLines: int = 0
    noticeLines: int = 0
    routineLines: int = 0
    agentInfo: dict[str, str] = field(default_factory=dict)
    heartbeatsSent: int = 0
    heartbeatReplies: int = 0
    heartbeatAddresses: Counter = field(default_factory=Counter)
    lastHeartbeatReply: str | None = None
    heartbeatTimes: list[float] = field(default_factory=list)
    flushBatches: int = 0
    flushedLogs: int = 0
    flushedBytes: int = 0
    flushMs: list[float] = field(default_factory=list)
    flushAddresses: Counter = field(default_factory=Counter)
    lastFlush: str | None = None
    lastMaintenance: dict[str, int] | None = None
    lastMaintenanceTimestamp: str | None = None
    memoryMb: list[int] = field(default_factory=list)
    sourceReads: dict[str, list[int]] = field(default_factory=dict)
    totalSources: int | None = None
    markedUnreachable: Counter = field(default_factory=Counter)
    notCompleted: Counter = field(default_factory=Counter)
    collectionCycles: int = 0
    collectionRates: list[float] = field(default_factory=list)
    pendingSources: dict[str, _PendingSource] = field(default_factory=dict)

    @property
    def deliveringToDp(self) -> bool:
        return self.heartbeatReplies > 0 or self.flushBatches > 0

    @property
    def hasHealthFacts(self) -> bool:
        return bool(self.heartbeatsSent or self.heartbeatReplies or self.flushBatches or self.lastMaintenance)

    @property
    def windowSeconds(self) -> float | None:
        first, last = _parseTimestamp(self.firstTimestamp), _parseTimestamp(self.lastTimestamp)
        if first is None or last is None:
            return None
        return max((last - first).total_seconds(), 0.0)


def _recordKnown(findings: dict[str, _Finding], table, text: str, timestamp: str | None, extract) -> bool:
    for substrings, key, title, note, whatToDo in table:
        if any(substring in text for substring in substrings):
            finding = findings.setdefault(key, _Finding(key, title, note, whatToDo))
            finding.add(timestamp, **extract(key, text))
            return True
    return False


def _errorFields(key: str, text: str) -> dict:
    return {
        "host": _first(_HostChannelRe, text),
        "source": _first(_SourceRe, text),
        "detail": _first(_PathDeniedRe, text) or _first(_O365FileRe, text),
    }


def _warningFields(key: str, text: str) -> dict:
    if key == "virtual_source_pending":
        return {"detail": _first(_VirtualSourceRe, text)}
    if key == "dp_connection":
        attempt = _MediatorAttemptRe.search(text)
        if attempt:
            return {"detail": f"{attempt.group(1)}: {attempt.group(2).strip()}"}
        return {"detail": text}
    return {}


def _recordPending(analysis: _LogAnalysis, timestamp: str | None, text: str) -> bool:
    match = _PendingAcceptRe.search(text)
    if match:
        pending = analysis.pendingSources.setdefault(match.group(1), _PendingSource(match.group(1)))
        pending.name = match.group(2).strip() or pending.name
        pending.reports += 1
        pending.seen(timestamp)
        return True
    match = _ResolveFailRe.search(text)
    if match:
        pending = analysis.pendingSources.setdefault(match.group(1), _PendingSource(match.group(1)))
        pending.resolveError = match.group(2).strip()
        pending.seen(timestamp)
        return True
    match = _VirtualInfoRe.search(text)
    if match:
        pending = analysis.pendingSources.setdefault(match.group(1), _PendingSource(match.group(1)))
        pending.name = match.group(2).strip() or pending.name
        pending.serverType, pending.mediator = match.group(3), match.group(4)
        pending.seen(timestamp)
        return True
    return False


def _recordFamily(findings: dict[str, _Finding], text: str, timestamp: str | None) -> bool:
    for pattern, key, title, note in _Families:
        match = pattern.match(text)
        if match:
            fields = {name: value.strip() for name, value in match.groupdict().items() if value}
            finding = findings.setdefault(key, _Finding(key, title, note))
            finding.add(timestamp, host=fields.get("host"), source=fields.get("source"), detail=fields.get("detail"))
            return True
    return False


def _recordUnknown(findings: dict[str, _Finding], text: str, timestamp: str | None) -> None:
    key = _groupKey(text)
    variant = _TrailingAddressRe.sub("", text).strip()
    findings.setdefault(key, _Finding(key, key)).add(timestamp, detail=variant if variant != key else None)


def _recordError(analysis: _LogAnalysis, timestamp: str | None, message: str) -> None:
    text = message.replace(_ErrorMarker, "", 1).strip()
    if not _recordKnown(analysis.errors, _KnownErrors, text, timestamp, _errorFields):
        if not _recordFamily(analysis.errors, text, timestamp):
            _recordUnknown(analysis.errors, text, timestamp)


def _recordWarning(analysis: _LogAnalysis, timestamp: str | None, message: str) -> None:
    text = message.replace(_WarningMarker, "", 1).strip()
    _recordPending(analysis, timestamp, text)
    if not _recordKnown(analysis.warnings, _KnownWarnings, text, timestamp, _warningFields):
        if not _recordFamily(analysis.warnings, text, timestamp):
            _recordUnknown(analysis.warnings, text, timestamp)


_NoticeFormatKey = "event_text_not_rendered"


def _recordNotice(analysis: _LogAnalysis, timestamp: str | None, message: str) -> bool:
    match = _FormatFailRe.search(message)
    if match:
        finding = analysis.notices.setdefault(_NoticeFormatKey, _Finding(_NoticeFormatKey, "event text not rendered"))
        finding.add(timestamp, host=match.group(1).strip(), detail=match.group(2).strip())
        return True
    return False


def _recordFact(analysis: _LogAnalysis, timestamp: str | None, message: str) -> None:
    if _recordPending(analysis, timestamp, message):
        return
    match = _HbSentRe.search(message)
    if match:
        analysis.heartbeatsSent += 1
        analysis.heartbeatAddresses[match.group(1)] += 1
        return
    match = _HbReplyRe.search(message)
    if match:
        analysis.heartbeatReplies += 1
        analysis.lastHeartbeatReply = timestamp or analysis.lastHeartbeatReply
        return
    match = _HbTimeRe.search(message)
    if match:
        analysis.heartbeatTimes.append(float(match.group(1)))
        return
    match = _FlushRe.search(message)
    if match:
        analysis.flushBatches += 1
        analysis.flushedLogs += int(match.group(1))
        analysis.flushedBytes += int(match.group(2))
        analysis.flushAddresses[match.group(3)] += 1
        analysis.flushMs.append(float(match.group(4)))
        analysis.lastFlush = timestamp or analysis.lastFlush
        return
    match = _MaintRe.search(message)
    if match:
        read, flushed, session, inQueue, tcpQ, tlsQ = (int(g) for g in match.groups())
        analysis.lastMaintenance = {
            "read": read, "flushed": flushed, "flushed_in_session": session,
            "in_queue": inQueue, "tcp_queue": tcpQ, "tls_queue": tlsQ,
        }
        analysis.lastMaintenanceTimestamp = timestamp
        return
    match = _MemoryRe.search(message)
    if match:
        analysis.memoryMb.append(int(match.group(1)))
        return
    match = _AgentInfoRe.search(message)
    if match:
        info = match.group(1)
        for name, pattern in _AgentInfoFields.items():
            value = _first(pattern, info)
            if value:
                analysis.agentInfo[name] = value
        return
    match = _ReadRe.search(message)
    if match:
        stats = analysis.sourceReads.setdefault(match.group(2), [0, 0])
        stats[0] += 1
        stats[1] += int(match.group(1))
        return
    match = _SourceIdsRe.match(message)
    if match:
        # The per-cycle count drifts; the max is the set ever scheduled in the window.
        analysis.totalSources = max(analysis.totalSources or 0, int(match.group(1)))
        return
    match = _MarkUnreachableRe.match(message)
    if match:
        analysis.markedUnreachable[match.group(1)] += 1
        return
    match = _NotCompletedRe.match(message)
    if match:
        analysis.notCompleted[match.group(1)] += 1
        return
    match = _CollectRateRe.match(message)
    if match:
        analysis.collectionCycles += 1
        analysis.collectionRates.append(float(match.group(1)))


def _analyze(lines: list[str]) -> _LogAnalysis:
    analysis = _LogAnalysis(analyzedLines=len(lines))
    for line in lines:
        timestamp, message = _splitLogLine(line)
        if timestamp:
            analysis.firstTimestamp = analysis.firstTimestamp or timestamp
            analysis.lastTimestamp = timestamp
        if not message.strip():
            continue
        state = classifyLogLine(message)
        if state is LineState.FAIL:
            analysis.errorLines += 1
            _recordError(analysis, timestamp, message)
        elif state is LineState.WARN:
            analysis.warningLines += 1
            _recordWarning(analysis, timestamp, message)
        elif _recordNotice(analysis, timestamp, message):
            analysis.noticeLines += 1
        else:
            analysis.routineLines += 1
            _recordFact(analysis, timestamp, message)
    return analysis


def _loadLog(snapshot: AgentConfigSnapshot, maxLines: int) -> tuple[_LogAnalysis | None, str]:
    scsmLogPath = snapshot.scsmLogPath
    if scsmLogPath is None:
        return None, ("No scsm.log file found yet -- this agent has never connected to a Data Processor, "
                      "so nothing has been logged.")
    try:
        raw = Path(scsmLogPath).read_bytes()
    except OSError as exc:
        return None, f"Could not read {scsmLogPath}: {exc}"

    allLines = decodeLogBytes(raw).splitlines()
    if not any(line.strip() for line in allLines):
        return None, (f"{scsmLogPath} exists but is currently empty (0 bytes) -- this can happen right "
                      "after a routine log rotation, not necessarily a problem.")

    tail = allLines[-maxLines:] if 0 < maxLines < len(allLines) else allLines
    analysis = _analyze(tail)
    analysis.totalLines = len(allLines)
    return analysis, ""


@dataclass
class _Scorecard:
    total: int
    totalIsAgentsOwn: bool
    delivering: list[str]
    quiet: list[str]
    failing: list[str]
    failingByCause: list[tuple[str, int]]
    unseen: int | None


def _buildScorecard(analysis: _LogAnalysis) -> _Scorecard | None:
    causeSources: dict[str, set[str]] = {}
    for finding in analysis.errors.values():
        if finding.sources:
            label = _CauseShort.get(finding.key, "other")
            causeSources.setdefault(label, set()).update(finding.sources)
    attributed: set[str] = set().union(*causeSources.values()) if causeSources else set()
    failing = attributed | set(analysis.markedUnreachable)
    unattributed = failing - attributed
    if unattributed:
        causeSources["marked unreachable by the agent"] = unattributed

    delivering = sorted(name for name, (reads, entries) in analysis.sourceReads.items()
                        if entries > 0 and name not in failing)
    quiet = sorted(name for name, (reads, entries) in analysis.sourceReads.items()
                   if reads >= 3 and entries == 0 and name not in failing)
    if not (failing or delivering or quiet or analysis.totalSources):
        return None

    seen = len(set(delivering) | set(quiet) | failing)
    if analysis.totalSources is not None and analysis.totalSources >= seen:
        total, agentsOwn, unseen = analysis.totalSources, True, analysis.totalSources - seen
    else:
        total, agentsOwn, unseen = seen, False, None
    byCause = sorted(((label, len(names)) for label, names in causeSources.items()), key=lambda item: -item[1])
    return _Scorecard(total, agentsOwn, delivering, quiet, sorted(failing), byCause, unseen)


def _logAgeDays(analysis: _LogAnalysis, now: datetime) -> int | None:
    last = _parseTimestamp(analysis.lastTimestamp)
    if last is None:
        return None
    return max((now - last).days, 0)


def _synthesizedWarnings(analysis: _LogAnalysis, ageDays: int | None) -> dict[str, _Finding]:
    findings: dict[str, _Finding] = {}
    if ageDays is not None and ageDays >= 1:
        finding = _Finding(
            "stale_log",
            f"No log activity for {_plural(ageDays, 'day')}",
            "If this agent should be running, it has stopped logging (or this is a copied/old file).",
            ("Confirm the agent service is running: Get-Service -Name scsm",),
        )
        finding.details[f"last line {_shortTs(analysis.lastTimestamp)}"] += 1
        findings["stale_log"] = finding
    maintenance = analysis.lastMaintenance
    if maintenance and maintenance["in_queue"] > 0:
        finding = _Finding(
            "backlog",
            f"Local backlog: InQueue={maintenance['in_queue']:,} logs waiting",
            "Logs are queued locally at the last maintenance pass -- compare with the next pass to see whether it is growing.",
            ("Check the Data Processor connection (the DP probe under AGENT and any connection failures under ISSUES).",),
        )
        finding.add(analysis.lastMaintenanceTimestamp)
        findings["backlog"] = finding
    if analysis.heartbeatsSent > analysis.heartbeatReplies:
        missing = analysis.heartbeatsSent - analysis.heartbeatReplies
        finding = _Finding(
            "heartbeat_replies",
            f"{missing} of {analysis.heartbeatsSent} heartbeats unanswered",
            "The Data Processor did not reply to every heartbeat in this window.",
            ("Check the Data Processor connection (the DP probe under AGENT) and the Mediator service on the Data Processor.",),
        )
        finding.add(analysis.lastHeartbeatReply)
        findings["heartbeat_replies"] = finding
    return findings


@dataclass
class _Verdict:
    state: str
    text: str
    probe: str = ""


_VerdictColor = {
    "HEALTHY": ("green", ["bold"]),
    "DEGRADED": ("yellow", ["bold"]),
    "BROKEN": ("red", ["bold"]),
    "UNKNOWN": (None, ["bold", "dark"]),
}


def _durationText(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f} s"
    if seconds < 3 * 3600:
        return f"{seconds / 60:.0f} min"
    if seconds < 2 * 86400:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} days"


def _dpFailureAddresses(finding: _Finding) -> list[str]:
    addresses: list[str] = []
    for detail in finding.details:
        for address in _ParensAddressRe.findall(detail):
            if ":" in address and address not in addresses:
                addresses.append(address)
    return addresses


def _pendingDeviceWord(analysis: _LogAnalysis) -> str:
    types = {pending.serverType.lower() for pending in analysis.pendingSources.values() if pending.serverType}
    if len(types) == 1:
        return f"{types.pop()} device"
    return "device" if types else "syslog device"


def _verdict(
    analysis: _LogAnalysis | None,
    scorecard: _Scorecard | None,
    warnings: dict[str, _Finding],
    probes: list[_Probe],
    snapshot: AgentConfigSnapshot,
) -> _Verdict:
    if analysis is None:
        return _Verdict("UNKNOWN", "no scsm.log to diagnose yet -- see below.")

    unanswered = analysis.heartbeatsSent > 0 and analysis.heartbeatReplies == 0
    dpTrouble = analysis.warnings.get("dp_connection")
    inQueue = analysis.lastMaintenance["in_queue"] if analysis.lastMaintenance else None

    good: list[str] = []
    if analysis.deliveringToDp:
        if analysis.flushBatches:
            span = analysis.windowSeconds
            spanText = f" in {_durationText(span)}" if span is not None else ""
            backlog = "" if inQueue is None else (", no backlog" if inQueue == 0 else f", InQueue={inQueue:,}")
            good.append(f"connected and shipping logs ({analysis.flushedLogs:,} logs{spanText}{backlog})")
        else:
            good.append("heartbeats to the Data Processor are answered")

    bad: list[str] = []
    if "stale_log" in warnings:
        bad.append(warnings["stale_log"].title.lower())
    if scorecard and scorecard.failing:
        breakdown = ", ".join(f"{label} {count}" for label, count in scorecard.failingByCause[:3])
        bad.append(f"{len(scorecard.failing)} of {scorecard.total} log sources are failing ({breakdown})")
    pending = analysis.warnings.get("virtual_source_pending")
    if pending:
        devices = len(analysis.pendingSources) or len(pending.details) or 1
        bad.append(f"{_plural(devices, _pendingDeviceWord(analysis))} awaiting acceptance")
    if "agent_pending" in analysis.warnings:
        bad.append("the agent itself is pending acceptance")
    if "spooling" in analysis.warnings:
        bad.append("logs are spooling to disk")
    if "backlog" in warnings and inQueue:
        bad.append(f"InQueue={inQueue:,} logs backed up locally")
    if "heartbeat_replies" in warnings and not unanswered:
        bad.append(f"{analysis.heartbeatsSent - analysis.heartbeatReplies} of {analysis.heartbeatsSent} heartbeats unanswered")
    if dpTrouble and analysis.deliveringToDp:
        bad.append(f"{_plural(dpTrouble.count, 'Data Processor connection failure')} in the window")
    unattributedErrors = [f for f in analysis.errors.values() if not f.sources and f.key != "parse_failure"]
    if unattributedErrors:
        bad.append(f"{_plural(len(unattributedErrors), 'other error type')}")
    if "parse_failure" in analysis.errors:
        bad.append(f"{_plural(analysis.errors['parse_failure'].count, 'parse failure')}")

    if unanswered:
        state = "BROKEN"
        lead = f"heartbeats to the Data Processor are going unanswered ({analysis.heartbeatsSent} sent, 0 replies)"
        text = lead + (f"; {', '.join(bad)}" if bad else "")
    elif dpTrouble and not analysis.deliveringToDp:
        state = "BROKEN"
        addresses = _dpFailureAddresses(dpTrouble)
        where = f" to {' and '.join(addresses)}" if addresses else ""
        lead = (f"not delivering to the Data Processor -- {_plural(dpTrouble.count, 'connection failure')}{where} "
                "and no successful heartbeat or flush in the window")
        text = lead + (f"; {', '.join(bad)}" if bad else "")
    elif not good and not bad and not analysis.errors and not warnings:
        state = "UNKNOWN"
        text = "no health lines, errors or warnings in the log window"
        if snapshot.rawLogLevel and snapshot.rawLogLevel != _VerboseLogLevel:
            text += f" (scsm.ini LogLevel={snapshot.rawLogLevel}; routine health lines are only seen at Verbose, 4)"
    elif analysis.errors or warnings:
        state = "DEGRADED"
        if not good:
            good.append("delivery status unknown from this log (no heartbeat/flush lines)")
        text = "; ".join(good) + (", but " + ", ".join(bad) if bad else "; see the issues below")
    else:
        state = "HEALTHY"
        text = ("; ".join(good) + "; " if good else "") + "no errors or warnings in the log window"

    probeText = ""
    probed = [probe for probe in probes if probe.reachable is not None]
    if probed and state != "HEALTHY":
        parts = [
            f"{probe.label.lower()} {probe.host}:{probe.port} {'reachable' if probe.reachable else 'NOT reachable'}"
            for probe in probed
        ]
        probeText = "Live probe: " + ", ".join(parts) + "."
    return _Verdict(state, text.rstrip(".") + ".", probeText)


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count:,} {word if count == 1 else (plural or word + 's')}"


def _shortTs(timestamp: str | None) -> str:
    return timestamp.split(".")[0] if timestamp else ""


def _tableTs(timestamp: str | None) -> str:
    short = _shortTs(timestamp)
    if not short:
        return "-"
    date, _, time = short.partition(" ")
    return f"{date.rsplit('/', 1)[0]} {time}"


def _fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[:width - 3] + "..."


def _banner(title: str, color: bool, char: str = "-") -> str:
    text = f" {title} "
    left = (_WIDTH - len(text)) // 2
    return _c(char * left + text + char * (_WIDTH - left - len(text)), "cyan", color, ["bold"])


# Never split a path or host name mid-word.
_WrapOptions = {"break_long_words": False, "break_on_hyphens": False}


def _kv(label: str, value: str) -> str:
    prefix = f"  {label:<20} "
    chunks = textwrap.wrap(value, _WIDTH - len(prefix), **_WrapOptions) or [""]
    return "\n".join([prefix + chunks[0]] + [" " * len(prefix) + chunk for chunk in chunks[1:]])


def _wrap(text: str, indent: int, firstIndent: int | None = None) -> list[str]:
    first = " " * (indent if firstIndent is None else firstIndent)
    wrapped = textwrap.wrap(text, _WIDTH, initial_indent=first, subsequent_indent=" " * indent, **_WrapOptions)
    return wrapped or [first.rstrip()]


@dataclass
# Hosts of a known cause are never capped (they are the actionable part); message families without steps show the first few.
class _Caps:
    hosts: int = 10 ** 9
    familyHosts: int = 8
    sources: int = 4
    details: int = 6
    names: int = 6
    truncated: bool = False

    @classmethod
    def unlimited(cls) -> "_Caps":
        big = 10 ** 9
        return cls(big, big, big, big, big)

    def cut(self, items: list[str], cap: int) -> str:
        if len(items) > cap:
            self.truncated = True
            return ", ".join(items[:cap]) + f", +{len(items) - cap} more"
        return ", ".join(items)


def _renderVerdictBlock(verdict: _Verdict, color: bool) -> list[str]:
    fg, attrs = _VerdictColor[verdict.state]
    lines = [_banner("VERDICT", color, "=")]
    lines += [_c(line, fg, color, attrs)
              for line in textwrap.wrap(f"{verdict.state} -- {verdict.text}", _WIDTH, **_WrapOptions)]
    if verdict.probe:
        lines.append(_c(verdict.probe, fg, color, attrs))
    return lines


def _probeText(probe: _Probe, color: bool) -> str:
    if probe.reachable is None:
        return f"{probe.host} -- {probe.note}" if probe.host else probe.note
    state = LineState.OK if probe.reachable else LineState.FAIL
    fg, attrs = _StateColor[state]
    status = "reachable" if probe.reachable else "NOT reachable"
    return _c(f"{probe.host}:{probe.port} -- {status}", fg, color, attrs)


def _renderAgentBlock(
    snapshot: AgentConfigSnapshot, analysis: _LogAnalysis | None, probes: list[_Probe], caps: _Caps, color: bool,
) -> list[str]:
    lines = [_banner("AGENT", color)]
    info = analysis.agentInfo if analysis else {}
    if info:
        host = info.get("hostname", "?") + (f" ({info['ips']})" if info.get("ips") else "")
        lines.append(_kv("Host", host))
        if info.get("version"):
            lines.append(_kv("Agent version", info["version"]))
        if info.get("os_version"):
            lines.append(_kv("OS", info["os_version"] + (f" ({info['os_type']})" if info.get("os_type") else "")))
    lines.append(_kv("Install directory", str(snapshot.installDir) if snapshot.installDir else "(could not be discovered)"))

    if snapshot.iniParseError:
        fg, attrs = _StateColor[LineState.FAIL]
        primary = _c(snapshot.iniParseError, fg, color, attrs)
    elif snapshot.rawHost is None:
        primary = "(scsm.ini not found, or [Mediator 1] Host= is missing)"
    elif snapshot.hostIsPlaceholder:
        fg, attrs = _StateColor[LineState.WARN]
        primary = _c(f"{snapshot.rawHost} (never configured -- not yet pointed at a Data Processor)", fg, color, attrs)
    else:
        primary = _probeText(probes[0], color)
    lines.append(_kv("Primary DP", primary))
    lines.append(_kv("Secondary DP", _probeText(probes[1], color)))

    if not snapshot.rawClientAddress:
        lines.append(_kv("Client address", "(not set)"))
    elif snapshot.rawClientAddress.isdigit():
        lines.append(_kv("Client address", f"{snapshot.rawClientAddress} (NAT/DHCP address-index mode, not a static IP)"))
    else:
        lines.append(_kv("Client address", snapshot.rawClientAddress))
    lines.append(_kv("Log level", snapshot.rawLogLevel or "(not set)"))

    if analysis is None:
        lines.append(_kv("Log file", str(snapshot.scsmLogPath) if snapshot.scsmLogPath else "(no scsm.log found yet)"))
    else:
        if analysis.analyzedLines < analysis.totalLines:
            window = f"last {analysis.analyzedLines:,} of {analysis.totalLines:,} lines"
        else:
            window = f"{analysis.totalLines:,} lines"
        if analysis.firstTimestamp and analysis.lastTimestamp:
            window += f", {_shortTs(analysis.firstTimestamp)} -> {_shortTs(analysis.lastTimestamp)}"
        lines.append(_kv("Log file", f"{snapshot.scsmLogPath} ({window})"))

    if snapshot.configuredLogSources:
        names = caps.cut(list(snapshot.configuredLogSources), caps.names)
        lines.append(_kv("Configured sources", f"{len(snapshot.configuredLogSources)} in scsm.ini: {names}"))
    else:
        lines.append(_kv("Configured sources", "(none found in scsm.ini)"))
    return lines


def _renderWorkingBlock(analysis: _LogAnalysis, snapshot: AgentConfigSnapshot, color: bool) -> list[str]:
    fg, attrs = _StateColor[LineState.OK]
    lines = [_banner("WORKING", color)]
    facts: list[tuple[str, str]] = []

    if analysis.heartbeatsSent or analysis.heartbeatReplies:
        value = f"{analysis.heartbeatReplies}/{analysis.heartbeatsSent} heartbeats answered"
        if analysis.heartbeatAddresses:
            value += f" by {', '.join(analysis.heartbeatAddresses)}"
        extras = []
        if analysis.lastHeartbeatReply:
            extras.append(f"last reply {_shortTs(analysis.lastHeartbeatReply)}")
        if analysis.heartbeatTimes:
            times = analysis.heartbeatTimes
            extras.append(f"round-trip avg {sum(times) / len(times):.3f} s, max {max(times):.3f} s")
        if extras:
            value += f" ({', '.join(extras)})"
        facts.append(("Data Processor link", value))

    if analysis.flushBatches:
        value = (f"{analysis.flushedLogs:,} logs ({analysis.flushedBytes / 1e6:.1f} MB) to "
                 f"{', '.join(analysis.flushAddresses)} in {_plural(analysis.flushBatches, 'batch', 'batches')}, "
                 f"avg {sum(analysis.flushMs) / len(analysis.flushMs):.0f} ms per batch")
        if analysis.lastFlush:
            value += f" (last {_shortTs(analysis.lastFlush)})"
        facts.append(("Log delivery", value))

    maintenance = analysis.lastMaintenance
    if maintenance and maintenance["in_queue"] == 0:
        when = f" at {_shortTs(analysis.lastMaintenanceTimestamp)}" if analysis.lastMaintenanceTimestamp else ""
        facts.append(("Local backlog", f"none (InQueue=0, TCP/TLS frame queues {maintenance['tcp_queue']}/{maintenance['tls_queue']}{when})"))

    if analysis.collectionRates:
        rates = analysis.collectionRates
        facts.append(("Collection", f"{_plural(analysis.collectionCycles, 'cycle')}, avg {sum(rates) / len(rates):.0f} logs/sec"))

    if analysis.memoryMb:
        memory = analysis.memoryMb
        facts.append(("Agent memory", f"{memory[-1]} MB now ({min(memory)}-{max(memory)} MB over this window)"))

    if analysis.sourceReads:
        delivering = {name: stats for name, stats in analysis.sourceReads.items() if stats[1] > 0}
        value = f"{len(delivering)} of {len(analysis.sourceReads)} read"
        if delivering:
            busiest = sorted(delivering.items(), key=lambda item: -item[1][1])[:3]
            value += "; busiest: " + ", ".join(f"{name} ({stats[1]:,})" for name, stats in busiest)
        facts.append(("Delivering sources", value))

    if facts:
        lines += [_c(_kv(label, value), fg, color, attrs) for label, value in facts]
        return lines

    note = "No heartbeat, flush or maintenance lines in this window, so routine health can't be confirmed from the log."
    if snapshot.rawLogLevel and snapshot.rawLogLevel != _VerboseLogLevel:
        note += f" scsm.ini LogLevel={snapshot.rawLogLevel} -- these lines are only seen at Verbose (4); raise it temporarily to get them."
    warnFg, warnAttrs = _StateColor[LineState.WARN]
    lines.append(_c(f"  {note}", warnFg, color, warnAttrs))
    return lines


def _renderSourcesBlock(scorecard: _Scorecard, snapshot: AgentConfigSnapshot, color: bool) -> list[str]:
    okFg, okAttrs = _StateColor[LineState.OK]
    failFg, failAttrs = _StateColor[LineState.FAIL]
    dimFg, dimAttrs = _StateColor[LineState.NA]
    lines = [_banner("LOG SOURCES", color)]

    if scorecard.totalIsAgentsOwn:
        note = "(the agent's own count"
        if snapshot.configuredLogSources:
            note += f"; scsm.ini on this host lists {len(snapshot.configuredLogSources)}"
        note += ")"
    else:
        note = "(sources seen in this window)"
    lines.append(_kv("Known to the agent", f"{scorecard.total:,} {note}"))
    lines.append(_c(_kv("Delivering", f"{len(scorecard.delivering):,}"), okFg, color, okAttrs))
    lines.append(_c(_kv("Quiet (0 entries)", f"{len(scorecard.quiet):,}"), dimFg, color, dimAttrs))
    failing = f"{len(scorecard.failing):,}"
    if scorecard.failingByCause:
        failing += "   " + " | ".join(f"{label} {count}" for label, count in scorecard.failingByCause)
    fg, attrs = (failFg, failAttrs) if scorecard.failing else (okFg, okAttrs)
    lines.append(_c(_kv("Failing", failing), fg, color, attrs))
    if scorecard.unseen is not None:
        lines.append(_kv("Not seen", f"{scorecard.unseen:,}   (push-type/monitor sources write no per-source read lines)"))
    return lines


def _stepLines(step: str, color: bool, indent: int = 7) -> list[str]:
    wrapped = textwrap.wrap(step, _WIDTH - indent - 4, **_WrapOptions)
    return [" " * indent + _c("[ ] ", "cyan", color) + wrapped[0]] + [" " * (indent + 4) + line for line in wrapped[1:]]


_PendingIdWidth = 22
_PendingNameWidth = 20


def _renderPendingBlock(analysis: _LogAnalysis, color: bool) -> list[str]:
    if not analysis.pendingSources:
        return []
    fg, attrs = _StateColor[LineState.WARN]
    lines = [_banner("PENDING LOG SOURCES", color)]
    lines += _wrap("Devices sending logs to this agent that are not accepted as log sources yet; "
                   "the agent rejects their data until they are.", 2)
    header = (f"  {'Identifier':<{_PendingIdWidth}}  {'Resolves to':<{_PendingNameWidth}}  {'Type':<7}  "
              f"{'First seen':<14}  {'Last seen':<14}  Reports")
    lines.append(_c(header, None, color, ["dark"]))
    for pending in sorted(analysis.pendingSources.values(), key=lambda item: item.identifier):
        if pending.resolveError:
            resolves = "no DNS name"
        elif pending.name and pending.name != pending.identifier:
            resolves = pending.name
        else:
            resolves = "-"
        row = (f"  {_fit(pending.identifier, _PendingIdWidth):<{_PendingIdWidth}}  "
               f"{_fit(resolves, _PendingNameWidth):<{_PendingNameWidth}}  {(pending.serverType or '-'):<7}  "
               f"{_tableTs(pending.firstTimestamp):<14}  {_tableTs(pending.lastTimestamp):<14}  {pending.reports or '-'}")
        lines.append(_c(row.rstrip(), fg, color, attrs))
    steps = [_PendingAcceptStep]
    if any(pending.resolveError for pending in analysis.pendingSources.values()):
        steps.append(_PendingDnsStep)
    for step in steps:
        lines += _stepLines(step, color, indent=2)
    return lines


def _collectIssues(analysis: _LogAnalysis, warnings: dict[str, _Finding]) -> list[tuple[str, _Finding]]:
    errors = sorted(analysis.errors.values(), key=lambda finding: -finding.count)
    warns = sorted(warnings.values(), key=lambda finding: -finding.count)
    return [("ERR", finding) for finding in errors] + [("WARN", finding) for finding in warns]


def _affectedSummary(finding: _Finding) -> str:
    if finding.key == "dp_connection":
        return ", ".join(_dpFailureAddresses(finding))
    parts = []
    if finding.hosts:
        parts.append(next(iter(finding.hosts)) if len(finding.hosts) == 1 else _plural(len(finding.hosts), "host"))
    if finding.sources:
        parts.append(next(iter(finding.sources)) if len(finding.sources) == 1 else _plural(len(finding.sources), "source"))
    if not parts and finding.details:
        parts.append(next(iter(finding.details)) if len(finding.details) == 1 else _plural(len(finding.details), "item"))
    return ", ".join(parts)


_TitleWidth = 48


def _renderIssuesTable(issues: list[tuple[str, _Finding]], color: bool) -> list[str]:
    header = f"  {'#':>2}  {'Sev':<4}  {'Issue':<{_TitleWidth}}  {'Lines':>6}  {'Last seen':<14}  Affected"
    lines = [_banner("ISSUES", color), _c(header, None, color, ["dark"])]
    for number, (severity, finding) in enumerate(issues, start=1):
        count = f"{finding.count:,}" if finding.count else "-"
        row = (f"  {number:>2}  {severity:<4}  {_fit(finding.title, _TitleWidth):<{_TitleWidth}}  {count:>6}  "
               f"{_tableTs(finding.lastTimestamp):<14}  {_affectedSummary(finding)}")
        fg, attrs = _StateColor[LineState.FAIL if severity == "ERR" else LineState.WARN]
        lines.append(_c(row.rstrip(), fg, color, attrs))
    return lines


# A message family with no steps of its own usually hits the same hosts as a known cause; say so instead of guessing.
def _sharedHostsNote(finding: _Finding, issues: list[tuple[str, _Finding]]) -> str:
    parts = []
    for number, (_, other) in enumerate(issues, start=1):
        if other is finding or not other.whatToDo or not other.hosts:
            continue
        shared = len(finding.hosts.keys() & other.hosts.keys())
        if shared:
            parts.append(f"{shared} of {len(finding.hosts)} also under #{number} ({other.title})")
    return "same hosts: " + "; ".join(parts) if parts else ""


def _renderChecklist(
    issues: list[tuple[str, _Finding]], caps: _Caps, color: bool, deferred: dict[str, str] | None = None,
) -> list[str]:
    entries: list[str] = []
    for number, (severity, finding) in enumerate(issues, start=1):
        fg, attrs = _StateColor[LineState.FAIL if severity == "ERR" else LineState.WARN]
        if deferred and finding.key in deferred:
            entries.append(_c(f"  {number}. {finding.title} -- see {deferred[finding.key]} above.", fg, color, attrs))
            continue
        hosts = [name for name, _ in finding.hosts.most_common()]
        sources = [name for name, _ in finding.sources.most_common()]
        ranked = finding.details.most_common()
        showCounts = len(ranked) > 1 or (bool(ranked) and ranked[0][1] > 1)
        details = [f"{detail} ({count})" if showCounts else detail for detail, count in ranked]
        worthListing = finding.whatToDo or finding.note or hosts or sources or details or len(finding.title) > _TitleWidth
        if not worthListing:
            continue
        entries.append(_c(f"  {number}. {finding.title}", fg, color, attrs))
        if finding.note:
            entries += _wrap(finding.note, 7)
        if hosts:
            hostCap = caps.hosts if finding.whatToDo else caps.familyHosts
            entries += _wrap(f"hosts ({len(hosts)}): {caps.cut(hosts, hostCap)}", 7)
            shared = _sharedHostsNote(finding, issues) if not finding.whatToDo else ""
            if shared:
                entries += _wrap(shared, 7)
        if sources:
            entries += _wrap(f"sources ({len(sources)}): {caps.cut(sources, caps.sources)}", 7)
        for detail in details[:caps.details]:
            entries += _wrap(f"- {detail}", 9, firstIndent=7)
        if len(details) > caps.details:
            caps.truncated = True
            entries.append(f"       - +{len(details) - caps.details} more")
        for step in finding.whatToDo:
            entries += _stepLines(step, color)
    if not entries:
        return []
    return [_banner("CHECKLIST", color)] + entries


def _renderNotices(analysis: _LogAnalysis, scorecard: _Scorecard | None, caps: _Caps, color: bool) -> list[str]:
    dimFg, dimAttrs = _StateColor[LineState.NA]
    bullets: list[str] = []
    formatting = analysis.notices.get(_NoticeFormatKey)
    if formatting:
        details = [f"{detail} ({count})" for detail, count in formatting.details.most_common()]
        bullets.append(
            f"Could not render the message text of {_plural(formatting.count, 'collected event')} from "
            f"{_plural(len(formatting.hosts), 'host')} (a formatting failure, not a collection failure; "
            f"usually cosmetic): {caps.cut(details, caps.details)}"
        )
    if scorecard and scorecard.quiet:
        bullets.append(
            f"{len(scorecard.quiet)} of {scorecard.total} log sources returned no entries in this window "
            f"(normal if nothing was logged there; worth a look if you expect data): {caps.cut(scorecard.quiet, caps.names)}"
        )
    # Busy agents overrun occasionally; only flag sources overrunning a quarter or more of the cycles.
    threshold = max(3, round(analysis.collectionCycles * 0.25)) if analysis.collectionCycles else 3
    slow = sorted(((name, count) for name, count in analysis.notCompleted.items() if count >= threshold),
                  key=lambda item: -item[1])
    if slow:
        cycles = f" of {analysis.collectionCycles}" if analysis.collectionCycles else ""
        names = [f"{name} ({count}{cycles} cycles)" for name, count in slow]
        howOften = "in at least a quarter of the cycles" if analysis.collectionCycles else "3 or more times"
        bullets.append(
            f"{_plural(len(slow), 'log source')} did not finish a collection cycle in time {howOften} "
            f"(slow or hung): {caps.cut(names, caps.names)}"
        )
    if not bullets:
        return []
    lines = [_banner("NOTICES (usually harmless)", color)]
    for bullet in bullets:
        lines += [_c(line, dimFg, color, dimAttrs)
                  for line in textwrap.wrap(bullet, _WIDTH, initial_indent="  - ", subsequent_indent="    ", **_WrapOptions)]
    return lines


def _renderSummary(analysis: _LogAnalysis, issues: list[tuple[str, _Finding]], caps: _Caps, color: bool) -> list[str]:
    lines = [_banner("SUMMARY", color)]
    lines.append(
        f"  {_plural(analysis.errorLines, 'error line')} | {_plural(analysis.warningLines, 'warning line')} | "
        f"{_plural(analysis.noticeLines, 'notice line')} | {_plural(analysis.routineLines, 'routine line')}"
    )
    errors = sum(1 for severity, _ in issues if severity == "ERR")
    warns = len(issues) - errors
    if issues:
        lines.append(f"  {_plural(len(issues), 'issue')}: {_plural(errors, 'error')}, {_plural(warns, 'warning')}")
    else:
        fg, attrs = _StateColor[LineState.OK]
        lines.append(_c("  No errors or warnings found in this window.", fg, color, attrs))
    if caps.truncated:
        lines.append("  Run with --full to list every affected host and log source.")
    return lines


def renderHealthcheck(
    snapshot: AgentConfigSnapshot,
    maxLines: int = DefaultMaxLines,
    color: bool = True,
    now: datetime | None = None,
    full: bool = False,
) -> str:
    now = now or datetime.now()
    caps = _Caps.unlimited() if full else _Caps()
    probes = _probeAddresses(snapshot)
    analysis, problem = _loadLog(snapshot, maxLines)

    scorecard = _buildScorecard(analysis) if analysis else None
    warnings: dict[str, _Finding] = {}
    if analysis:
        warnings = dict(analysis.warnings)
        warnings.update(_synthesizedWarnings(analysis, _logAgeDays(analysis, now)))
    verdict = _verdict(analysis, scorecard, warnings, probes, snapshot)

    lines = _renderVerdictBlock(verdict, color)
    lines.append("")
    lines += _renderAgentBlock(snapshot, analysis, probes, caps, color)
    lines.append("")

    if analysis is None:
        fg, attrs = _StateColor[LineState.WARN]
        lines += [_banner("LOG", color), _c(f"  {problem}", fg, color, attrs)]
        return "\n".join(lines)

    lines += _renderWorkingBlock(analysis, snapshot, color)
    lines.append("")
    if scorecard:
        lines += _renderSourcesBlock(scorecard, snapshot, color)
        lines.append("")
    pendingBlock = _renderPendingBlock(analysis, color)
    if pendingBlock:
        lines += pendingBlock
        lines.append("")

    issues = _collectIssues(analysis, warnings)
    if issues:
        lines += _renderIssuesTable(issues, color)
        lines.append("")
        deferred = {"virtual_source_pending": "PENDING LOG SOURCES"} if pendingBlock else {}
        checklist = _renderChecklist(issues, caps, color, deferred)
        if checklist:
            lines += checklist
            lines.append("")

    notices = _renderNotices(analysis, scorecard, caps, color)
    if notices:
        lines += notices
        lines.append("")

    lines += _renderSummary(analysis, issues, caps, color)
    return "\n".join(lines)

