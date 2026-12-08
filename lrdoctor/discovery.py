# Finds the agent's install directory and reads scsm.ini into an AgentConfigSnapshot for the healthcheck.

import codecs
import re
import socket
from dataclasses import dataclass
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None

_ScsmServiceKey = r"SYSTEM\CurrentControlSet\Services\scsm"
_ImagePathValue = "ImagePath"

_MediatorSection = "Mediator 1"
_HostKey = "Host"
_ServerPortKey = "ServerPort"
_ClientAddressKey = "ClientAddress"
_SecondaryHostKey = "SecondaryServerIP"
_SecondaryPortKey = "SecondaryServerSSLPort"

# A never-configured scsm.ini ships with Host=CHANGE_THIS.
_UnconfiguredHostPlaceholder = "CHANGE_THIS"

_GeneralSection = "General"
_LogLevelKey = "LogLevel"
_EntityIdKey = "EntityID"

_MessageSourceSectionRe = re.compile(r"^Message Source \d+$")
_MessageSourceNameKey = "Name"

_Utf16SniffBytes = 4096


# Mostly-ASCII UTF-16 text has a NUL in every other byte.
def _looksLikeBomlessUtf16(data: bytes) -> str | None:
    sample = data[:_Utf16SniffBytes]
    half = len(sample) // 2
    if half == 0:
        return None
    evenNuls = sample[0::2].count(0)
    oddNuls = sample[1::2].count(0)
    if oddNuls >= 0.4 * half and evenNuls < 0.1 * half:
        return "utf-16-le"
    if evenNuls >= 0.4 * half and oddNuls < 0.1 * half:
        return "utf-16-be"
    return None


# The agent writes scsm.log and scsm.ini as UTF-8 or UTF-16 depending on version, with or without a BOM.
def decodeLogBytes(data: bytes) -> str:
    if data.startswith(codecs.BOM_UTF8):
        return data[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
    if data.startswith(codecs.BOM_UTF16_LE) or data.startswith(codecs.BOM_UTF16_BE):
        return data.decode("utf-16", errors="replace")
    bomlessUtf16 = _looksLikeBomlessUtf16(data)
    if bomlessUtf16 is not None:
        return data.decode(bomlessUtf16, errors="replace")
    return data.decode("utf-8", errors="replace")


def tcpConnect(host: str, port: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _discoverInstallDir() -> Path | None:
    if winreg is None:
        return None

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _ScsmServiceKey) as key:
            imagePath, _ = winreg.QueryValueEx(key, _ImagePathValue)
    except OSError:
        return None

    imagePath = (imagePath or "").strip().strip('"')
    if not imagePath:
        return None
    return Path(imagePath).parent


# scsm.ini is not strict INI (unindented multi-line values, duplicate keys, literal '%'), so configparser is not used.
class _LenientIniParser:

    def __init__(self, text: str):
        self._sections: dict[str, dict[str, str]] = {}
        current: str | None = None
        for rawLine in text.splitlines():
            line = rawLine.strip()
            if not line or line.startswith(";") or line.startswith("#"):
                continue
            if len(line) > 2 and line.startswith("[") and line.endswith("]"):
                current = line[1:-1]
                self._sections.setdefault(current, {})
                continue
            if current is None or "=" not in line:
                continue
            key, _, value = line.partition("=")
            self._sections[current][key.strip()] = value.strip()

    def get(self, section: str, option: str, fallback: str | None = None) -> str | None:
        return self._sections.get(section, {}).get(option, fallback)

    def sections(self) -> list[str]:
        return list(self._sections.keys())


def _readScsmIni() -> tuple[_LenientIniParser | None, str | None]:
    installDir = _discoverInstallDir()
    if installDir is None:
        return None, None

    iniPath = installDir / "config" / "scsm.ini"
    if not iniPath.is_file():
        return None, None

    try:
        raw = iniPath.read_bytes()
    except OSError as exc:
        return None, f"{iniPath} could not be read: {exc}"

    return _LenientIniParser(decodeLogBytes(raw)), None


def _discoverScsmLogPath() -> Path | None:
    installDir = _discoverInstallDir()
    if installDir is None:
        return None
    logPath = installDir / "logs" / "scsm.log"
    return logPath if logPath.is_file() else None


def _discoverStateDir() -> Path | None:
    installDir = _discoverInstallDir()
    if installDir is None:
        return None
    stateDir = installDir / "state"
    return stateDir if stateDir.is_dir() else None


@dataclass
class AgentConfigSnapshot:
    installDir: Path | None
    scsmLogPath: Path | None
    stateDir: Path | None
    rawHost: str | None
    hostIsPlaceholder: bool
    rawPort: str | None
    rawClientAddress: str | None
    rawLogLevel: str | None
    rawEntityId: str | None
    rawSecondaryHost: str | None
    rawSecondaryPort: str | None
    iniParseError: str | None
    configuredLogSources: list[str]


def _stripped(value: str | None) -> str | None:
    return value.strip() if value else value


def discoverAgentConfigSnapshot() -> AgentConfigSnapshot:
    parser, iniParseError = _readScsmIni()

    rawHost = rawPort = rawClientAddress = None
    rawLogLevel = rawEntityId = None
    rawSecondaryHost = rawSecondaryPort = None
    configuredLogSources: list[str] = []
    if parser is not None:
        rawHost = parser.get(_MediatorSection, _HostKey)
        rawPort = parser.get(_MediatorSection, _ServerPortKey)
        rawClientAddress = parser.get(_MediatorSection, _ClientAddressKey)
        rawLogLevel = parser.get(_GeneralSection, _LogLevelKey)
        rawEntityId = parser.get(_GeneralSection, _EntityIdKey)
        rawSecondaryHost = parser.get(_MediatorSection, _SecondaryHostKey)
        rawSecondaryPort = parser.get(_MediatorSection, _SecondaryPortKey)
        for section in parser.sections():
            if _MessageSourceSectionRe.match(section):
                name = parser.get(section, _MessageSourceNameKey)
                if name:
                    configuredLogSources.append(name.strip())

    rawHost = _stripped(rawHost)
    hostIsPlaceholder = rawHost is not None and rawHost.casefold() == _UnconfiguredHostPlaceholder.casefold()

    return AgentConfigSnapshot(
        installDir=_discoverInstallDir(),
        scsmLogPath=_discoverScsmLogPath(),
        stateDir=_discoverStateDir(),
        rawHost=rawHost,
        hostIsPlaceholder=hostIsPlaceholder,
        rawPort=_stripped(rawPort),
        rawClientAddress=_stripped(rawClientAddress),
        rawLogLevel=_stripped(rawLogLevel),
        rawEntityId=_stripped(rawEntityId),
        rawSecondaryHost=_stripped(rawSecondaryHost),
        rawSecondaryPort=_stripped(rawSecondaryPort),
        iniParseError=iniParseError,
        configuredLogSources=configuredLogSources,
    )
