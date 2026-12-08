# Command-line entry point: `lrdoctor healthcheck`.

import argparse
import sys
from datetime import datetime
from pathlib import Path

from lrdoctor.discovery import discoverAgentConfigSnapshot
from lrdoctor.healthcheck import DefaultMaxLines, renderHealthcheck
from lrdoctor.version import Version


# Windows only renders ANSI colour codes once the console is switched to VT mode (what colorama.init does).
def _enableWindowsVtMode() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        stdOutputHandle = -11
        enableVirtualTerminalProcessing = 0x0004
        handle = kernel32.GetStdHandle(stdOutputHandle)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return
        kernel32.SetConsoleMode(handle, mode.value | enableVirtualTerminalProcessing)
    except Exception:
        pass


def _printSafely(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(encoding, errors="replace").decode(encoding, errors="replace"))


def _buildArgParser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lrdoctor", description="Read-only diagnostics for the LogRhythm System Monitor Agent on this host.",
    )
    parser.add_argument("--version", action="version", version=f"lrdoctor {Version}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    healthcheckParser = subparsers.add_parser(
        "healthcheck", help="Diagnose the agent from scsm.log (working facts, errors by cause) correlated with scsm.ini.",
    )
    healthcheckParser.add_argument(
        "--lines", dest="lines", type=int, default=DefaultMaxLines,
        help="Analyze only the most recent N lines of scsm.log (default: the whole file).",
    )
    healthcheckParser.add_argument(
        "--full", dest="full", action="store_true",
        help="List every affected host and log source instead of the first few with '+N more'.",
    )
    healthcheckParser.add_argument(
        "--save", dest="save", default=None, metavar="PATH",
        help="Also write an uncoloured copy of the report to this file; give a folder and the file is named "
             "lrdoctor-healthcheck-<date>.txt inside it.",
    )
    return parser


# A folder is a natural thing to type after --save, so name the file in that case instead of failing on it.
def _savePath(argument: str) -> Path:
    path = Path(argument)
    if path.is_dir():
        return path / f"lrdoctor-healthcheck-{datetime.now():%Y%m%d-%H%M%S}.txt"
    return path


def _runHealthcheck(args: argparse.Namespace) -> int:
    snapshot = discoverAgentConfigSnapshot()
    _printSafely(renderHealthcheck(snapshot, maxLines=args.lines, full=args.full))

    if args.save:
        saved = renderHealthcheck(snapshot, maxLines=args.lines, color=False, full=args.full)
        target = _savePath(args.save)
        try:
            target.write_text(saved, encoding="utf-8")
        except OSError as exc:
            print(f"Could not write report to {target}: {exc}", file=sys.stderr)
            return 1
        print(f"Report saved to {target.resolve()}")

    return 0


def main(argv: list[str] | None = None) -> int:
    _enableWindowsVtMode()
    args = _buildArgParser().parse_args(argv)
    return _runHealthcheck(args)


if __name__ == "__main__":
    sys.exit(main())
