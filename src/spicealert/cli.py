"""Argument parsing and dispatch. Unknown subcommands run `spicealert-<name>` from PATH."""

from __future__ import annotations

import argparse
import os
import shutil
import sys

from spicealert import commands, config
from spicealert.config import MODES
from spicealert.env import Paths


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="spicealert",
        description="Outbound traffic monitoring on top of OpenSnitch.",
        epilog="Any 'spicealert-<name>' program on PATH runs as 'spicealert <name>'.",
    )
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")

    v = sub.add_parser("validate", help="check configuration files (no changes)")
    v.add_argument("files", nargs="*", help="files or directories (default: all layers)")
    v.add_argument("--user", action="store_true", help="check FILES as user-layer files")
    sub.add_parser("config", help="show the merged configuration and where values come from")
    a = sub.add_parser("apply", help="generate OpenSnitch rules and config (root)")
    a.add_argument("--for-user", type=int, metavar="UID", help="apply one user's layer only")
    sub.add_parser("user-init", help="set up your OpenSnitch UI settings and autostart")
    n = sub.add_parser("net", help="network monitoring (OpenSnitch): exclusions, mode")
    nsub = n.add_subparsers(dest="net_command", required=True, metavar="<command>")
    for name, help_ in (
        ("exclude", "stop alerting for a program"),
        ("unexclude", "alert for a program again"),
    ):
        e = nsub.add_parser(name, help=help_)
        e.add_argument("item", help="preset name or absolute program path")
        e.add_argument("--user", action="store_true", help="only for your own user")
        if name == "exclude":
            e.add_argument(
                "--host",
                action="append",
                default=[],
                dest="hosts",
                help="only connections to this host ('*.x' = x and subdomains); repeatable",
            )
            e.add_argument(
                "--port",
                action="append",
                default=[],
                dest="ports",
                type=int,
                help="only connections to this destination port; repeatable",
            )
    m = nsub.add_parser("mode", help="popup | passive | strict")
    m.add_argument("mode", choices=MODES)
    sub.add_parser("update", help="refresh blocklists from source plugins (root)")
    sub.add_parser("analyze", help="run analyzer plugins on new connections (root)")
    sub.add_parser("status", help="show what spicealert is doing")
    sub.add_parser("doctor", help="check the environment and suggest fixes")
    ac = sub.add_parser("autocomplete", help="print the completion script for a shell")
    ac.add_argument("shell", choices=list(commands.SHELLS))
    c = sub.add_parser("__complete")  # hook for the completion scripts, deliberately no help
    c.add_argument("kind")
    return p


def builtin_commands(parser: argparse.ArgumentParser) -> list[str]:
    for action in parser._subparsers._group_actions if parser._subparsers else []:
        if isinstance(action, argparse._SubParsersAction):
            return [c for c in action.choices if not c.startswith("_")]
    return []


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    builtin = builtin_commands(parser)
    if argv and not argv[0].startswith("-") and argv[0] not in [*builtin, "__complete"]:
        ext = shutil.which(f"spicealert-{argv[0]}")
        if ext:
            os.execv(ext, [ext, *argv[1:]])  # noqa: S606
    args = parser.parse_args(argv)
    paths = Paths.from_env()
    try:
        return dispatch(args, paths, argv, builtin)
    except commands.CommandError as e:
        print(f"spicealert: {e}", file=sys.stderr)
        return 1
    except PermissionError as e:
        print(f"spicealert: permission denied: {e.filename} (needs sudo?)", file=sys.stderr)
        return 1


def exclude_item(args: argparse.Namespace) -> config.Exclude:
    """A plain program name, or a table when --host/--port narrow it."""
    hosts, ports = getattr(args, "hosts", []), getattr(args, "ports", [])
    if not hosts and not ports:
        return str(args.item)
    return (
        {"program": args.item}
        | ({"hosts": hosts} if hosts else {})
        | ({"ports": ports} if ports else {})
    )


def dispatch(args: argparse.Namespace, paths: Paths, argv: list[str], builtin: list[str]) -> int:
    match args.command:
        case "validate":
            return commands.cmd_validate(paths, args.files, args.user)
        case "config":
            return commands.cmd_config(paths)
        case "apply":
            return commands.cmd_apply(paths, args.for_user)
        case "user-init":
            return commands.cmd_user_init(paths)
        case "net" if args.net_command == "mode":
            return commands.cmd_mode(paths, args.mode, argv)
        case "net":
            add = args.net_command == "exclude"
            return commands.cmd_exclude(paths, exclude_item(args), args.user, argv, add=add)
        case "update":
            return commands.cmd_update(paths)
        case "analyze":
            return commands.cmd_analyze(paths)
        case "status":
            return commands.cmd_status(paths)
        case "doctor":
            return commands.cmd_doctor(paths)
        case "autocomplete":
            return commands.cmd_autocomplete(args.shell)
        case "__complete":
            print("\n".join(commands.complete_words(paths, args.kind, builtin)))
            return 0
    return 2
