"""Argument parsing and dispatch. Unknown subcommands run `spicealert-<name>` from PATH."""

from __future__ import annotations

import argparse
import os
import shutil
import sys

from spicealert import commands, config, observe
from spicealert.config import MODES
from spicealert.env import Paths


def build_parser() -> argparse.ArgumentParser:  # noqa: PLR0915 one block per subcommand
    p = argparse.ArgumentParser(
        prog="spicealert",
        description="Network and sensitive-file monitoring (OpenSnitch, Falco, Tetragon).",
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
    f = sub.add_parser("files", help="sensitive-file monitoring: trusted readers, blocks")
    fsub = f.add_subparsers(dest="files_command", required=True, metavar="<command>")
    fe = fsub.add_parser("exclude", help="trust a program: no alerts when it reads watched files")
    fe.add_argument("item", help="readers preset or absolute program path")
    fb = fsub.add_parser("block", help="deny reads of files (Tetragon; Falco only alerts)")
    fb.add_argument("item", metavar="name", help="a name for this block")
    who = fb.add_mutually_exclusive_group()
    who.add_argument("--program", help="block only this program (preset or path)")
    who.add_argument(
        "--except",
        action="append",
        default=[],
        dest="except_",
        help="block every program but these and the trusted readers; repeatable",
    )
    for parser, what in (
        (fe, "only for files of this watch preset"),
        (fb, "files of this watch preset"),
    ):
        parser.add_argument("--watch", action="append", default=[], help=f"{what}; repeatable")
        parser.add_argument(
            "--path",
            action="append",
            default=[],
            dest="file_paths",
            help="a file: absolute, or '~/x' in every home; trailing '/' = directory; repeatable",
        )
    fsub.add_parser("unexclude", help="stop trusting a program").add_argument("item")
    fsub.add_parser("unblock", help="remove a block by name").add_argument("item", metavar="name")
    o = sub.add_parser("observe", help="optional log stack: VictoriaLogs, Grafana, alerting")
    osub = o.add_subparsers(dest="observe_command", required=True, metavar="<command>")
    for name, help_ in (
        ("enable", "run components as Podman containers (grafana and alerting need victorialogs)"),
        ("disable", "stop and remove components; their data volumes stay"),
    ):
        oc = osub.add_parser(name, help=help_)
        oc.add_argument("components", nargs="+", choices=list(observe.COMPONENTS))
        if name == "enable":
            oc.add_argument(
                "--grafana-host",
                metavar="IP",
                help="address Grafana listens on (127.0.0.1: this machine only)",
            )
            oc.add_argument(
                "--grafana-port", type=int, metavar="PORT", help="Grafana's local port (3000)"
            )
    i = sub.add_parser("install", help="install a file-access engine and switch to it (root)")
    i.add_argument("engine", choices=["falco", "tetragon"])
    sub.add_parser("update", help="refresh blocklists from source plugins (root)")
    sub.add_parser("analyze", help="run analyzer plugins on new connections (root)")
    sz = sub.add_parser("snooze", help="pause your desktop notifications for a while")
    sz.add_argument("duration", help="e.g. 30m, 2h or 1d")
    sub.add_parser("unsnooze", help="turn your desktop notifications back on")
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


def files_item(args: argparse.Namespace) -> config.Exclude:
    """files exclude/block arguments -> the config entry (validated by the caller)."""
    if args.files_command in ("unexclude", "unblock"):
        return str(args.item)
    paths = [p for p in args.file_paths if not p.startswith("~/")]
    home = [p.removeprefix("~/") for p in args.file_paths if p.startswith("~/")]
    limits = {"watch": args.watch, "paths": paths, "home": home}
    limits = {k: v for k, v in limits.items() if v}
    if args.files_command == "exclude":
        return {"program": args.item, **limits} if limits else str(args.item)
    who = {"program": args.program} if args.program else {}
    return {"name": args.item, **limits, **who} | ({"except": args.except_} if args.except_ else {})


def dispatch(  # noqa: PLR0912 one case per subcommand
    args: argparse.Namespace, paths: Paths, argv: list[str], builtin: list[str]
) -> int:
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
        case "files":
            key = "files.block" if "block" in args.files_command else "files.exclude"
            add = not args.files_command.startswith("un")
            return commands.cmd_files_edit(paths, key, files_item(args), argv, add=add)
        case "net":
            add = args.net_command == "exclude"
            return commands.cmd_exclude(paths, exclude_item(args), args.user, argv, add=add)
        case "observe":
            add = args.observe_command == "enable"
            options = {k: getattr(args, f"grafana_{k}", None) for k in ("host", "port")}
            grafana = {f"observe.grafana_{k}": v for k, v in options.items() if v is not None}
            return commands.cmd_observe(paths, args.components, grafana, argv, add=add)
        case "install":
            return commands.cmd_install(paths, args.engine, argv)
        case "update":
            return commands.cmd_update(paths)
        case "analyze":
            return commands.cmd_analyze(paths)
        case "snooze":
            return commands.cmd_snooze(args.duration)
        case "unsnooze":
            return commands.cmd_unsnooze()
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
