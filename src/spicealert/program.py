"""Name the script behind an interpreter: "/usr/bin/python3.14 /home/me/tool.py"."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

# family: (letters of short options that take inline code, options followed by a value)
_SHELL = ("c", {"-o", "-O"})
INTERPRETERS: dict[str, tuple[str, set[str]]] = {
    "python": ("c", {"-W", "-X"}),
    "node": ("ep", {"-r", "--require", "--import", "--loader"}),
    "perl": ("eE", {"-I"}),
    "ruby": ("e", {"-I", "-r"}),
    "php": ("r", {"-c", "-d"}),
    "sh": _SHELL,
    "bash": _SHELL,
    "dash": _SHELL,
    "zsh": _SHELL,
}


def arguments(event: dict[str, Any]) -> list[str]:
    """Arguments without the program name, which Tetragon leaves out of `args` itself.
    The engines join them with spaces, so an argument with a space is split."""
    words = str(event.get("args", "")).split()
    return words if event.get("engine") == "tetragon" else words[1:]


def label(event: dict[str, Any]) -> str:
    """The process path, plus its script when the process is an interpreter."""
    process = str(event.get("process") or "unknown program")  # e.g. kernel or VM traffic
    family = re.sub(r"[\d.]+$", "", process.rsplit("/", 1)[-1])
    if family not in INTERPRETERS:
        return process
    inline, with_value = INTERPRETERS[family]
    words = iter(arguments(event))
    for word in words:
        short = re.fullmatch(r"-[A-Za-z]{1,3}", word)
        if word in with_value:
            next(words, None)
        elif (short and word[-1] in inline) or word.startswith(("--eval", "--print")):
            return f"{process} (inline code)"  # not the code itself: it may hold secrets
        elif family == "python" and short and word[-1] == "m":
            return f"{process} -m {next(words, '?')}"
        elif word == "-":
            break
        elif not word.startswith("-"):
            script = os.path.normpath(Path(event.get("cwd") or "", word))
            return f"{process} {script}"
    return process
