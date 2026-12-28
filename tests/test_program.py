from __future__ import annotations

import pytest

from spicealert import files, program

PY = "/usr/bin/python3.14"


@pytest.mark.parametrize(
    ("process", "args", "expected"),
    [
        ("/usr/bin/curl", "curl -s https://example.org", "/usr/bin/curl"),
        (PY, "python3 tool.py --token x", f"{PY} /home/me/tool.py"),
        (PY, "python3 -u -W ignore /opt/a.py", f"{PY} /opt/a.py"),
        (PY, "python3 -m http.server 80", f"{PY} -m http.server"),
        (PY, "python3 -c print('secret')", f"{PY} (inline code)"),
        (PY, "python3", PY),
        (PY, "python3 -", PY),
        (PY, "", PY),
        ("", "", "unknown program"),
        ("/opt/node/bin/node", "node -r x ../b/npm.js i", "/opt/node/bin/node /home/b/npm.js"),
        ("/opt/node/bin/node", "node --eval 1", "/opt/node/bin/node (inline code)"),
        ("/usr/bin/bash", "bash -lc id", "/usr/bin/bash (inline code)"),
        ("/usr/bin/perl", "perl -T /usr/sbin/adduser x", "/usr/bin/perl /usr/sbin/adduser"),
    ],
)
def test_label(process: str, args: str, expected: str) -> None:
    assert program.label({"process": process, "args": args, "cwd": "/home/me"}) == expected


def test_tetragon_arguments_have_no_program_name() -> None:
    e = {"engine": "tetragon", "process": PY, "args": "/opt/a.py x"}
    assert program.label(e) == f"{PY} /opt/a.py"


DEBCONF = {
    "kind": "file",
    "engine": "falco",
    "process": "/usr/bin/perl",
    "args": "dpkg-preconfigu /usr/sbin/dpkg-preconfigure --apt",
    "path": "/etc/shadow",
    "rule": "spicealert-shadow",
}
PKEXEC = {
    **DEBCONF,
    "process": "/usr/bin/pkexec",
    "path": "/etc/pam.d/other",
    "rule": "Read sensitive file untrusted",
}


@pytest.mark.parametrize(
    ("event", "routine"),
    [
        (DEBCONF, True),
        (DEBCONF | {"engine": "tetragon", "args": "/usr/sbin/dpkg-preconfigure --apt"}, True),
        (DEBCONF | {"args": "evil.pl /tmp/evil.pl /usr/sbin/dpkg-preconfigure"}, False),
        (DEBCONF | {"args": "perl -e 1 /usr/sbin/dpkg-preconfigure"}, False),
        (DEBCONF | {"path": "/etc/gshadow"}, False),
        (DEBCONF | {"rule": "spicealert-block-x"}, False),
        (DEBCONF | {"process": "/tmp/perl"}, False),
        (PKEXEC, True),
        (PKEXEC | {"path": "/etc/shadow"}, False),
        (PKEXEC | {"rule": "spicealert-pam"}, False),  # the user watches it on purpose
        ({"kind": "net"}, False),
    ],
)
def test_is_routine(event: dict[str, str], routine: bool) -> None:
    assert files.is_routine(event) is routine
