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
ADDUSER = {
    **DEBCONF,
    "args": "adduser -T /usr/sbin/adduser --system syslog",
    "parents": ["/usr/bin/dash /var/lib/dpkg/info/rsyslog.postinst", "/usr/bin/dpkg"],
}
LYNIS_READ = {
    **DEBCONF,
    "process": "/usr/bin/grep",
    "args": "grep root /etc/shadow",
    "parents": ["/usr/bin/dash /usr/sbin/lynis"],
}
DRACUT = {
    **DEBCONF,
    "process": "/usr/bin/grep",
    "args": "grep ^root: /etc/shadow",
    "parents": ["/usr/bin/bash /usr/bin/dracut", "/usr/bin/dash /usr/sbin/update-initramfs"],
}
DRACUT_FALCO = DRACUT | {
    "parents": [],
    "parent_name": "dracut",
    "rule": "Read sensitive file untrusted",
}
SNAP_NS = PKEXEC | {"process": "/usr/lib/snapd/snap-update-ns", "path": "/etc/sudoers"}
SNAP_COPY = {
    **DEBCONF,
    "process": "/usr/bin/gnucp",
    "args": "cp -av /home/x/snap/code/285 /home/x/snap/code/287",
    "parents": ["/usr/lib/snapd/snapd", "/usr/lib/systemd/systemd"],
    "path": "/home/x/snap/code/285/.npmrc",
    "rule": "spicealert-cloud-credentials",
}
LYNIS_FALCO = {
    **PKEXEC,
    "process": "/usr/bin/grep",
    "path": "/etc/pam.conf",
    "parents": [],
    "parent_name": "lynis",
}
LYNIS_LOG = {
    **PKEXEC,
    "process": "/usr/bin/dash",
    "args": "lynis /usr/sbin/lynis audit system --cronjob",
    "path": "/var/log/lynis.log",
    "rule": "Clear Log Activities",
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
        (PKEXEC | {"process": "/usr/libexec/gdm-session-worker"}, True),
        (PKEXEC | {"process": "/usr/libexec/gdm-session-worker", "path": "/etc/shadow"}, True),
        (DEBCONF | {"process": "/usr/libexec/gdm-session-worker"}, False),
        (SNAP_NS, True),
        (SNAP_NS | {"process": "/snap/snapd/1/usr/lib/snapd/snap-update-ns"}, True),
        (SNAP_NS | {"process": "/tmp/usr/lib/snapd/snap-update-ns"}, False),
        (SNAP_NS | {"path": "/root/.ssh/id_rsa"}, False),
        (SNAP_NS | {"rule": "spicealert-shadow", "path": "/etc/shadow"}, False),  # config decides
        (SNAP_COPY, True),
        (SNAP_COPY | {"parents": ["/usr/bin/bash"]}, False),
        (SNAP_COPY | {"parents": []}, False),
        (SNAP_COPY | {"path": "/home/x/.npmrc"}, False),
        (SNAP_COPY | {"args": "cp /home/x/snap/code/285 /tmp/y"}, False),
        (SNAP_COPY | {"rule": "spicealert-block-x"}, False),
        (PKEXEC | {"process": "/usr/bin/systemd-sysusers", "path": "/etc/shadow"}, True),
        (PKEXEC | {"process": "/usr/bin/systemd-sysusers", "path": "/etc/sudoers"}, False),
        (DEBCONF | {"process": "/usr/bin/systemd-sysusers"}, False),  # not trusted by config
        (ADDUSER, True),
        (ADDUSER | {"parents": ["/usr/bin/bash"]}, False),
        (ADDUSER | {"parents": []}, False),
        (ADDUSER | {"args": "perl -T /tmp/adduser"}, False),
        (LYNIS_READ, True),
        (LYNIS_READ | {"parents": ["/usr/bin/dash /tmp/lynis"]}, False),
        (LYNIS_READ | {"parents": [], "parent_name": "lynis"}, False),  # a name proves little
        (LYNIS_READ | {"process": "/usr/bin/cp"}, False),
        (LYNIS_READ | {"rule": "spicealert-block-x"}, False),
        (DRACUT, True),
        (DRACUT | {"engine": "tetragon", "args": "^root: /etc/shadow"}, True),
        (DRACUT | {"args": "grep . /etc/shadow"}, False),
        (DRACUT | {"parents": ["/usr/bin/bash /tmp/dracut"]}, False),
        (DRACUT | {"parents": [], "parent_name": "dracut"}, False),
        (DRACUT | {"rule": "spicealert-block-x"}, False),
        (DRACUT_FALCO, True),
        (DRACUT_FALCO | {"parent_name": "zsh"}, False),
        (LYNIS_FALCO, True),
        (LYNIS_FALCO | {"path": "/etc/shadow"}, True),
        (LYNIS_FALCO | {"path": "/etc/sudoers"}, False),
        (LYNIS_FALCO | {"parent_name": "zsh"}, False),
        (LYNIS_LOG, True),
        (LYNIS_LOG | {"path": "/var/log/auth.log"}, False),
        (LYNIS_LOG | {"args": "sh /tmp/x"}, False),
        ({"kind": "net"}, False),
    ],
)
def test_is_routine(event: dict[str, str], routine: bool) -> None:
    assert files.is_routine(event) is routine
