from __future__ import annotations

from pathlib import Path

import pytest
from conftest import REPO, write

from spicealert import config, watch
from spicealert.env import Paths


def _rules(paths: Paths, cfg: config.Config) -> list[watch.Rule]:
    return watch.rules(
        cfg, config.presets(paths, "watch"), config.presets(paths, "readers"), ["/home/a"]
    )


def test_shipped_presets_are_valid() -> None:
    for kind in ("watch", "readers"):
        files = sorted((REPO / "share" / "presets" / kind).glob("*.toml"))
        assert files
        assert [f.name for f in files if watch.check_preset(f, kind)] == []


def test_rules_from_defaults(paths: Paths) -> None:
    cfg, problems = config.load(paths)
    assert not config.errors(problems)
    rules = {r.name: r for r in _rules(paths, cfg)}
    # docker (with helm) and gh are trusted for one file each, which splits their preset
    assert set(rules) == {*cfg.files_watch, "cloud-credentials-2", "cloud-credentials-3"}
    trusted = [r for r in rules.values() if "/usr/bin/docker" in r.skip.exact]
    assert [r.files.suffixes for r in trusted] == [("/.docker/config.json",)]
    assert "/usr/libexec/docker/cli-plugins/docker-buildx" in trusted[0].skip.exact
    helm = [r.name for r in rules.values() if "/snap/helm/" in r.skip.prefixes]
    assert helm == [r.name for r in trusted]
    ssh = rules["ssh-keys"]
    assert ssh.files.covers("/home/x/.ssh/id_ed25519") and ssh.files.covers("/root/.ssh/id_rsa")
    assert not ssh.files.covers("/home/x/.ssh/id_ed25519.pub")
    assert "/usr/bin/ssh" in ssh.skip.exact and not ssh.skip.prefixes  # browsers: own files only
    assert [r.name for r in rules.values() if "/usr/bin/seahorse" in r.skip.exact] == ["ssh-keys"]
    for program in ("/usr/lib/snapd/snap-update-ns", "/usr/libexec/snapd/snap-update-ns"):
        assert [r.name for r in rules.values() if program in r.skip.exact] == ["shadow"]
    assert [r.name for r in rules.values() if "/snap/snapd/" in r.skip.prefixes] == ["shadow"]
    assert "/usr/lib/systemd/systemd-executor" in rules["shadow"].skip.exact
    assert "/snap/firefox/" in rules["browser-secrets"].skip.prefixes
    assert rules["gpg"].files.prefixes == ("/home/a/.gnupg/private-keys-v1.d/",)
    assert rules["shadow"].severity == "critical" and not rules["shadow"].block


def test_helm_snap_can_be_opted_out(paths: Paths) -> None:
    config.edit_dropin(config.local_dropin(paths, user=False), "files.exclude", remove="helm-snap")
    cfg, problems = config.load(paths)
    assert not config.errors(problems)
    docker = [r for r in _rules(paths, cfg) if "/usr/bin/docker" in r.skip.exact]
    assert [r.skip.prefixes for r in docker] == [()]


def test_narrowed_exclusions_split_rules(paths: Paths) -> None:
    cfg = config.Config(
        files_watch=["ssh-keys", "shadow"],
        files_exclude=[
            "openssh",
            {"program": "/usr/bin/rsync", "home": [".ssh/id_ed25519"]},
            {"program": "/usr/bin/tar", "watch": ["shadow"]},
        ],
    )
    rules = {r.name: r for r in _rules(paths, cfg)}
    assert set(rules) == {"ssh-keys", "ssh-keys-2", "shadow"}
    assert rules["ssh-keys-2"].files.suffixes == ("/.ssh/id_ed25519",)
    assert "/usr/bin/rsync" in rules["ssh-keys-2"].skip.exact
    assert "/usr/bin/rsync" not in rules["ssh-keys"].skip.exact
    assert "/usr/bin/tar" in rules["shadow"].skip.exact
    assert "/usr/bin/tar" not in rules["ssh-keys"].skip.exact


def test_block_rules(paths: Paths) -> None:
    cfg = config.Config(
        files_exclude=["openssh"],
        files_block=[
            {"name": "curl", "program": "/usr/bin/curl", "watch": ["ssh-keys"]},
            {"name": "browsers", "watch": ["browser-secrets"], "except": ["firefox"]},
        ],
    )
    curl, browsers = _rules(paths, cfg)
    assert curl.block and curl.name == "block-curl" and curl.only.exact == ("/usr/bin/curl",)
    assert not curl.skip
    assert not browsers.only and "/snap/firefox/" in browsers.skip.prefixes
    assert "/usr/bin/ssh" in browsers.skip.exact  # trusted readers are spared too


@pytest.mark.parametrize(
    ("block", "locked"),
    [
        ({"name": "s", "watch": ["shadow"]}, True),
        ({"name": "s", "paths": ["/etc/"]}, True),
        ({"name": "s", "watch": ["shadow"], "except": ["login"]}, False),
        ({"name": "s", "watch": ["shadow"], "program": "/usr/bin/sudo"}, True),
        ({"name": "s", "watch": ["shadow"], "program": "/usr/bin/curl"}, False),
        ({"name": "s", "watch": ["ssh-keys"]}, False),
    ],
)
def test_lockout_guard(paths: Paths, block: dict[str, object], locked: bool) -> None:
    # files.exclude = [] drops the default trusted readers (which include login)
    toml = f"files.exclude = []\nfiles.block = [{config._toml_value(block)}]\n"
    write(paths.etc / "spicealert.toml", toml)
    _, problems = config.load(paths)
    assert any("locks everyone out" in p.message for p in config.errors(problems)) is locked


@pytest.mark.parametrize(
    ("toml", "error"),
    [
        ('files.watch = ["nope"]', "unknown watch preset 'nope'"),
        ('files.exclude = ["nope"]', "unknown readers preset 'nope'"),
        ('files.exclude = ["relative/bin"]', "neither a readers preset"),
        ('files.exclude = [{ program = "openssh" }]', "needs 'watch'"),
        ('files.exclude = [{ program = "openssh", paths = ["/etc/*"] }]', "no '..' or globs"),
        ('files.exclude = [{ program = "openssh", home = ["/abs"] }]', "relative to a home"),
        ('files.block = [{ watch = ["shadow"] }]', "needs a 'name'"),
        (
            'files.block = [{ name = "x", program = "/a", except = ["/b"], watch = ["gpg"] }]',
            "use 'program'",
        ),
        ('files.block = ["x"]', "must be tables"),
        ('files.engine = "auditd"', "must be one of"),
    ],
)
def test_files_validation(paths: Paths, toml: str, error: str) -> None:
    write(paths.etc / "spicealert.toml", toml + "\n")
    _, problems = config.load(paths)
    assert any(error in p.message for p in config.errors(problems)), problems


def test_tombstones_remove_files_entries(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", 'files.block = [{ name = "a", watch = ["gpg"] }]\n')
    write(
        paths.etc / "conf.d" / "50-local.toml", 'files.block = ["!a"]\nfiles.exclude = ["!gnupg"]\n'
    )
    cfg, problems = config.load(paths)
    assert not config.errors(problems)
    assert cfg.files_block == [] and "gnupg" not in cfg.files_exclude


def test_falco_block_warns(paths: Paths) -> None:
    write(
        paths.etc / "spicealert.toml",
        'files.engine = "falco"\nfiles.block = [{ name = "a", watch = ["gpg"] }]\n',
    )
    _, problems = config.load(paths)
    assert not config.errors(problems)
    assert any("Falco cannot block" in p.message for p in problems)


def test_bad_preset_is_reported(paths: Paths) -> None:
    bad = write(paths.etc / "presets" / "watch" / "gpg.toml", 'severity = "loud"\npaths = ["/x"]\n')
    _, problems = config.load(paths)
    assert any(p.path == bad for p in config.errors(problems))
    assert watch.check_preset(Path("/nonexistent.toml"), "readers")
