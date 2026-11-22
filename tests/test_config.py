from __future__ import annotations

import tomllib
from pathlib import Path

from conftest import REPO, write

from spicealert import config, env
from spicealert.env import Paths


def test_shipped_config_is_valid(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", (REPO / "etc" / "spicealert.toml").read_text())
    cfg, problems = config.load(paths)
    assert config.errors(problems) == []
    assert cfg.mode == "popup"
    assert "firefox" in cfg.exclude and "apt" in cfg.exclude


def test_layer_order_and_list_semantics(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", 'mode = "strict"\nexclude = ["firefox"]\n')
    write(paths.etc / "conf.d" / "20-b.toml", 'exclude = ["!apt", "chromium"]\n')
    write(paths.etc / "conf.d" / "10-a.toml", 'mode = "passive"\n')
    cfg, problems = config.load(paths)
    assert config.errors(problems) == []
    assert cfg.mode == "passive"  # conf.d after main file
    assert "apt" not in cfg.exclude
    assert cfg.exclude[-2:] == ["firefox", "chromium"]
    assert cfg.origin["mode"][-1].name == "10-a.toml"


def test_user_layer_is_whitelisted_and_scoped(paths: Paths) -> None:
    user = env.user_config_dir() / "spicealert.toml"
    write(user, 'mode = "passive"\npopup_timeout = 5\nexclude = ["thunderbird"]\n')
    cfg, problems = config.load(paths)
    assert cfg.mode == "popup"  # not allowed in the user layer
    assert any(p.warning and "not allowed" in p.message for p in problems)
    assert cfg.popup_timeout == 5
    assert cfg.user_exclude == ["thunderbird"]
    assert "thunderbird" not in cfg.exclude


def test_untrusted_user_files_skip_symlinks(paths: Paths, tmp_path: Path) -> None:
    target = write(tmp_path / "elsewhere.toml", 'exclude = ["firefox"]\n')
    link = env.user_config_dir() / "spicealert.toml"
    link.parent.mkdir(parents=True)
    link.symlink_to(target)
    cfg, problems = config.load(paths, trusted=False)
    assert cfg.user_exclude == []
    assert any("symlink" in p.message for p in problems)


def test_validation_errors_report_lines(paths: Paths) -> None:
    f = write(
        paths.etc / "spicealert.toml",
        '# comment\nmode = "loud"\nbogus = 1\npopup_timeout = true\nexclude = ["nope"]\n',
    )
    _, problems = config.load(paths)
    msgs = {(p.line, p.message.split("'")[1]) for p in config.errors(problems) if p.path == f}
    assert (2, "mode") in msgs
    assert (3, "bogus") in msgs
    assert (4, "popup_timeout") in msgs
    assert any("unknown exclude preset 'nope'" in p.message for p in problems)


def test_toml_syntax_error_has_line(paths: Paths) -> None:
    f = write(paths.etc / "spicealert.toml", 'mode = "popup"\nexclude = [\n')
    _, problems = config.load(paths)
    (p,) = [p for p in problems if p.path == f]
    assert "invalid TOML" in p.message and p.line >= 2


def test_unknown_plugins_are_errors(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", 'sources = ["nope"]\nanalyzers = ["nada"]\n')
    _, problems = config.load(paths)
    text = " ".join(p.message for p in config.errors(problems))
    assert "source 'nope'" in text and "analyzer 'nada'" in text


def test_invalid_preset_regex(paths: Paths) -> None:
    write(paths.etc / "presets" / "exclude" / "broken.toml", 'regex = "("\n')
    write(paths.etc / "spicealert.toml", 'exclude = ["broken"]\n')
    _, problems = config.load(paths)
    assert any("invalid preset" in p.message for p in config.errors(problems))


def test_etc_preset_overrides_shipped(paths: Paths) -> None:
    write(paths.etc / "presets" / "exclude" / "firefox.toml", "regex = '^/opt/ff$'\n")
    assert config.load_preset(config.presets(paths)["firefox"]).regex == "^/opt/ff$"


def test_toml_writer_round_trips(tmp_path: Path) -> None:
    data: dict[str, object] = {
        "table": [{"program": "x", "hosts": ["*.a.b"], "ports": [1, 2]}],
        "mode": 'we"ird\\ü',
        "popup_timeout": 7,
        "exclude": ["a", "!b", "/x y/z"],
    }
    assert tomllib.loads(config.dump_toml(data)) == data


def test_edit_dropin_add_remove_tombstone(tmp_path: Path) -> None:
    f = tmp_path / "conf.d" / "50-local.toml"
    narrowed = {"program": "curl", "ports": [443]}
    config.edit_dropin(f, "exclude", add="firefox")
    config.edit_dropin(f, "exclude", add="firefox")
    config.edit_dropin(f, "exclude", add=narrowed)
    assert tomllib.loads(f.read_text())["exclude"] == ["firefox", narrowed]
    config.edit_dropin(f, "exclude", remove="firefox")
    assert tomllib.loads(f.read_text())["exclude"] == [narrowed, "!firefox"]
    config.edit_dropin(f, "exclude", add="firefox")  # a later add wins over the tombstone
    layer, _ = config.parse_file(f, user=False)
    assert layer is not None
    assert config.merge([layer]).exclude == [narrowed, "firefox"]
    config.edit_dropin(f, "exclude", remove="curl")
    assert config.merge([config.parse_file(f, user=False)[0]]).exclude == ["firefox"]  # type: ignore[list-item]
    config.edit_dropin(f, "mode", value="strict")
    assert tomllib.loads(f.read_text())["mode"] == "strict"


def test_narrowed_exclude_validation(paths: Paths) -> None:
    write(
        paths.etc / "spicealert.toml",
        'exclude = [{ program = "firefox", hosts = ["*.mozilla.org"], ports = [443] }]\n',
    )
    cfg, problems = config.load(paths)
    assert config.errors(problems) == []
    assert cfg.exclude[-1] == {"program": "firefox", "hosts": ["*.mozilla.org"], "ports": [443]}
    for bad, msg in (
        ('{ program = "firefox" }', "needs 'hosts' and/or 'ports'"),
        ('{ hosts = ["a.b"] }', "needs 'program'"),
        ('{ program = "firefox", ports = [0] }', "port numbers"),
        ('{ program = "firefox", ports = [true] }', "port numbers"),
        ('{ program = "firefox", hosts = ["a b"] }', "host names"),
        ('{ program = "firefox", hosts = ["x.y"], foo = 1 }', "unknown exclude key"),
        ('{ program = "nope", ports = [1] }', "unknown exclude preset 'nope'"),
        ("42", "strings or tables"),
    ):
        write(paths.etc / "spicealert.toml", f"exclude = [{bad}]\n")
        _, problems = config.load(paths)
        assert any(msg in p.message for p in config.errors(problems)), bad


def test_tombstone_removes_narrowed_entries(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", 'exclude = [{ program = "firefox", ports = [443] }]\n')
    write(paths.etc / "conf.d" / "50-local.toml", 'exclude = ["!firefox"]\n')
    cfg, _ = config.load(paths)
    assert all(config.program_of(e) != "firefox" for e in cfg.exclude)


def test_empty_list_clears_earlier_layers(paths: Paths) -> None:
    write(paths.etc / "spicealert.toml", "forward_interfaces = []\nexclude = []\n")
    write(paths.etc / "conf.d" / "10.toml", 'exclude = ["firefox"]\n')
    cfg, _ = config.load(paths)
    assert cfg.forward_interfaces == [] and cfg.exclude == ["firefox"]
