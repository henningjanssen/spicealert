# Recipes run inside `uv run`, so the pinned dev tools are on the PATH.
set shell := ["uv", "run", "bash", "-euo", "pipefail", "-c"]

sh_files := "packaging/postinst packaging/prerm packaging/postrm share/plugins/sources/*.sh share/observe/*.sh src/spicealert/completions/spicealert.bash bench/run.sh"

# list recipes
default:
    @just --list

# all linters, no changes
lint:
    ruff check .
    ruff format --check .
    mypy
    shellcheck {{ sh_files }}
    shfmt -d -i 2 -ci {{ sh_files }}
    pymarkdown scan -r README.md AGENTS.md docs
    yamllint -s share/observe etc/observe .github nfpm.yaml lefthook.yml .yamllint.yaml
    XDG_CONFIG_HOME=/dev/null SPICEALERT_ETC=etc SPICEALERT_SHARE=share python -m spicealert validate # not your own config
    python -m spicealert validate share/presets
    bash -n src/spicealert/completions/spicealert.bash
    if command -v zsh >/dev/null; then zsh -n src/spicealert/completions/_spicealert; fi
    if command -v fish >/dev/null; then fish -n src/spicealert/completions/spicealert.fish; fi

# apply formatters
fmt:
    ruff check --fix .
    ruff format .
    shfmt -w -i 2 -ci {{ sh_files }}

# unit tests with coverage
test *args:
    pytest {{ args }}

# lint + test: run before every commit
check: lint test

# build the .deb, .rpm and Arch package into dist/
package:
    mkdir -p dist
    VERSION=$(uv version --short) nfpm pkg -p deb -t dist/
    VERSION=$(uv version --short) nfpm pkg -p rpm -t dist/
    VERSION=$(uv version --short) nfpm pkg -p archlinux -t dist/

# build and install the .deb on this machine
install: package
    sudo apt-get install -y ./dist/spicealert_$(uv version --short)_all.deb

# benchmark in a throwaway VM (stages: net jobs analyzers files ui observe; default all)
bench *stages: package
    bench/run.sh {{ stages }}

# check this machine
doctor:
    python -m spicealert doctor

# print the sha256 digests to pin in install.py for a Tetragon release
tetragon-digests version=`python -c 'from spicealert.install import TETRAGON_VERSION as v; print(v)'`:
    #!/usr/bin/env -S python3 -I
    import json, urllib.request
    url = "https://api.github.com/repos/cilium/tetragon/releases/tags/v{{ version }}"
    for a in json.load(urllib.request.urlopen(url))["assets"]:
        name = a["name"]
        if name.startswith("tetragon-v") and name.endswith(".tar.gz"):
            arch = name.removesuffix(".tar.gz").rsplit("-", 1)[1]
            print(f'    "{arch}": "{a["digest"].removeprefix("sha256:")}",')
