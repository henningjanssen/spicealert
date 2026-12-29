"""Runs as root inside the VM that run.sh starts. Installs everything, then measures.

Usage: guest.py [stage...]; stages: net jobs analyzers files ui observe (default: all).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

PEER = "10.99.0.2"
STATE = Path("/var/lib/spicealert")
CONF = Path("/etc/spicealert/conf.d/90-bench.toml")
ANALYZERS = Path("/usr/share/spicealert/plugins/analyzers")
ENGINES = {"falco": "falco-modern-bpf", "tetragon": "tetragon"}
OBSERVE = [f"spicealert-{n}" for n in ("victorialogs", "grafana", "vmalert", "alertmanager")]
UPLOAD = "systemd-journal-upload"
UNIT_MS = {"us": 0.001, "ms": 1, "s": 1000, "min": 60000}


# --- helpers -----------------------------------------------------------------------------


def sh(cmd: str, check: bool = True) -> str:
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        sys.exit(f"failed: {cmd}\n{r.stdout[-1000:]}{r.stderr[-2000:]}")
    return r.stdout.strip()


def ms(duration: str) -> float:
    """systemd's "1min 2.5s" -> 62500."""
    return sum(float(n) * UNIT_MS[u] for n, u in re.findall(r"([\d.]+)(min|ms|us|s)", duration))


assert ms("1min 2.5s") == 62500


def show(unit: str, prop: str) -> int:
    value = sh(f"systemctl show -P {prop} {unit}")
    return int(value) if value.isdigit() else 0


def cpu_ms(unit: str) -> float:
    return show(unit, "CPUUsageNSec") / 1e6


def pss_mb(unit: str) -> int:
    """Proportional share of memory, summed over all processes of the unit."""
    group = Path("/sys/fs/cgroup" + sh(f"systemctl show -P ControlGroup {unit}"))
    pss = 0
    for procs in group.rglob("cgroup.procs"):
        for pid in procs.read_text().split():
            rollup = sh(f"cat /proc/{pid}/smaps_rollup", check=False)
            pss += sum(int(n) for n in re.findall(r"^Pss:\s+(\d+)", rollup, re.M))
    return pss // 1024


def idle(units: list[str], seconds: int = 20) -> None:
    before = {u: cpu_ms(u) for u in units}
    time.sleep(seconds)
    for u in units:
        cpu = (cpu_ms(u) - before[u]) / seconds / 10
        print(f"  {u}: {pss_mb(u)} MB, {cpu:.2f}% of a core")


def job(label: str, *cmd: str, runs: int = 3, before: Callable[[], object] | None = None) -> None:
    """Median CPU time, wall time and peak memory of a command, as systemd accounts it."""
    cpu, wall, mem, result = [], [], [], set()
    for _ in range(runs):
        if before:
            before()
        r = subprocess.run(
            ["systemd-run", "--wait", "--collect", "-p", "MemoryAccounting=yes", *cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        out = dict(re.findall(r"^\s*([A-Z][\w ]+): (.*)$", r.stderr, re.M))
        cpu.append(ms(out["CPU time consumed"]))
        wall.append(ms(out["Service runtime"]))
        mem.append(out.get("Memory peak", "?").split()[0])
        result.add(out["Finished with result"])
    print(
        f"  {label}: cpu {statistics.median(cpu):.0f} ms, wall {statistics.median(wall):.0f} ms, "
        f"peak {'/'.join(mem)}, {'/'.join(sorted(result))}"
    )


def analyzers(*extra: str) -> None:
    CONF.write_text(f"analyzers = {json.dumps(extra)}\n")


# --- setup -------------------------------------------------------------------------------


def serve() -> None:
    """In the peer namespace: accept and close on 9000, swallow data on 9001."""

    def closer() -> None:
        with socket.create_server(("", 9000), backlog=1024) as s:
            while True:
                s.accept()[0].close()

    threading.Thread(target=closer).start()
    buf = bytearray(1 << 20)
    with socket.create_server(("", 9001)) as s:
        while True:
            conn = s.accept()[0]
            while conn.recv_into(buf):
                pass


def install(stages: list[str]) -> None:
    sh("systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer")
    sh("systemctl stop apt-daily.service apt-daily-upgrade.service")
    apt = "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300"
    extra = "geoip-bin geoip-database"
    if "observe" in stages:
        extra += " podman systemd-journal-remote nftables"
    sh(f"{apt} update && {apt} install -y ./spicealert.deb {extra}")
    sh("systemctl stop spicealert-analyze.timer spicealert-update.timer")
    if "observe" in stages:  # pulls the images while the engines install
        CONF.write_text('observe.components = ["victorialogs", "grafana", "alerting"]\n')
        sh("spicealert apply")
        sh(f"systemctl start --no-block {' '.join(OBSERVE)}")
    if "files" in stages:
        for name, unit in ENGINES.items():
            sh(f"spicealert install {name} && systemctl disable --now {unit}")
    if "observe" in stages:
        sh(f"systemctl start {' '.join(OBSERVE)}")  # waits for the pulls
        sh(f"systemctl stop {' '.join(OBSERVE)} {UPLOAD}")
    CONF.write_text('files.engine = "none"\n')
    sh("ip netns add peer && ip link add v0 type veth peer name v1 netns peer")
    sh("ip addr add 10.99.0.1/24 dev v0 && ip link set v0 up")
    sh(f"ip -n peer addr add {PEER}/24 dev v1 && ip -n peer link set v1 up")
    me = Path(__file__).resolve()
    sh(f"systemd-run --unit=peer ip netns exec peer python3 {me} serve")
    sh("spicealert update; systemctl restart opensnitch")
    time.sleep(10)  # the daemon loads the lists
    versions = "opensnitch falco 2>/dev/null"
    print(sh(f"uname -r; nproc; dpkg-query -W {versions}; tetra version 2>/dev/null", check=False))
    print(sh("spicealert status"))


# --- stages ------------------------------------------------------------------------------


def connect_us() -> float:
    with socket.socket() as s:
        t = time.perf_counter()
        s.connect((PEER, 9000))
        return (time.perf_counter() - t) * 1e6


def connect_new_process_us() -> float:
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.write(w, str(connect_us()).encode())
        os._exit(0)
    os.close(w)
    result = float(os.read(r, 64))
    os.close(r)
    os.waitpid(pid, 0)
    return result


def gbit(seconds: int = 3) -> float:
    sent, buf = 0, b"x" * (1 << 20)
    with socket.create_connection((PEER, 9001)) as s:
        start = time.perf_counter()
        while (took := time.perf_counter() - start) < seconds:
            s.sendall(buf)
            sent += len(buf)
    return sent * 8 / 1e9 / took


def burst(n: int) -> None:
    for _ in range(n):
        socket.create_connection((PEER, 9000)).close()


def latency(label: str) -> None:
    connect_us()
    same = statistics.median(connect_us() for _ in range(1000))
    new = statistics.median(connect_new_process_us() for _ in range(300))
    print(f"  {label}: connect {same:.0f} us, from a new process {new:.0f} us")


def bench_net() -> None:
    for _ in range(2):
        sh("systemctl stop opensnitch")
        latency("opensnitch off")
        print(f"  opensnitch off: {statistics.median(gbit() for _ in range(3)):.0f} Gbit/s")
        sh("systemctl start opensnitch")
        time.sleep(8)
        latency("opensnitch on")
        print(f"  opensnitch on: {statistics.median(gbit() for _ in range(3)):.0f} Gbit/s")
    idle(["opensnitch"])
    burst(15000)
    latency("just after 15,000 connections")
    time.sleep(62)  # TIME_WAIT
    latency("a minute later")


def bench_jobs() -> None:
    """The real timer jobs, on real OpenSnitch events."""
    job("update", "spicealert", "update")
    sh(f"spicealert net exclude {Path(sys.executable).resolve()}")  # one log line per connection
    time.sleep(6)
    cursor, saved = STATE / "journal.cursor", STATE / "bench.cursor"
    sh("spicealert analyze")
    configs = {"default": (), "default + 2": ("secret-then-connect", "rare-port")}
    for label, extra in configs.items():
        analyzers(*extra)
        job(f"analyze ({label}), nothing new", "spicealert", "analyze")
    for n in (1000, 10000):
        sh("spicealert analyze")
        shutil.copy(cursor, saved)
        burst(n)
        time.sleep(3)
        for label, extra in configs.items():
            analyzers(*extra)
            job(
                f"analyze ({label}), {n} new connections",
                "spicealert",
                "analyze",
                before=lambda: shutil.copy(saved, cursor),
            )
    before = journal_bytes()
    burst(20000)
    time.sleep(3)
    print(f"  journal growth: {(journal_bytes() - before) / 20000:.0f} bytes per connection")


def journal_bytes() -> int:
    sh("journalctl --sync --rotate")
    return sum(f.stat().st_size for f in Path("/var/log/journal").glob("*/*"))


def events(conns: int, reads: int, pids: int) -> str:
    """Analyzer input: `reads` watched-file reads, then `conns` connections, spread over `pids`."""
    now = int(time.time())
    out = []
    for i in range(reads):
        p = i % pids
        out.append(
            {"kind": "file", "time": now, "engine": "falco", "uid": 1000, "pid": 1000 + p}
            | {"process": f"/usr/bin/app{p % 20}", "program": f"/usr/bin/app{p % 20}"}
            | {"args": "", "cwd": "/", "parents": ["/usr/bin/bash"], "output": ""}
            | {"path": f"/home/me/.ssh/id_{i}", "access": "read", "severity": "warning"}
            | {"rule": "spicealert-ssh-keys"}
        )
    for i in range(conns):
        p = i % pids
        out.append(
            {"kind": "net", "time": now, "uid": 1000, "pid": 1000 + p, "container": ""}
            | {"process": f"/usr/bin/app{p % 20}", "program": f"/usr/bin/app{p % 20}"}
            | {"args": "", "cwd": "/", "src_ip": "10.0.0.2", "src_port": 40000}
            | {"dst_ip": f"93.184.{i % 8}.{i % 250 + 1}", "dst_host": f"h{i % 500}.example.org"}
            | {"dst_port": 443, "protocol": "tcp", "action": "allow", "rule": ""}
        )
    return "".join(json.dumps(e) + "\n" for e in out)


def bench_analyzers() -> None:
    """Every shipped analyzer on its own, with the 60 s limit `spicealert analyze` sets."""
    cases = {
        "no events": (0, 0, 1),
        "1,000 connections, 10 reads, 200 processes": (1000, 10, 200),
        "10,000 connections, 100 reads, 200 processes": (10000, 100, 200),
        "one process: 1,000 connections, 1,000 reads": (1000, 1000, 1),
        "one process: 10,000 connections, 1,000 reads": (10000, 1000, 1),
    }
    stdin, state = Path("/run/bench.jsonl"), Path("/run/bench-state")
    for case, args in cases.items():
        stdin.write_text(events(*args))
        print(f"  {case}:")
        for plugin in sorted(ANALYZERS.iterdir()):

            def fresh() -> None:
                shutil.rmtree(state, ignore_errors=True)
                state.mkdir()

            props = [f"StandardInput=file:{stdin}", "StandardOutput=null", "RuntimeMaxSec=60"]
            props.append(f"Environment=SPICEALERT_STATE_DIR={state}")
            flags = [x for p in props for x in ("-p", p)]
            job(f"  {plugin.stem}", *flags, str(plugin), before=fresh)


def open_us(path: str, n: int) -> float:
    t = time.perf_counter()
    for _ in range(n):
        fd = os.open(path, os.O_RDONLY)
        os.read(fd, 100)
        os.close(fd)
    return (time.perf_counter() - t) * 1e6 / n


def timed_ms(cmd: list[str]) -> float:
    t = time.perf_counter()
    subprocess.run(cmd, stdout=subprocess.DEVNULL, check=False)
    return (time.perf_counter() - t) * 1e3


def bench_files() -> None:
    grep = ["grep", "-r", "zzzqqq", "/usr/lib/python3", "/usr/share/doc"]
    spawn = ["sh", "-c", "for i in $(seq 500); do /bin/true; done"]
    timed_ms(grep)  # fill the page cache
    for engine in ("none", "falco", "tetragon") * 2:
        CONF.write_text(f'files.engine = "{engine}"\n')
        # 50-local.toml, written by `install`, sorts before our drop-in
        sh("spicealert apply")
        unit = ENGINES.get(engine)
        if unit:
            sh(f"systemctl restart {unit}")
            time.sleep(8)
            idle([unit], 10)
        before = cpu_ms(unit) if unit else 0
        plain = statistics.median(open_us("/etc/hostname", 50000) for _ in range(5))
        watched = statistics.median(open_us("/etc/shadow", 200) for _ in range(5))
        start = statistics.median(timed_ms(spawn) for _ in range(5)) / 500
        greps = statistics.median(timed_ms(grep) for _ in range(5))
        print(
            f"  {engine}: open+read+close {plain:.1f} us, watched file {watched:.1f} us, "
            f"start a program {start:.2f} ms, grep -r {greps:.0f} ms"
        )
        if unit:
            time.sleep(2)
            print(f"  {engine}: {cpu_ms(unit) - before:.0f} ms of CPU during these tests")
            sh(f"systemctl stop {unit}")
    drops = "journalctl -u falco-modern-bpf --no-pager | grep -c 'syscall event drop' || true"
    print(f"  falco 'syscall event drop' messages: {sh(drops)}")


def bench_ui() -> None:
    """Memory only: without a display the UI hangs after ~15 s and the daemon drops it, so
    its CPU use and how long an unanswered popup holds a connection can't be measured here."""
    sh("sudo -u ubuntu -H spicealert user-init")
    sh(
        "systemd-run --uid=ubuntu --unit=bench-ui -E QT_QPA_PLATFORM=offscreen "
        "-E HOME=/home/ubuntu opensnitch-ui"
    )
    time.sleep(12)
    print(f"  opensnitch-ui: {pss_mb('bench-ui')} MB")
    sh("systemctl stop bench-ui")


def bench_observe() -> None:
    CONF.write_text('observe.components = ["victorialogs", "grafana", "alerting"]\n')
    sh(f"spicealert apply; systemctl start {' '.join(OBSERVE)} {UPLOAD}")
    time.sleep(60)  # Grafana is busy right after it starts
    idle([*OBSERVE, UPLOAD], 30)
    print(sh("podman images --format '{{.Repository}} {{.Size}}'"))


STAGES: dict[str, Callable[[], None]] = {
    "net": bench_net,
    "jobs": bench_jobs,
    "analyzers": bench_analyzers,
    "files": bench_files,
    "ui": bench_ui,
    "observe": bench_observe,
}


def main() -> None:
    stages = sys.argv[1:] or list(STAGES)
    if stages == ["serve"]:
        serve()
    if unknown := set(stages) - set(STAGES):
        sys.exit(f"unknown stage {', '.join(unknown)}; choose from {', '.join(STAGES)}")
    install(stages)
    for name in stages:
        print(f"{name}:")
        STAGES[name]()


if __name__ == "__main__":
    main()
