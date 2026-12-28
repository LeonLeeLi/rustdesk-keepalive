#!/usr/bin/env python3
"""监测本机网络变化，并在空闲时让 RustDesk 系统服务重新拉起服务端。"""

import argparse
import configparser
from contextlib import closing
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import subprocess
import time
import tomllib


UID = os.getuid()
HOME = Path.home()
CONFIG = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config"))
DATA = Path(os.environ.get("XDG_DATA_HOME", HOME / ".local/share"))
RUNTIME = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{UID}"))
RUSTDESK = Path("/usr/lib/rustdesk/rustdesk")
IPC = Path(f"/tmp/RustDesk-{UID}")
SERVICE_CGROUP = "0::/system.slice/rustdesk.service"
THRONE_KEYS = (
    "remember_id", "current_route_id", "system_proxy_enabled",
    "tun_mode_enabled", "active_routing",
)
SETTLE = 15
COOLDOWN = 90
MAX_SAMPLE_GAP = 25
FAILURE_WINDOW = 120
PROBE_ERROR = (OSError, ValueError, subprocess.SubprocessError, sqlite3.Error, configparser.Error)


def command(*args):
    return subprocess.check_output(args, timeout=2, stderr=subprocess.DEVNULL, text=True)


def stable_records(records):
    return sorted(json.dumps(record, sort_keys=True, separators=(",", ":")) for record in records)


def ip_records(*args):
    return json.loads(command("/usr/bin/ip", "-j", *args))


def route_records(family):
    dynamic = {"cache", "expires", "used", "lastuse", "age"}
    return [
        {key: value for key, value in route.items() if key not in dynamic}
        for route in ip_records(family, "route", "show", "table", "all")
        if route.get("table") not in ("local", 255)
    ]


def network_fingerprint():
    links = [
        [link["ifname"], link.get("ifindex"), link.get("master"),
         sorted(set(link.get("flags", ())) & {"UP", "LOWER_UP", "NO-CARRIER"})]
        for link in ip_records("link", "show")
    ]
    addresses = [
        [link["ifname"], addr["family"], addr["local"], addr["prefixlen"]]
        for link in ip_records("address", "show")
        for addr in link.get("addr_info", ())
        if addr.get("scope") == "global" and not addr.get("temporary")
    ]
    proxy = configparser.ConfigParser(interpolation=None, strict=False)
    proxy_file = CONFIG / "kioslaverc"
    if proxy_file.exists():
        with proxy_file.open(encoding="utf-8") as stream:
            proxy.read_file(stream)
    kde = dict(proxy["Proxy Settings"]) if proxy.has_section("Proxy Settings") else {}

    throne = []
    db_path = CONFIG / "Throne/config/throne.db"
    if db_path.exists():
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=0.5)) as db:
            throne = db.execute(
                "SELECT key, value FROM settings WHERE key IN (?, ?, ?, ?, ?)",
                THRONE_KEYS,
            ).fetchall()
    records = [
        stable_records(links), stable_records(addresses),
        stable_records(route_records("-4")), stable_records(route_records("-6")),
        ip_records("-4", "rule", "show"), ip_records("-6", "rule", "show"),
        kde, sorted(throne),
    ]
    normalized = json.dumps(records, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(normalized.encode()).hexdigest()


def process_args(pid):
    return (Path("/proc") / str(pid) / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")


def ipc_pid(name):
    pid_path = IPC / name
    info = pid_path.lstat()
    if info.st_uid != UID or not stat.S_ISREG(info.st_mode):
        raise ValueError("进程标识文件的类型或属主不匹配")
    pid = int(pid_path.read_text())
    if pid < 2:
        raise ValueError("进程标识无效")
    return pid


def server_identity():
    try:
        pid = ipc_pid("ipc.pid")
        proc = Path("/proc") / str(pid)
        if proc.stat().st_uid != UID or not (proc / "exe").samefile(RUSTDESK):
            return None
        if process_args(pid)[1:] != [b"--server"]:
            return None
        if SERVICE_CGROUP not in (proc / "cgroup").read_text().splitlines():
            return None
        start = int((proc / "stat").read_text().rpartition(") ")[2].split()[19])
        return [pid, start]
    except (OSError, ValueError, IndexError):
        return None


def manually_stopped():
    config_path = CONFIG / "rustdesk/RustDesk2.toml"
    try:
        with config_path.open("rb") as stream:
            options = tomllib.load(stream).get("options", {})
    except FileNotFoundError:
        return False
    return options.get("stop-service") == "Y"


def session_busy(pid):
    try:
        cm = ipc_pid("ipc_cm.pid")
        proc = Path("/proc") / str(cm)
        if proc.stat().st_uid == UID and (proc / "exe").samefile(RUSTDESK):
            if any(arg in (b"--cm", b"--cm-no-ui") for arg in process_args(cm)[1:]):
                return True
    except FileNotFoundError:
        pass

    owner = re.compile(rf"\bpid={pid},")
    sockets = command("/usr/bin/ss", "-H", "-n", "-a", "-t", "-u", "-p")
    return any(
        fields[1] == "ESTAB" and owner.search(line)
        for line in sockets.splitlines()
        if len(fields := line.split(maxsplit=2)) > 1
    )


def explicit_failures(now, server_start):
    path = DATA / "logs/RustDesk/server/rustdesk_rCURRENT.log"
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            stream.seek(max(0, size - 128 * 1024))
            if size > 128 * 1024:
                stream.readline()
            lines = stream.read().decode(errors="replace").splitlines()
    except FileNotFoundError:
        return False

    earliest = max(now - FAILURE_WINDOW, server_start)
    failures = []
    for line in lines:
        if "rendezvous_mediator.rs:" not in line:
            continue
        try:
            stamp = datetime.fromisoformat(line.split("]", 1)[0][1:]).timestamp()
        except ValueError:
            continue
        if not earliest <= stamp <= now + 2:
            continue
        lower = line.lower()
        if "latency of " in lower or "request_pk received" in lower:
            failures.clear()
        elif re.search(r"\b(?:register(?:_peer|_pk)?|registration)\b", lower) and re.search(
            r"\b(?:failed|failure|timeout|timed out|error)\b", line.split("] ", 2)[-1], re.I
        ):
            failures.append(stamp)
    return len(failures) >= 3 and failures[-1] - failures[0] >= 15


def recovery_reason(state, identity, fingerprint, failed, now):
    previous_sample = state.get("sample_at", now)
    state["sample_at"] = now
    if identity != state.get("identity"):
        state.update(identity=identity, fingerprint=fingerprint, changed_at=None)
        return None
    if fingerprint != state.get("fingerprint"):
        state.update(fingerprint=fingerprint, changed_at=now)
    elif state.get("changed_at") is not None and now - previous_sample > MAX_SAMPLE_GAP:
        state["changed_at"] = now

    changed_at = state.get("changed_at")
    if changed_at is not None and now - changed_at < SETTLE:
        return None
    last_attempt = state.get("last_attempt")
    if last_attempt is not None and now - last_attempt < COOLDOWN:
        return None
    if changed_at is not None:
        return "网络或代理配置已稳定"
    if failed:
        return "检测到连续注册失败"
    return None


def save_state(path, state):
    scratch = path.with_suffix(".tmp")
    scratch.write_text(json.dumps(state), encoding="utf-8")
    scratch.replace(path)


def tick(path, state, check):
    identity = server_identity()
    if identity is None or manually_stopped():
        if check:
            print("RustDesk 服务端未运行、未通过身份校验，或已主动停止")
        elif state.get("identity") is not None:
            state.update(identity=None, fingerprint=None, changed_at=None)
            save_state(path, state)
        return

    fingerprint = network_fingerprint()
    now = time.clock_gettime(time.CLOCK_BOOTTIME)
    pid, started_ticks = identity
    server_age = now - started_ticks / os.sysconf("SC_CLK_TCK")
    wall_now = time.time()
    failed = explicit_failures(wall_now, wall_now - server_age)
    if check:
        busy = session_busy(pid)
        print(f"RustDesk 服务端身份校验通过，PID {pid}")
        print("网络与代理采样成功")
        print("观察到连续注册失败" if failed else "未观察到连续注册失败")
        print("检测到活动会话或连接" if busy else "当前无活动会话或连接迹象")
        return

    reason = recovery_reason(state, identity, fingerprint, failed, now)
    if reason:
        # 使用进程文件描述符发送信号，避免进程退出后误伤复用同一 PID 的进程。
        try:
            handle = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            if server_identity() == identity and not manually_stopped() and not session_busy(pid):
                state.update(changed_at=None, last_attempt=now)
                save_state(path, state)
                try:
                    signal.pidfd_send_signal(handle, signal.SIGTERM)
                except ProcessLookupError:
                    return
                print(f"{reason}，已请求 RustDesk 重建服务端连接")
        finally:
            os.close(handle)
    save_state(path, state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="执行只读诊断")
    args = parser.parse_args()
    try:
        if args.check:
            tick(None, {}, True)
            return 0
        directory = RUNTIME / "rustdesk-keepalive"
        directory.mkdir(mode=0o700, exist_ok=True)
        with (directory / "lock").open("a", encoding="utf-8") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0
            path = directory / "state.json"
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
            except (FileNotFoundError, json.JSONDecodeError):
                state = {}
            if not isinstance(state, dict):
                state = {}
            tick(path, state, False)
    except PROBE_ERROR as error:
        print(f"RustDesk 保活检查未完成（{type(error).__name__}）")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
