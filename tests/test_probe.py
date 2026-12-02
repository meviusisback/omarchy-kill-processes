#!/usr/bin/env python3
"""Unit tests for probe.py and kill.py — pure fixtures, no /proc, no network.

Run:  python3 tests/test_probe.py
Exits non-zero on failure.
"""

import errno
import io
import json
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import kill as killmod  # noqa: E402
import probe as probemod  # noqa: E402

PASS = 0
FAIL = 0


@contextmanager
def swapped(obj, name, value):
    original = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, original)


class SignalSpy:
    def __init__(self):
        self.calls = []

    def __call__(self, pidfd, signum, *args):
        self.calls.append((pidfd, signum))


def fake_handle(pid, expected=None):
    # Negative descriptors: a stray close() is harmless, while the spy still
    # proves that the pidfd, not the numeric PID, reaches the signal API.
    return killmod.ProcessHandle(pid, -1000 - pid, -2000 - pid, expected)


def fake_open_handle(pid, snapshot, my_uid):
    expected = snapshot.get(str(pid))
    comm = str(expected[0]) if expected else "p"
    start = expected[1] if expected else pid
    ident, reason = killmod.check_pid(
        pid, snapshot, my_uid,
        reader=lambda _pid: (comm, start, my_uid, "S"))
    if ident is None:
        return None, reason
    return fake_handle(pid, expected), None


def ident_argv(ids, sig="term", pids=None):
    """Build the argv the panel sends: one --ident tuple per --pid."""
    argv = ["--sig", sig]
    for pid in (pids if pids is not None else sorted(ids, key=int)):
        entry = ids[str(pid)]
        argv += ["--pid", str(pid), "--ident", str(pid),
                 str(entry[0]), str(entry[1]), str(entry[2])]
    return argv


def write_kill_state(ids):
    with_state_tmp()
    path = killmod.state_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        json.dump({"version": 1, "ts": time.time(), "ids": ids}, fh)
    return path


def run_main(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = killmod.main(argv)
    return rc, json.loads(buf.getvalue().strip().splitlines()[-1])


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  ok  %s" % name)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, extra))


# ----------------------------------------------------------------- fixtures
def make_proc(pid, comm="prog", state="S", uid=None, ppid=1, cpu_ticks=100,
              argv=None, cgroup="", threads=1, start=12345, depth=1):
    if uid is None:
        uid = os.getuid()
    return {
        "pid": pid, "comm": comm, "state": state, "uid": uid, "ppid": ppid,
        "pgrp": ppid, "session": ppid, "utime": cpu_ticks, "stime": 0,
        "startticks": start, "nice": 0, "threads": threads,
        "argv": argv if argv is not None else [comm], "cgroup": cgroup,
        "rss": 10 * 1024 * 1024, "cpu": 0.0, "depth": depth,
        "runaway": False, "blocked": False, "_streak": 0, "_blocked": 0,
    }


def with_state_tmp():
    tmp = tempfile.mkdtemp(prefix="killprocs-test-")
    os.environ["XDG_STATE_HOME"] = tmp
    return tmp


# ------------------------------------------------------------- app_key tests
def test_app_key():
    print("== app_key ==")
    # systemd unit fallback
    k = probemod.app_key("0::/user.slice/user-1000.slice/user@1000.service/app.slice/hermes-gateway.service")
    check("unit hermes gateway", k == "unit:hermes_gateway", repr(k))

    # hyprland app scope with launcher + escaped hyphen: launcher tail -> None
    k = probemod.app_key("0::/user.slice/app.slice/app-Hyprland-gtk\\x2dlaunch-2550f89f.scope")
    check("gtk-launch scope -> None (launcher only)", k is None, repr(k))

    # hyprland scope with a real app id
    k = probemod.app_key("0::/app.slice/app-com.nousresearch.hermes-3547524.scope")
    check("hermes app scope", k == "app:hermes", repr(k))

    # electron/chrome style scope (dot id)
    k = probemod.app_key("0::/app.slice/app-org.chromium.Chromium-1723155.scope")
    check("chromium scope -> Chromium", k == "app:Chromium", repr(k))

    # plain session scope (not app/unit) -> None
    k = probemod.app_key("0::/user.slice/user-1000.slice/user@1000.service/init.scope")
    check("init.scope -> None", k is None, repr(k))


def test_names():
    print("== names ==")
    check("clean_app_name desktop",
          probemod.clean_app_name("org.gnome.Nautilus.desktop") == "Nautilus")
    check("clean_unit_name service",
          probemod.clean_unit_name("hermes-gateway.service") == "hermes gateway")
    check("instance hash stripped",
          probemod.clean_unit_name("hermes-worker-proc-891226b80642") == "hermes worker proc")
    check("clean_app_name @ instance",
          probemod.clean_app_name("wayland-wm@hyprland.desktop") == "hyprland")
    check("clamp removes control chars",
          probemod.clamp_text("a\x00\x1b[31mb\nc", 100) == "a[31mbc")
    check("clamp caps length", len(probemod.clamp_text("x" * 500, 50)) <= 50)


def test_parse_stat():
    print("== parse_stat ==")
    line = "123 (comm with (parens)) S 100 101 102 0 -1 0 5 0 0 0 10 20 0 0 20 7 1 0 99 0"
    comm, f = probemod.parse_stat(line)
    check("comm keeps parens", comm == "comm with (parens)", repr(comm))
    check("state field", f[0] == "S")
    check("ppid field", f[1] == "100")
    check("utime f11", f[11] == "10")
    check("stime f12", f[12] == "20")
    check("threads f17", f[17] == "1")
    check("startticks f19", f[19] == "99")
    check("garbage rejected", probemod.parse_stat("not a stat line") is None)
    check("short tail rejected", probemod.parse_stat("1 (x) S 1 2") is None)


# ----------------------------------------------------------- snapshot tests
def run_snapshot(monkey_procs, interval=2.0, runaway=5, advance=None):
    """Snapshot with patched readers. monkey_procs: list of proc dicts."""
    by_pid = {p["pid"]: p for p in monkey_procs}

    def fake_stat_pid(pid):
        p = by_pid.get(pid)
        if not p:
            return None
        return {"pid": pid, "ppid": p["ppid"], "pgrp": p["pgrp"], "session": p["session"],
                "utime": p["utime"], "stime": p["stime"], "startticks": p["startticks"],
                "nice": 0, "threads": p["threads"], "state": p["state"], "comm": p["comm"]}

    def fake_status(pid):
        p = by_pid.get(pid, {})
        return p.get("comm"), p.get("uid", 1000), 10240

    def fake_cmdline(pid):
        return by_pid.get(pid, {}).get("argv") or []

    def fake_cgroup(pid):
        return by_pid.get(pid, {}).get("cgroup", "")

    orig = (probemod.read_stat_pid, probemod.read_status,
            probemod.read_cmdline, probemod.read_cgroup,
            probemod.read_uptime, probemod.read_totals)
    clock = getattr(run_snapshot, "_clock", [1700000000.0])
    clock[0] += advance if advance is not None else interval
    run_snapshot._clock = clock
    orig_time = probemod.time.time
    probemod.time.time = lambda: clock[0]
    orig_listdir = probemod.os.listdir
    probemod.os.listdir = lambda _p: [str(p["pid"]) for p in monkey_procs]
    probemod.read_stat_pid = fake_stat_pid
    probemod.read_status = fake_status
    probemod.read_cmdline = fake_cmdline
    probemod.read_cgroup = fake_cgroup
    probemod.read_uptime = lambda: 100000.0
    probemod.read_totals = lambda: (100000, 50000, 16 * 1024 ** 3, 8 * 1024 ** 3, 0.5)
    try:
        return probemod.snapshot(interval, runaway)
    finally:
        (probemod.read_stat_pid, probemod.read_status,
         probemod.read_cmdline, probemod.read_cgroup,
         probemod.read_uptime, probemod.read_totals) = orig
        probemod.os.listdir = orig_listdir
        probemod.time.time = orig_time


def test_snapshot_grouping():
    print("== snapshot: grouping ==")
    with_state_tmp()
    CG = "0::/user.slice/app.slice/app-org.firefox-4242.scope"
    procs = [
        make_proc(10, "firefox", cgroup=CG, argv=["/usr/lib/firefox/firefox"], depth=1),
        make_proc(11, "firefox", cgroup=CG, argv=["/usr/lib/firefox/firefox", "-contentproc"],
                  ppid=10, depth=2),
        make_proc(12, "sleep", cgroup="0::/user.slice/xfce4/terminal.scope",
                  argv=["sleep", "300"], ppid=1, depth=1),
    ]
    d = run_snapshot(procs)
    check("no error", not d.get("error"), d.get("error"))
    labels = {g["label"]: g for g in d["groups"]}
    check("firefox grouped as one", "Firefox" in labels, list(labels))
    ff = labels.get("Firefox")
    if ff:
        check("firefox nproc=2", ff["nproc"] == 2, ff["nproc"])
        check("firefox pids", sorted(ff["pids"]) == [10, 11], ff["pids"])
        check("firefox sev ok", ff["severity"] == "ok", ff["severity"])
    check("cgroup label present", "terminal" in labels, list(labels))
    check("totals present", d["totals"]["procs"] == 3, d["totals"])


def test_snapshot_identity_binding():
    print("== snapshot: group identities bind every displayed pid ==")
    with_state_tmp()
    CG = "0::/user.slice/app.slice/app-org.many-1.scope"
    procs = [make_proc(500 + i, "many", cgroup=CG, argv=["many"],
                       depth=1, start=1000 + i) for i in range(14)]
    d = run_snapshot(procs)
    g = d["groups"][0]
    ids = g.get("identities", {})
    check("identity map covers all group pids", len(ids) == 14, len(ids))
    check("first row identity bound", ids.get("500") == ["many", 1000, os.getuid()],
          ids.get("500"))
    check("row past the 12-row cap is bound",
          ids.get("513") == ["many", 1013, os.getuid()], ids.get("513"))


def test_snapshot_cpu_and_runaway():
    print("== snapshot: cpu delta + runaway ==")
    with_state_tmp()
    CG = "0::/app.slice/app-org.foo.App-1.scope"
    procs = [make_proc(20, "app", cgroup=CG, argv=["/usr/bin/app"], cpu_ticks=1000)]
    run_snapshot(procs)                      # sample 1: baseline
    # 5 samples of +200 ticks over 2 s => 100% of a core each sample
    d = None
    for i in range(5):
        procs[0]["utime"] += 200
        d = run_snapshot(procs)
    g = d["groups"][0]
    p = g["procs"][0]
    check("cpu about 100", 90 <= p["cpu"] <= 110, p["cpu"])
    check("runaway flagged", p["runaway"] is True, p)
    check("group critical", g["severity"] == "critical", g["severity"])
    check("issues has runaway", "runaway" in g["issues"], g["issues"])
    check("issues.total counted", d["issues"]["runaway"] == 1 and d["issues"]["total"] == 1, d["issues"])


def test_snapshot_zombie_and_kernel():
    print("== snapshot: zombies + kernel threads ==")
    with_state_tmp()
    procs = [
        make_proc(30, "defunct", state="Z", argv=["defunct"]),
        make_proc(31, "kworker", argv=[], uid=0),          # kernel thread: no cmdline
        make_proc(32, "ok", argv=["ok"]),
    ]
    d = run_snapshot(procs)
    labels = [g["label"] for g in d["groups"]]
    check("zombie issue counted", d["issues"]["zombie"] == 1, d["issues"])
    zg = [g for g in d["groups"] if "zombie" in g["issues"]]
    check("zombie group flagged", len(zg) == 1, labels)
    check("zombie is info: severity ok", bool(zg) and zg[0]["severity"] == "ok",
          zg[0]["severity"] if zg else "missing")
    check("zombie never counts as trouble", d["issues"]["total"] == 0, d["issues"])
    check("kernel thread skipped", d["totals"]["procs"] == 2, d["totals"])
    check("no kworker label", not any("kworker" in l for l in labels), labels)


def test_snapshot_swarm_only_apps():
    print("== snapshot: swarm only for app groups ==")
    with_state_tmp()
    procs = [make_proc(100 + i, "many", cgroup="0::/app.slice/app-org.big-1.scope",
                       argv=["many"], depth=1) for i in range(45)]
    d = run_snapshot(procs)
    g = d["groups"][0]
    check("app swarm flagged", "swarm" in g["issues"], g["issues"])
    check("app swarm critical", g["severity"] == "critical", g["severity"])

    procs = [make_proc(300 + i, "unit", cgroup="0::/user.slice/session-9.scope",
                       argv=["unit"]) for i in range(45)]
    d = run_snapshot(procs)
    g = d["groups"][0]
    check("unit swarm NOT flagged", "swarm" not in g["issues"], g["issues"])


def test_snapshot_caps():
    print("== snapshot: output caps ==")
    with_state_tmp()
    procs = []
    for i in range(70):
        procs.append(make_proc(500 + i, "app%d" % i,
                               cgroup="0::/app.slice/app-org.app%d-1.scope" % i,
                               argv=["app%d" % i]))
    d = run_snapshot(procs)
    check("groups capped at 60", len(d["groups"]) == 60, len(d["groups"]))


# ---------------------------------------------------------------- kill tests
def test_check_pid():
    print("== kill: check_pid ==")
    snap = {"55": ["sleep", 1111, 1000]}
    uid = 1000
    orig_live = killmod.live_identity
    killmod.live_identity = lambda pid: ("sleep", 1111, 1000, "S")
    try:
        ident_ok, reason = killmod.check_pid(55, snap, uid)
        check("happy path", ident_ok is not None and reason is None, reason)
    finally:
        killmod.live_identity = orig_live
    _, r = killmod.check_pid(1, snap, uid)
    check("reserved", r == "reserved", r)
    _, r = killmod.check_pid(400000000, snap, uid)
    check("out-of-range", r == "out-of-range", r)
    _, r = killmod.check_pid(56, snap, uid)
    check("not-in-snapshot", r == "not-in-snapshot", r)

    orig = killmod.live_identity
    killmod.live_identity = lambda pid: None
    try:  # noqa: SIM105
        _, r = killmod.check_pid(55, snap, uid)
        check("gone", r == "gone", r)
        # recycled: same pid, different start time
        killmod.live_identity = lambda pid: ("sleep", 2222, 1000, "S")
        _, r = killmod.check_pid(55, snap, uid)
        check("recycled-pid (starttime)", r == "recycled-pid", r)
        # same start, different comm
        killmod.live_identity = lambda pid: ("other", 1111, 1000, "S")
        _, r = killmod.check_pid(55, snap, uid)
        check("recycled-pid (comm)", r == "recycled-pid", r)
        # other user's process: snapshot and live agree, caller differs
        other = 0 if os.getuid() != 0 else 1000
        snap_other = {"55": ["sleep", 1111, other]}
        killmod.live_identity = lambda pid: ("sleep", 1111, other, "S")
        _, r = killmod.check_pid(55, snap_other, os.getuid())
        check("not-yours", r == "not-yours", r)
        # zombie
        killmod.live_identity = lambda pid: ("sleep", 1111, 1000, "Z")
        _, r = killmod.check_pid(55, snap, uid)
        check("zombie refused", r == "zombie", r)
    finally:
        killmod.live_identity = orig


def test_open_process_handle():
    print("== kill: handle binds identity through two pinned reads ==")
    me = os.getuid()
    snap = {"55": ["p", 1111, me]}
    ident = ("p", 1111, me, "S")
    reads = [ident, ident]
    with swapped(killmod.os, "open", lambda path, *a: -3000), \
            swapped(killmod.os, "pidfd_open", lambda pid: -4000), \
            swapped(killmod, "live_identity_fd", lambda dfd: reads.pop(0)):
        h, reason = killmod.open_process_handle(55, snap, me)
    check("handle carries pidfd and dirfd",
          h is not None and h.pidfd == -4000 and h.dfd == -3000, reason)
    check("both identity reads consumed", reads == [], reads)
    if h:
        h.close()

    reads = [ident, ("p", 2222, me, "S")]
    with swapped(killmod.os, "open", lambda path, *a: -3000), \
            swapped(killmod.os, "pidfd_open", lambda pid: -4000), \
            swapped(killmod, "live_identity_fd", lambda dfd: reads.pop(0)):
        h2, reason2 = killmod.open_process_handle(55, snap, me)
    check("changed identity before pinning refused",
          h2 is None and reason2 == "recycled-pid", reason2)

    # Both reads normalise to the snapshot comm, but the raw identity drifted.
    reads = [ident, (" p ", 1111, me, "S")]
    with swapped(killmod.os, "open", lambda path, *a: -3000), \
            swapped(killmod.os, "pidfd_open", lambda pid: -4000), \
            swapped(killmod, "live_identity_fd", lambda dfd: reads.pop(0)):
        h3, reason3 = killmod.open_process_handle(55, snap, me)
    check("raw identity drift on second read refused",
          h3 is None and reason3 == "changed", reason3)

    pinned_opens = []

    def counted_pidfd(pid):
        pinned_opens.append(pid)
        return -4000

    with swapped(killmod.os, "open", lambda path, *a: -3000), \
            swapped(killmod.os, "pidfd_open", counted_pidfd), \
            swapped(killmod, "live_identity_fd", lambda dfd: None):
        h4, reason4 = killmod.open_process_handle(55, snap, me)
    check("failed first pinned read refuses before pidfd",
          h4 is None and reason4 == "gone" and pinned_opens == [], (reason4, pinned_opens))

    def no_pidfd(pid):
        raise OSError(errno.ENOSYS, "no pidfd")

    with swapped(killmod.os, "open", lambda path, *a: -3000), \
            swapped(killmod.os, "pidfd_open", no_pidfd), \
            swapped(killmod, "live_identity_fd", lambda dfd: ident):
        h5, reason5 = killmod.open_process_handle(55, snap, me)
    check("pidfd syscall failure refuses closed",
          h5 is None and reason5 == "pidfd-unavailable", reason5)

    class NoPidfdOS:
        O_RDONLY = os.O_RDONLY
        O_DIRECTORY = os.O_DIRECTORY
        O_CLOEXEC = os.O_CLOEXEC
        open = staticmethod(lambda path, *a: -3000)
        close = staticmethod(lambda fd: None)

    with swapped(killmod, "os", NoPidfdOS), \
            swapped(killmod, "live_identity_fd", lambda dfd: ident):
        h6, reason6 = killmod.open_process_handle(55, snap, me)
    check("missing os.pidfd_open refuses closed",
          h6 is None and reason6 == "pidfd-unavailable", reason6)


def test_send_and_main():
    print("== kill: main signals through the pidfd ==")
    me = os.getuid()
    write_kill_state({"55": ["p", 1111, me]})
    spy = SignalSpy()
    handles, fds = [], []

    def open_h(pid, snapshot, uid):
        h, reason = fake_open_handle(pid, snapshot, uid)
        if h:
            handles.append(h)
            fds.append(h.pidfd)
        return h, reason

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", open_h), \
            swapped(killmod, "live_identity_fd", lambda dfd: None), \
            swapped(killmod.time, "sleep", lambda t: None):
        rc, out = run_main(ident_argv({"55": ["p", 1111, me]}))
        check("main rc 0", rc == 0, rc)
        check("payload ok", out.get("ok") is True, out)
        check("term accepted", out.get("term") == [55], out)
        check("grace reported", out.get("grace") == killmod.GRACE_S, out.get("grace"))
        _, refused_out = run_main(["--sig", "kill", "--pid", "999"])
        check("refusal reported",
              refused_out.get("refused", {}).get("999") == "identity-unbound", refused_out)
        _, bad_out = run_main(["--sig", "HUG", "--pid", "55"])
        check("unknown signal rejected", bad_out.get("error") == "unknown-signal", bad_out)

    check("TERM went to the pinned pidfd",
          spy.calls == [(fds[0], killmod.signal.SIGTERM)], spy.calls)
    check("no numeric PID reached the signal API", not hasattr(killmod, "subprocess"),
          hasattr(killmod, "subprocess"))
    check("handles closed", all(h.pidfd is None and h.dfd is None for h in handles), handles)


def test_still_running_zombie():
    print("== kill: zombie is not a survivor (main-level) ==")
    me = os.getuid()
    write_kill_state({"77": ["p", 1, me]})
    spy = SignalSpy()
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd", lambda dfd: ("p", 1, me, "Z")), \
            swapped(killmod.time, "sleep", lambda t: None):
        _, out = run_main(ident_argv({"77": ["p", 1, me]}))
    check("zombie not force-killed", out.get("killed") == [], out)
    check("counted as term", out.get("term") == [77], out)
    check("only TERM sent", len(spy.calls) == 1, spy.calls)
    check("zombie not misreported as recycled", out.get("refused") == {}, out)


def test_bound_identity_beats_state():
    print("== kill: the confirmation's identity beats a refreshed snapshot ==")
    me = os.getuid()
    write_kill_state({"55": ["new", 999, me]})
    spy = SignalSpy()
    phase = {"grace": False}

    def pinned(dfd):
        return None if phase["grace"] else ("old", 1111, me, "S")

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd", pinned), \
            swapped(killmod, "live_identity", lambda pid: None), \
            swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
        _, out = run_main(["--sig", "term", "--pid", "55",
                           "--ident", "55", "old", "1111", str(me)])
    check("bound identity accepted", out.get("term") == [55], out)
    check("no refusal", out.get("refused") == {}, out)
    check("TERM went to the pinned pidfd",
          spy.calls == [(-1055, killmod.signal.SIGTERM)], spy.calls)


def test_unbound_pid_refused():
    print("== kill: a PID without a bound identity is refused ==")
    me = os.getuid()
    write_kill_state({"55": ["p", 1111, me]})
    spy = SignalSpy()
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle):
        _, out = run_main(["--sig", "term", "--pid", "55"])
    check("unbound pid refused", out.get("refused", {}).get("55") == "identity-unbound", out)
    check("no signal without identity", spy.calls == [], spy.calls)


def test_bad_identity_refused():
    print("== kill: malformed or truncated identities are refused ==")
    me = os.getuid()
    write_kill_state({"55": ["p", 1111, me]})
    spy = SignalSpy()
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle):
        _, out = run_main(["--sig", "term", "--pid", "55",
                           "--ident", "55", "p", "abc", str(me)])
        _, short = run_main(["--sig", "term", "--pid", "55",
                             "--ident", "55", "p"])
    check("non-numeric start ticks refused",
          out.get("refused", {}).get("55") == "bad-identity", out)
    check("truncated tuple refused without crashing",
          short.get("refused", {}).get("55") == "bad-identity", short)
    check("no signal for malformed identities", spy.calls == [], spy.calls)


def test_comm_with_spaces_bound():
    print("== kill: a bound comm with spaces still matches ==")
    me = os.getuid()
    write_kill_state({"55": ["other", 1111, me]})
    spy = SignalSpy()
    phase = {"grace": False}

    def pinned(dfd):
        return None if phase["grace"] else ("my app", 1111, me, "S")

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd", pinned), \
            swapped(killmod, "live_identity", lambda pid: None), \
            swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
        _, out = run_main(["--sig", "term", "--pid", "55",
                           "--ident", "55", "my app", "1111", str(me)])
    check("comm with spaces accepted", out.get("term") == [55], out)
    check("one signal through the pidfd",
          spy.calls == [(-1055, killmod.signal.SIGTERM)], spy.calls)


def test_mixed_binding_refuses_whole_batch():
    print("== kill: one unbound PID refuses the whole batch ==")
    me = os.getuid()
    write_kill_state({"55": ["p", 1111, me], "56": ["q", 2222, me]})
    spy = SignalSpy()
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle):
        _, out = run_main(["--sig", "term",
                           "--pid", "55", "--ident", "55", "p", "1111", str(me),
                           "--pid", "56", "--ident", "56", "q", "abc", str(me)])
    check("unbound pid named", out.get("refused", {}).get("56") == "bad-identity", out)
    check("bound neighbour not signalled", out.get("term") == [], out)
    check("no partial kill", spy.calls == [], spy.calls)


def test_missing_binding_refuses_whole_batch():
    print("== kill: a missing ident refuses the whole batch ==")
    me = os.getuid()
    write_kill_state({"55": ["p", 1111, me], "56": ["q", 2222, me]})
    spy = SignalSpy()
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle):
        _, out = run_main(["--sig", "term",
                           "--pid", "55", "--ident", "55", "p", "1111", str(me),
                           "--pid", "56"])
    check("missing binding named", out.get("refused", {}).get("56") == "identity-unbound", out)
    check("bound neighbour not signalled", out.get("term") == [], out)
    check("no partial kill", spy.calls == [], spy.calls)


def test_comm_cannot_inject_options():
    print("== kill: an ident value cannot change sig or add pids ==")
    me = os.getuid()
    spy = SignalSpy()
    phase = {"grace": False}
    for evil in ("--sig=kill --pid=56", "--ident", "-i"):
        write_kill_state({"55": [evil, 1111, me]})
        spy.calls = []
        phase["grace"] = False

        def pinned(dfd, name=evil):
            return None if phase["grace"] else (name, 1111, me, "S")

        with swapped(killmod.signal, "pidfd_send_signal", spy), \
                swapped(killmod, "open_process_handle", fake_open_handle), \
                swapped(killmod, "live_identity_fd", pinned), \
                swapped(killmod, "live_identity", lambda pid: None), \
                swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
            _, out = run_main(["--sig", "term", "--pid", "55",
                               "--ident", "55", evil, "1111", str(me)])
        check("confirmation signal unchanged with comm %r" % evil,
              out.get("sig") == "term", out)
        check("no injected pid with comm %r" % evil,
              sorted(out.get("term", [])) == [55], out)
        check("TERM only with comm %r" % evil,
              spy.calls == [(-1055, killmod.signal.SIGTERM)], spy.calls)


# ------------------------------------------------- audit regression tests
def test_cpu_uses_measured_span():
    print("== snapshot: cpu uses the MEASURED span, not the configured interval ==")
    with_state_tmp()
    CG = "0::/app.slice/app-org.span-1.scope"
    procs = [make_proc(40, "app", cgroup=CG, argv=["/usr/bin/app"], cpu_ticks=0)]
    run_snapshot(procs, interval=2.0)                      # baseline at T
    # ONE tick 10 s later with +500 ticks: true CPU = 500/(10*USER_HZ)*100.
    # The old divisor used the configured interval (2 s) and inflated 5x.
    procs[0]["utime"] += 500
    d = run_snapshot(procs, interval=2.0, advance=10.0)
    p = d["groups"][0]["procs"][0]
    expected = 500 * 100.0 / (10.0 * probemod.USER_HZ)
    check("cpu reflects the real 10 s span", abs(p["cpu"] - expected) <= 2.0,
          "cpu=%s expected~%s" % (p["cpu"], expected))
    check("not the interval-inflated value", p["cpu"] < 100, p["cpu"])


def test_load_state_hardening():
    print("== load_state: NaN / future / stale / deep-nesting ==")
    with_state_tmp()
    me = os.getuid()
    os.makedirs(os.path.dirname(killmod.state_file()), exist_ok=True)

    def write_state(data=None, raw=None):
        with open(killmod.state_file(), "w") as fh:
            fh.write(raw if raw is not None else json.dumps(data))

    write_state({"version": 1, "ts": float("nan"), "ids": {"1": ["a", 1, me]}})
    check("probe refuses NaN ts", probemod.load_state(probemod.state_file()) == {})
    check("kill refuses NaN ts", killmod.load_state(killmod.state_file()) is None)
    write_state({"version": 1, "ts": time.time() + 10 ** 6, "ids": {}})
    check("probe refuses future ts", probemod.load_state(probemod.state_file()) == {})
    check("kill refuses future ts", killmod.load_state(killmod.state_file()) is None)
    write_state({"version": 1, "ts": time.time() - 400, "ids": {}})
    check("probe refuses stale ts", probemod.load_state(probemod.state_file()) == {})
    write_state({"version": 1, "ts": time.time() - 30, "ids": {}})
    check("probe accepts fresh ts", probemod.load_state(probemod.state_file()) != {})
    write_state(raw="[" * 200000 + "]" * 200000)
    check("kill survives deep-nesting", killmod.load_state(killmod.state_file()) is None)
    check("probe survives deep-nesting", probemod.load_state(probemod.state_file()) == {})


def test_check_pid_audit_edges():
    print("== kill: fail-closed shapes + clamped comm comparison ==")
    uid = 1000
    orig = killmod.live_identity
    killmod.live_identity = lambda pid: ("a  b", 1111, uid, "S")
    try:
        _, r = killmod.check_pid(55, {"55": 0}, uid)
        check("scalar entry refused", r == "bad-snapshot-entry", r)
        _, r = killmod.check_pid(55, {"55": ["only"]}, uid)
        check("short list refused", r == "bad-snapshot-entry", r)
        _, r = killmod.check_pid(55, {"55": ["x", 1]}, uid)
        check("two-element list still compared", r == "recycled-pid", r)
        ident, r = killmod.check_pid(55, {"55": ["a b", 1111, uid]}, uid)
        check("whitespace comm matches after normalisation", ident is not None, r)
        _, r = killmod.check_pid(55, {"55": ["a b", 1111, "abc"]}, uid)
        check("non-numeric snapshot uid is a bad entry", r == "bad-snapshot-entry", r)
    finally:
        killmod.live_identity = orig


def test_hard_kill_revalidates():
    print("== kill: the SIGKILL step re-validates identity ==")
    me = os.getuid()
    write_kill_state({"88": ["app", 5, me]})
    spy = SignalSpy()
    phase = {"grace": False}

    def pinned_identity(dfd):
        return ("app", 5, me, "S") if not phase["grace"] else ("app", 99, me, "S")

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd", pinned_identity), \
            swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
        _, out = run_main(ident_argv({"88": ["app", 5, me]}))
    check("recycled survivor refused at hard step",
          out.get("refused", {}).get("88") == "recycled-pid", out)
    check("no SIGKILL sent to the impostor", len(spy.calls) == 1, spy.calls)
    check("not listed as killed", out.get("killed") == [], out)


def test_pid_takeover_after_handle():
    print("== kill: a numeric-PID takeover cannot redirect the signal ==")
    me = os.getuid()
    write_kill_state({"66": ["victim", 7, me]})
    spy = SignalSpy()
    handles, fds = [], []

    def open_h(pid, snapshot, uid):
        h, reason = fake_open_handle(pid, snapshot, uid)
        if h:
            handles.append(h)
            fds.append(h.pidfd)
        return h, reason

    phase = {"grace": False}

    def pinned_identity(dfd):
        return ("victim", 7, me, "S") if not phase["grace"] else ("impostor", 99, me, "S")

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", open_h), \
            swapped(killmod, "live_identity_fd", pinned_identity), \
            swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
        _, out = run_main(ident_argv({"66": ["victim", 7, me]}))
    check("signal stayed on the original pidfd",
          spy.calls == [(fds[0], killmod.signal.SIGTERM)], spy.calls)
    check("takeover refused, not signalled",
          out.get("refused", {}).get("66") == "recycled-pid", out)
    check("no hard signal after takeover", out.get("killed") == [], out)
    check("handles closed", all(h.pidfd is None and h.dfd is None for h in handles), handles)


def test_survivor_gets_sigkill():
    print("== kill: a live survivor gets the hard signal ==")
    me = os.getuid()
    write_kill_state({"99": ["p", 5, me]})
    spy = SignalSpy()
    handles, fds = [], []

    def open_h(pid, snapshot, uid):
        h, reason = fake_open_handle(pid, snapshot, uid)
        if h:
            handles.append(h)
            fds.append(h.pidfd)
        return h, reason

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", open_h), \
            swapped(killmod, "live_identity_fd", lambda dfd: ("p", 5, me, "S")), \
            swapped(killmod.time, "sleep", lambda t: None):
        _, out = run_main(ident_argv({"99": ["p", 5, me]}))
    check("TERM then KILL on the same pidfd",
          spy.calls == [(fds[0], killmod.signal.SIGTERM),
                        (fds[0], killmod.signal.SIGKILL)], spy.calls)
    check("survivor reported as killed", out.get("killed") == [99], out)
    check("term list empty after force kill", out.get("term") == [], out)
    check("no refusals", out.get("refused") == {}, out)


def test_reaped_then_reused_is_reported():
    print("== kill: a reaped process whose PID was reused is reported ==")
    me = os.getuid()
    write_kill_state({"66": ["victim", 7, me]})
    spy = SignalSpy()
    phase = {"grace": False}

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd",
                    lambda dfd: ("victim", 7, me, "S") if not phase["grace"] else None), \
            swapped(killmod, "live_identity",
                    lambda pid: None if not phase["grace"] else ("impostor", 99, me, "S")), \
            swapped(killmod.time, "sleep", lambda t: phase.update(grace=True)):
        _, out = run_main(ident_argv({"66": ["victim", 7, me]}))
    check("reuse reported after grace",
          out.get("refused", {}).get("66") == "recycled-pid", out)
    check("no hard signal after reuse", out.get("killed") == [], out)
    check("only TERM sent", len(spy.calls) == 1, spy.calls)


def test_force_kill_single_signal():
    print("== kill: --sig kill is one signal, no grace ==")
    me = os.getuid()
    write_kill_state({"77": ["p", 5, me]})
    spy = SignalSpy()
    handles, fds = [], []

    def open_h(pid, snapshot, uid):
        h, reason = fake_open_handle(pid, snapshot, uid)
        if h:
            handles.append(h)
            fds.append(h.pidfd)
        return h, reason

    def no_sleep(t):
        raise AssertionError("grace must be skipped for --sig kill")

    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", open_h), \
            swapped(killmod.time, "sleep", no_sleep):
        _, out = run_main(ident_argv({"77": ["p", 5, me]}, sig="kill"))
    check("one SIGKILL on the pidfd",
          spy.calls == [(fds[0], killmod.signal.SIGKILL)], spy.calls)
    check("force-kill reported as term", out.get("term") == [77] and out.get("killed") == [], out)
    check("no grace or hard field", out.get("grace") == 0 and out.get("hard") is None, out)
    check("handles closed", all(h.pidfd is None and h.dfd is None for h in handles), handles)


def test_over_cap_pids_reported():
    print("== kill: pids past MAX_PIDS are reported, not silently dropped ==")
    me = os.getuid()
    n = killmod.MAX_PIDS + 2
    ids = {str(1000 + i): ["p", i, me] for i in range(n)}
    write_kill_state(ids)
    spy = SignalSpy()
    argv = ident_argv(ids, pids=[1000 + i for i in range(n)])
    with swapped(killmod.signal, "pidfd_send_signal", spy), \
            swapped(killmod, "open_process_handle", fake_open_handle), \
            swapped(killmod, "live_identity_fd", lambda dfd: None), \
            swapped(killmod.time, "sleep", lambda t: None):
        _, out = run_main(argv)
    over = [k for k, v in out.get("refused", {}).items() if v == "over-cap"]
    check("two pids reported over-cap", len(over) == 2, sorted(over))
    check("first MAX_PIDS still signalled", len(out.get("term", [])) == killmod.MAX_PIDS,
          len(out.get("term", [])))


def main():
    tests = [
        test_app_key, test_names, test_parse_stat,
        test_snapshot_grouping, test_snapshot_identity_binding,
        test_snapshot_cpu_and_runaway,
        test_snapshot_zombie_and_kernel, test_snapshot_swarm_only_apps,
        test_snapshot_caps, test_check_pid, test_open_process_handle,
        test_send_and_main, test_still_running_zombie,
        test_bound_identity_beats_state, test_unbound_pid_refused,
        test_bad_identity_refused, test_comm_with_spaces_bound,
        test_mixed_binding_refuses_whole_batch,
        test_missing_binding_refuses_whole_batch, test_comm_cannot_inject_options,
        test_pid_takeover_after_handle, test_survivor_gets_sigkill,
        test_reaped_then_reused_is_reported, test_force_kill_single_signal,
        test_cpu_uses_measured_span,
        test_load_state_hardening, test_check_pid_audit_edges,
        test_hard_kill_revalidates, test_over_cap_pids_reported,
    ]
    for t in tests:
        try:
            t()
        except Exception as e:
            global FAIL
            FAIL += 1
            print("FAIL  %s raised %r" % (t.__name__, e))
    print("\n%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
