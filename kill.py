#!/usr/bin/env python3
"""Process Pulse - signal a process, only after checking it is still the one.

Reads PIDs and their displayed identities from argv (never from a shell),
validates every one against the identity the panel showed when the user
confirmed (command name, start time, owner), and pins that exact process
with a pidfd before signalling it. A refreshed snapshot cannot rebind the
selection: a recycled PID is refused, so clicking Kill on "firefox" can
never hit whatever now owns that number.

Sequence: SIGTERM, two seconds of grace, then SIGKILL on whatever survived.
A pidfd cannot be retargeted: even if the numeric PID is reused later, the
signal still goes to (or fails safely for) the process that was verified.

Usage:
  kill.py --sig term --pid 1234 --ident 1234 firefox 1111 1000 ...
  kill.py --sig kill --pid 1234 --ident 1234 firefox 1111 1000
"""

import errno
import json
import math
import os
import signal
import sys
import time

STATE_VERSION = 1
STATE_MAX_AGE_S = 120.0
MAX_PIDS = 128
GRACE_S = 2.0

# The signal the user asked for, then the one used to finish the job.
SIGNALS = {"term": {"soft": "TERM", "hard": "KILL"},
           "kill": {"soft": "KILL", "hard": "KILL"}}


def state_file():
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return os.path.join(base, "omarchy-killprocs", "state.json")


def load_state(path):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8", "replace"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
        return None
    if not isinstance(data.get("ids"), dict):
        return None
    try:
        ts = float(data.get("ts", 0))
    except (TypeError, ValueError):
        return None
    # Bounded both ways: NaN/Inf fail isfinite, a future-dated ts fails
    # the lower bound instead of widening the acceptance window.
    if not math.isfinite(ts) or not (0.0 <= time.time() - ts <= STATE_MAX_AGE_S):
        return None
    return data


def parse_identity(text, status_text):
    """(comm, startticks, uid, state) from one /proc stat line."""
    left = text.find("(")
    right = text.rfind(")")
    if left < 0 or right < left:
        return None
    comm = text[left + 1:right]
    fields = text[right + 1:].split()
    if len(fields) < 20:
        return None
    uid = -1
    if status_text:
        for line in status_text.split("\n"):
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) < 2:
                    return None
                try:
                    uid = int(parts[1])
                except ValueError:
                    return None
                break
    try:
        return comm, int(fields[19]), uid, fields[0]
    except (ValueError, IndexError):
        return None


def read_text(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(4096).decode("utf-8", "replace")
    except OSError:
        return None


def live_identity(pid):
    """(comm, startticks, uid, state) straight from /proc right now.

    The stat line is read twice: comm/startticks and uid must come from one
    consistent view, or a pid recycled between the reads mixes identities.
    """
    text = read_text("/proc/%d/stat" % pid)
    if text is None:
        return None
    first = parse_identity(text, read_text("/proc/%d/status" % pid))
    if first is None:
        return None
    again = read_text("/proc/%d/stat" % pid)
    if again is None:
        return None
    second = parse_identity(again, None)
    if second is None or second[0] != first[0] or second[3] != first[3]:
        return None
    return first[0], second[1], first[2], first[3]


def live_identity_fd(dfd):
    """Identity of the process behind a pinned /proc directory descriptor.

    Going through /proc/self/fd keeps the read bound to the process that was
    present when the descriptor was opened, even if its numeric PID is later
    recycled.
    """
    text = read_text("/proc/self/fd/%d/stat" % dfd)
    if text is None:
        return None
    return parse_identity(text, read_text("/proc/self/fd/%d/status" % dfd))


def norm_comm(text):
    """Same normalisation probe.clamp_text applies to the snapshot's
    comm, so a comm carrying whitespace or control bytes still matches."""
    return " ".join("".join(ch for ch in text if ch.isprintable()).split())


def check_pid(pid, snapshot, my_uid, reader=None):
    """Refuse anything that is not the process the panel showed."""
    if pid <= 2:
        return None, "reserved"
    if pid > 4194304:
        return None, "out-of-range"
    # The snapshot is JSON, so its keys come back as strings.
    expected = snapshot.get(str(pid))
    if expected is None:
        return None, "not-in-snapshot"

    if reader is None:
        reader = live_identity
    now = reader(pid)
    if now is None:
        return None, "gone"
    comm, startticks, uid, state = now

    if not (isinstance(expected, list) and len(expected) >= 2):
        return None, "bad-snapshot-entry"
    exp_comm = str(expected[0])
    exp_start = expected[1]
    exp_uid = expected[2] if len(expected) > 2 else -1
    if norm_comm(comm) != exp_comm:
        return None, "recycled-pid"
    try:
        if int(exp_start) != startticks:
            return None, "recycled-pid"
        want_uid = int(exp_uid)
    except (TypeError, ValueError):
        return None, "bad-snapshot-entry"
    if want_uid != uid:
        return None, "recycled-pid"

    if uid != my_uid:
        return None, "not-yours"
    if state == "Z":
        return None, "zombie"
    return (comm, startticks, uid, state), None


def identity_map(argv):
    """Bindings sent by the panel: --ident <pid> <comm> <startticks> <uid>.

    The panel captures these from the snapshot the user actually saw. A short
    tuple or a non-numeric field is refused, never treated as a flag or a PID.
    """
    bound, errors = {}, {}
    i = 0
    while i < len(argv):
        if argv[i] in ("--ident", "-i"):
            values = argv[i + 1:i + 5]
            if len(values) != 4:
                key = str(values[0])[:16] if values else "?"
                errors[key] = "bad-identity"
                i += 1 + len(values)
                continue
            raw_pid, comm, raw_start, raw_uid = values
            try:
                pid = int(str(raw_pid).strip())
                start = int(str(raw_start).strip())
                uid = int(str(raw_uid).strip())
            except (TypeError, ValueError):
                errors[str(raw_pid)[:16]] = "bad-identity"
                i += 5
                continue
            bound[str(pid)] = [str(comm), start, uid]
            i += 5
            continue
        i += 1
    return bound, errors


class ProcessHandle:
    """An identity-bound process: a pidfd for delivery, a dirfd for checks."""

    __slots__ = ("pid", "pidfd", "dfd", "expected")

    def __init__(self, pid, pidfd, dfd, expected=None):
        self.pid = pid
        self.pidfd = pidfd
        self.dfd = dfd
        self.expected = expected

    def close(self):
        for name in ("pidfd", "dfd"):
            fd = getattr(self, name)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, None)


def open_process_handle(pid, snapshot, my_uid):
    """Verify, pin and re-verify; return a handle whose signals cannot retarget.

    The second identity read MUST go through the same dirfd after pidfd_open:
    if the PID had already been recycled when the pidfd was opened, the old
    dirfd names a dead process and the read fails or shows a different one.
    """
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return None, "pidfd-unavailable"
    try:
        dfd = os.open("/proc/%d" % pid, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return None, "gone"
    pidfd = None
    try:
        def pinned(_pid):
            return live_identity_fd(dfd)

        first, reason = check_pid(pid, snapshot, my_uid, reader=pinned)
        if first is None:
            return None, reason
        try:
            pidfd = os.pidfd_open(pid)
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EPERM, errno.EINVAL):
                return None, "pidfd-unavailable"
            return None, "gone"
        second, reason = check_pid(pid, snapshot, my_uid, reader=pinned)
        if second is None:
            return None, reason
        # Identity fields must stay identical; state is checked separately by
        # check_pid (a zombie is already refused, a harmless R -> S passes).
        if second[:3] != first[:3]:
            return None, "changed"
        handle = ProcessHandle(pid, pidfd, dfd, snapshot.get(str(pid)))
        pidfd, dfd = None, None  # ownership moved into the handle
        return handle, None
    finally:
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


def send(handle, name):
    """One signal to the pinned process, argv/kernel-handle only, no shell."""
    signum = getattr(signal, "SIG" + str(name), None)
    if signum is None:
        return False
    try:
        signal.pidfd_send_signal(handle.pidfd, signum)
    except OSError:
        return False
    return True


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    sig = "term"
    pids = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        # An --ident tuple is four opaque values. A process comm can itself
        # look like --sig=... or --pid=...; never re-scan those values.
        if arg in ("--ident", "-i"):
            i += 1 + min(4, len(argv) - i - 1)
            continue
        if arg in ("--sig", "-s") and i + 1 < len(argv):
            sig = argv[i + 1].lower()
            i += 2
            continue
        if arg in ("--pid", "-p") and i + 1 < len(argv):
            pids.append(argv[i + 1])
            i += 2
            continue
        if arg.startswith("--pid="):
            pids.append(arg.split("=", 1)[1])
            i += 1
            continue
        if arg.startswith("--sig="):
            sig = arg.split("=", 1)[1].lower()
            i += 1
            continue
        i += 1

    if sig not in SIGNALS:
        sys.stdout.write(json.dumps({"ok": False, "error": "unknown-signal"}) + "\n")
        return 2
    if not pids:
        sys.stdout.write(json.dumps({"ok": False, "error": "no-pids"}) + "\n")
        return 2

    # Probe-health gate only: it says nothing about how old the confirmation
    # is. The identity authority is the tuple bound in the panel at selection.
    if load_state(state_file()) is None:
        sys.stdout.write(json.dumps({"ok": False, "error": "no-snapshot"}) + "\n")
        return 1
    bound, ident_errors = identity_map(argv)
    soft, hard = SIGNALS[sig]["soft"], SIGNALS[sig]["hard"]
    grace = GRACE_S if hard != soft else 0
    my_uid = os.getuid()
    refused = dict(ident_errors)
    for raw in pids[MAX_PIDS:]:
        refused[str(raw)[:16]] = "over-cap"

    parsed = []
    for raw in pids[:MAX_PIDS]:
        try:
            pid = int(str(raw).strip())
        except ValueError:
            refused[str(raw)[:16]] = "not-a-pid"
            continue
        parsed.append(pid)
        if str(pid) not in bound and str(pid) not in ident_errors:
            refused[str(pid)] = "identity-unbound"

    # A mixed batch must not partially kill: the dialog promised all of them.
    if any(why in ("identity-unbound", "bad-identity")
           for why in refused.values()):
        payload = {"ok": True, "sig": sig, "soft": soft,
                   "hard": hard if hard != soft else None,
                   "term": [], "killed": [], "refused": refused,
                   "grace": grace}
        sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
        return 0

    accepted = []
    for pid in parsed:
        expected = bound[str(pid)]
        handle, reason = open_process_handle(pid, {str(pid): expected}, my_uid)
        if handle is None:
            refused[str(pid)] = reason
        else:
            accepted.append(handle)

    signaled = []
    for handle in accepted:
        if send(handle, soft):
            signaled.append(handle)
        else:
            refused[str(handle.pid)] = "signal-failed"
            handle.close()

    killed = []
    if hard != soft and signaled:
        time.sleep(GRACE_S)

        def survivor_of(handle):
            """Alive AND still the verified process: dead is dead, and a
            zombie is an unreaped corpse, never a survivor."""
            ident, why = check_pid(
                handle.pid,
                {str(handle.pid): handle.expected} if handle.expected else {},
                my_uid,
                reader=lambda _pid, h=handle: live_identity_fd(h.dfd))
            if ident is not None:
                return "alive"
            if why == "gone":
                # The pinned proc entry vanished, usually because the process
                # was reaped. Look at the numeric path ONLY to report a reuse;
                # no signal ever goes through it.
                return "changed" if live_identity(handle.pid) is not None else "dead"
            return "dead" if why == "zombie" else "changed"

        survivors, lost = [], {}
        for handle in signaled:
            verdict = survivor_of(handle)
            if verdict == "alive":
                survivors.append(handle)
            elif verdict == "changed":
                lost[str(handle.pid)] = "recycled-pid"
            if verdict != "alive":
                handle.close()
        refused.update(lost)
        survivor_pids = {handle.pid for handle in survivors}
        for handle in survivors:
            if send(handle, hard):
                killed.append(handle.pid)
            else:
                refused[str(handle.pid)] = "signal-failed"
            handle.close()
        term = sorted({handle.pid for handle in signaled} - survivor_pids)
    else:
        term = sorted(handle.pid for handle in signaled)
        for handle in signaled:
            handle.close()

    payload = {
        "ok": True, "sig": sig, "soft": soft, "hard": hard if hard != soft else None,
        "term": term, "killed": sorted(killed), "refused": refused,
        "grace": grace,
    }
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
