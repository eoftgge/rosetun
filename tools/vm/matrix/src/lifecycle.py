"""One owned Linux/KVM child, private QMP, and bounded confirmed termination.

QMP and QGA are UNIX sockets that QEMU listens on inside the private run
directory, so a later controller can connect to a live run again. One
controller at a time holds the run's control lock. There is no file cleanup,
guest readiness or qualification. Calls must be serialized by the caller.
Startup failures carry the VM handle so an unconfirmed child can still be
stopped without surrendering its lease.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from functools import wraps
import json
import math
import os
from pathlib import Path
import platform
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any, IO

from .qmp_adapter import Qmp
from .qga import Qga, QgaError, LINE_LIMIT, DIAGNOSTIC_LINE_LIMIT
from .diagnostics import StderrSink

from .images import WindowsImageDescriptor, image_chain, image_of, local_file
from .qemu import CommandResult, WindowsQemuConfig, _launch_plan, execute, qemu_config_of, OUTPUT_LIMIT
from .report import _unique_object, _invalid_constant
from .evidence import append_row
from .resources import resource_path, execution_resources, lock_run, unlock_run, RUN_LOCK
from . import run_state, windows_guest, windows_run


JOURNAL_LIMIT = 128
# Rows the teardown path may still need once ordinary operations have stopped.
# Every attempt consumes a sequence number, even when its write fails, so the
# count is of attempts. One `_close` writes intent, exit, qga, stderr,
# confirmed and completion (6) and one failure row on top (7). A
# KeyboardInterrupt adds the `close interrupted` row and a second `_close(True)`
# after a first one that got as far as 7: 7 + 1 + 7 = 15. A failed start adds
# `start intent` and `start error` around that, plus a failed `qmp-ready-paused`
# attempt: 3 more, 18 in all. Start runs on an empty journal, so those 3 rows
# only add margin. Further close retries by a caller are not covered; a
# refused retry ends quarantined, as before.
TEARDOWN_ROWS = 18
ORDINARY_ROWS = JOURNAL_LIMIT - TEARDOWN_ROWS
QMP_SOCKET = 'qmp.sock'
QGA_SOCKET = 'qga.sock'
# sun_path holds 108 bytes with the terminating zero.
SOCKET_PATH_LIMIT = 107
# One planned guest reset takes two rows of the ordinary journal: `guest-reset-observed` when the controller sees
# the RESET event and `boot-chain-extended` when the new boot ID is confirmed. A refused reset takes one. Every RESET
# merged into it (below) takes one more, `guest-reset-coalesced`: 2 + RESET_MERGE_LIMIT = 6 rows for a reboot at most.
RESET_ROWS = 2
# Linux tries several ways to reset a machine in a row (the ACPI reset register, port 0xCF9, the keyboard controller),
# tens of milliseconds apart, and QEMU reports each one as a RESET. A guest RESET that QEMU stamped within this long of
# the first of a reboot belongs to it: no guest gets through firmware, bootloader and kernel to a userspace whose agent
# answers in one second, while the attempts of one reboot are two orders of magnitude closer (67 ms was seen).
RESET_MERGE_US = 1_000_000
# How many RESETs one reboot may take in after its first: Linux has about five ways to reset, so a fifth merged one is
# no reboot but a guest that keeps resetting, and ends the run.
RESET_MERGE_LIMIT = 4
# How long the controller lets QMP read events that already arrived, and how many agent sessions one reset may try.
RESET_PUMP_SECONDS = 0.25
# A guest that was reset may need most of a minute to answer, and a job may reboot it again soon after (Linux L4 did
# so 27 seconds after the first reset), so a boot not taken before the next RESET is `guest-reboot-unobserved`. The
# tries are therefore close together: 10 seconds at most for each and 5 between them, 12 in all. That covers about
# the time the 8 tries 15 seconds apart did (180 seconds against 200).
RESET_ATTEMPTS = 12
RESET_RETRY_SECONDS = 5
# What a refusal of a boot is called; each ends the run, so none of them is retried.
BOOT_REFUSALS = ('unplanned-guest-reset', 'host-reset-outside-reset', 'guest-reset-before-first-boot',
                 'boot-id-changed-without-reset', 'guest-reset-boot-id-unchanged', 'boot-id-repeated',
                 'guest-reboot-unobserved')


class LifecycleError(ValueError):
    """`cause` is what ended an exchange of the agent (`qga.cause_of`): a code of the fixed alphabet, or None."""

    def __init__(self, reason: str, vm: Vm | None = None, cause: str | None = None) -> None:
        super().__init__(reason)
        self.vm = vm
        self.cause = cause


class _BootRefused(Exception):
    """A boot ID the controller must not take; the observation row says why."""


def _limit(value: Any) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 60:
        raise LifecycleError('invalid-lifecycle-timeout')
    return value


def _json(data: bytes) -> Any:
    try:
        return json.loads(data.decode('utf-8'), object_pairs_hook=_unique_object,
                          parse_constant=_invalid_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise LifecycleError('invalid-qmp-json') from None


def _host() -> None:
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        raise LifecycleError('execution-requires-linux-x86-64-kvm')
    # Opening KVM is an availability gate, not hardware or image qualification.
    fd = os.open('/dev/kvm', os.O_RDWR | os.O_CLOEXEC)
    os.close(fd)


def _identity(process: Any, executable: str, identifier: str = 'qemu') -> dict[str, Any]:
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    text = Path(f'/proc/{process.pid}/stat').read_text()
    start = text[text.rfind(')') + 2:].split()[19]
    actual = os.readlink(f'/proc/{process.pid}/exe')
    if actual != os.path.realpath(executable) or process.poll() is not None:
        raise LifecycleError('child-identity-unavailable')
    return {'id': identifier, 'kind': 'process', 'pid': process.pid, 'platform': 'posix',
            'boot_id': boot, 'start_id': start, 'executable': executable}


def _private_directory(directory: Path) -> None:
    """The run directory must be the controller user's alone: the sockets inside carry no other check."""
    if os.name != 'posix':
        return
    info = os.lstat(directory)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise LifecycleError('run-directory-not-private')


def socket_path(run_directory: str | Path, name: str) -> Path:
    path = resource_path(run_directory, name)
    if len(os.fsencode(str(path))) > SOCKET_PATH_LIMIT or ',' in str(path):
        raise LifecycleError('control-socket-path-unusable')
    return path


def _own_socket(path: Path) -> None:
    info = os.lstat(path)
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise LifecycleError('control-socket-not-private')


def _open_control(path: Path, timeout: int | float, alive: Callable[[], bool], *,
                  sleep: Callable[[float], Any] = time.sleep,
                  clock: Callable[[], float] = time.monotonic) -> socket.socket:
    """Connect to one of QEMU's listening control sockets within `timeout` seconds.

    QEMU binds the socket while it starts, so a missing or refusing socket is
    retried while `alive()` holds. The socket is checked without following links.
    """
    deadline = clock() + _limit(timeout)
    while True:
        stream = None
        try:
            _own_socket(path)
            stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stream.settimeout(max(.05, min(1, deadline - clock())))
            stream.connect(str(path))
            stream.settimeout(None)
            return stream
        except (FileNotFoundError, ConnectionRefusedError, socket.timeout):
            if stream is not None:
                stream.close()
            if not alive() or clock() >= deadline:
                raise LifecycleError('control-socket-unavailable') from None
            sleep(.05)
        except BaseException:
            if stream is not None:
                stream.close()
            raise


class ForeignProcess:
    """The QEMU of a run whose controller is gone, reached through a pidfd.

    The process is recorded by pid, host boot and start time; it is accepted
    only if all three still match, checked again after the pidfd is open, so a
    reused pid is refused and a signal can never reach another process. Its
    exit status belongs to its real parent: `returncode` stays None and
    `poll()` answers EXITED once the pidfd reports the exit.
    """

    EXITED = 'exit-status-unobservable'

    def __init__(self, resource: dict[str, Any]) -> None:
        from .resources import _process_status
        self.pid: int = resource['pid']
        self.returncode: int | None = None
        self.fd: int | None = None
        if _process_status(resource) != 'alive':
            raise LifecycleError('vm-process-not-alive')
        try:
            self.fd = os.pidfd_open(self.pid)
        except (OSError, AttributeError):
            raise LifecycleError('vm-process-not-alive') from None
        try:
            same = (_process_status(resource) == 'alive'
                    and os.readlink(f'/proc/{self.pid}/exe') == os.path.realpath(resource['executable']))
        except OSError:
            same = False
        if not same:
            self.close()
            raise LifecycleError('vm-process-identity-mismatch')

    def poll(self) -> str | None:
        if self.fd is None:
            return self.EXITED
        ready, _, _ = select.select([self.fd], [], [], 0)
        return self.EXITED if ready else None

    def wait(self, timeout: int | float) -> None:
        if self.fd is not None and not select.select([self.fd], [], [], timeout)[0]:
            raise subprocess.TimeoutExpired('qemu', timeout)
        return None

    def terminate(self) -> None:
        assert self.fd is not None
        signal.pidfd_send_signal(self.fd, signal.SIGTERM)

    def kill(self) -> None:
        assert self.fd is not None
        signal.pidfd_send_signal(self.fd, signal.SIGKILL)

    def close(self) -> None:
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


class _Gone:
    """A recorded process that was already gone when a controller attached: nothing to signal, no status to read."""

    returncode: int | None = None

    def __init__(self, resource: dict[str, Any]) -> None:
        self.pid: int = resource['pid']

    def poll(self) -> str:
        return ForeignProcess.EXITED

    def wait(self, timeout: int | float) -> None:
        return None

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass

    def close(self) -> None:
        pass


def _journal_rows(run: Any) -> int:
    """The number of rows of a complete, consecutive lifecycle journal: the journal is its own counter."""
    raw = resource_path(run.directory, 'lifecycle.jsonl').read_bytes()
    if raw and not raw.endswith(b'\n'):
        raise LifecycleError('lifecycle-journal-incomplete')
    rows = raw.splitlines()
    for index, line in enumerate(rows, 1):
        row = _json(line)
        if type(row) is not dict or row.get('sequence') != index or row.get('run_id') != run._identity[0]:
            raise LifecycleError('lifecycle-journal-incomplete')
    return len(rows)


def _guest_serialized(method: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(method)
    def call(self: Any, *args: Any, **kwargs: Any) -> Any:
        if not self._guest_lock.acquire(blocking=False):
            raise LifecycleError('qga-operation-in-progress', self)
        try:
            return method(self, *args, **kwargs)
        finally:
            self._guest_lock.release()
    return call


class Vm:
    def __init__(self, run: Any, timeout: float) -> None:
        self.run = run
        self._owner_run = run
        self.timeout = timeout
        self.process: Any = None
        # The software TPM of a Windows run: started before QEMU, which connects to it, and stopped after it.
        self.swtpm: Any = None
        self.swtpm_done = False
        self.windows = False
        self.ordinary_rows = ORDINARY_ROWS
        self.qmp: Any = None
        self.qga: Any = None
        self.qga_path: Path | None = None
        self.control_lock: IO[bytes] | None = None
        # The run's state on disk: the budgets below are recorded there before they are spent.
        self.state: run_state.RunState | None = None
        # Connected again by a later controller: the child is not ours to reap.
        self.attached = False
        self.qga_line_limit = LINE_LIMIT
        self._guest_lock = threading.Lock()
        self.qga_recoveries = 0
        self._sync_seed = secrets.randbits(63)
        self.last_boot_id: str | None = None
        self.reset_boot_id: str | None = None
        self.reset_pending = False
        # The boot IDs the controller confirmed, the first being the boot the job started on; the last is `last_boot_id`.
        self.boot_chain: list[str] = []
        # Who made the pending reset: `guest` (a RESET event seen by the controller) or `controller` (`reset()`).
        self.reset_kind: str | None = None
        self.guest_resets = 0
        # QEMU's time (microseconds) of the first RESET of the reboot pending, and how many more were merged into it.
        self.reset_first_us: int | None = None
        self.reset_merged = 0
        self.unplanned_reset: str | None = None
        self._planned_reboots = 0
        self._planned_power_cuts = 0
        self._planned_session_rotations = 0
        self.power_cycles = 0
        self._processes: dict[str, Any] = {}
        self._launch: dict[str, Any] | None = None
        self.qga_reason = 'initial'
        self.launch_sockets: list[socket.socket] = []
        self.guest_observation: dict[str, Any] | None = None
        self.wire: str | None = None
        self.qga_observations = 0
        self.exited = False
        self.events = 0
        self.vm_uuid: str | None = None
        self.stderr: StderrSink | None = None
        self.evidence_failed = False
        self.completed = False
        self.controls_closed = False
        self.operation_errors: list[str] = []
        self._l2_media: dict[str, Any] | None = None

    def _new_qmp(self, stream: Any) -> Qmp:
        if self.state is None:
            return Qmp(stream)
        budgets = self.state.document['budgets']
        extra: dict[str, Any] = {}
        if self._planned_power_cuts > 0:
            extra['call_limit'] = run_state.limit('qmp_calls', self._planned_reboots, self._planned_power_cuts)
            extra['event_limit'] = run_state.limit('qmp_events', self._planned_reboots, self._planned_power_cuts)
        return Qmp(stream, spent=dict(calls=budgets['qmp_calls'], events=budgets['qmp_events'],
                                      bytes=(budgets['qmp_bytes_o'], budgets['qmp_bytes_i'])),
                   persist=self.state.record, **extra)

    @property
    def planned_reboots(self) -> int:
        return self._planned_reboots

    @planned_reboots.setter
    def planned_reboots(self, value: int) -> None:
        """How many guest resets the run plans: more than that is an error, and each earns one QGA recovery."""
        if type(value) is not int or not 0 <= value <= run_state.MAX_PLANNED_REBOOTS:
            raise ValueError('invalid-planned-reboots')
        self._planned_reboots = value
        if self.state is not None:
            self.state.planned_reboots = value

    @property
    def planned_power_cuts(self) -> int:
        return self._planned_power_cuts

    @planned_power_cuts.setter
    def planned_power_cuts(self, value: int) -> None:
        """How many abrupt QEMU power cycles the run plans: each earns a QGA recovery and expanded budgets."""
        if type(value) is not int or not 0 <= value <= run_state.MAX_PLANNED_POWER_CUTS:
            raise ValueError('invalid-planned-power-cuts')
        self._planned_power_cuts = value
        if self.state is not None:
            self.state.planned_power_cuts = value
            if value > 0:
                self.state.update('collected', planned_power_cuts=value)

    @property
    def planned_session_rotations(self) -> int:
        return self._planned_session_rotations

    @planned_session_rotations.setter
    def planned_session_rotations(self, value: int) -> None:
        """How many QGA session rotations a long multi-action run plans: each earns one recovery and observation."""
        if type(value) is not int or not 0 <= value <= run_state.MAX_PLANNED_SESSION_ROTATIONS:
            raise ValueError('invalid-planned-session-rotations')
        self._planned_session_rotations = value
        if self.state is not None:
            self.state.planned_session_rotations = value
            if value > 0:
                self.state.update('collected', planned_session_rotations=value)

    @property
    def qga_recovery_limit(self) -> int:
        return run_state.limit('qga_recoveries', self._planned_reboots, self._planned_power_cuts,
                               self._planned_session_rotations)

    @property
    def qga_observation_limit(self) -> int:
        return run_state.limit('qga_observations', self._planned_reboots, self._planned_power_cuts,
                               self._planned_session_rotations)

    def _spend(self, name: str) -> None:
        """Record one more of a per-run budget before it is used; no record, no use."""
        if self.state is not None:
            self.state.planned_reboots = self._planned_reboots
            self.state.planned_power_cuts = self._planned_power_cuts
            self.state.planned_session_rotations = self._planned_session_rotations
            try:
                self.state.spend(name)
            except (OSError, ValueError):
                raise LifecycleError('run-state-budget-record-failed', self) from None

    def _check(self) -> None:
        if self.run is not self._owner_run:
            raise LifecycleError('vm-owner-mismatch', self)
        self.run._read()
        if self.completed or self not in self.run._lease._active:
            raise LifecycleError('vm-is-not-active')

    def _reserve(self, rows: int) -> None:
        """Refuse an ordinary operation whose rows would eat into the teardown reserve.

        Called before the operation's first row and before any command, so the
        refusal leaves no trace: it is neither evidence loss nor an operation error.
        """
        if self.events + rows > self.ordinary_rows:
            raise LifecycleError('lifecycle-journal-limit')

    def _event(self, action: str, result: str, *, teardown: bool = False) -> None:
        try:
            self.run._read()
            if self.events >= (JOURNAL_LIMIT if teardown else self.ordinary_rows):
                raise ValueError('lifecycle-journal-limit')
            self.events += 1
            row = {'schema': 'rosetun.matrix.lifecycle.v2',
                   'sequence': self.events, 'action': action, 'result': result,
                   'utc': datetime.now(timezone.utc).isoformat(),
                   'run_id': self.run._identity[0], 'stand_id': self.run._identity[1],
                   'vm_uuid': self.vm_uuid}
            append_row(self.run, 'lifecycle.jsonl', row, forbid=self.run._identity[2])
        except (OSError, ValueError):
            self.evidence_failed = True
            raise LifecycleError('lifecycle-evidence-write-failed', self) from None

    def _alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def _new_qga(self) -> None:
        """A new session is a new connection; QEMU serves one client of the agent socket at a time."""
        if self.qga is not None and not self.qga.closed:
            raise LifecycleError('qga-old-session-not-closed', self)
        assert self.qga_path is not None
        stream = _open_control(self.qga_path, self.timeout, self._alive)
        self.launch_sockets.append(stream)
        # Only a session that asks for a longer line says so, so that nothing else is told of the option.
        extra: dict[str, Any] = {} if self.qga_line_limit == LINE_LIMIT else dict(line_limit=self.qga_line_limit)
        extra.update(self._qga_options())
        self.qga = Qga(stream, sync_id=(self._sync_seed + self.qga_recoveries) % 2**63, **extra)
        self.launch_sockets.remove(stream)

    def _qga_options(self) -> dict[str, Any]:
        return dict(guest_os='windows') if self.windows else {}

    @_guest_serialized
    def observe_guest(self) -> dict[str, Any]:
        return self._observe_guest()

    @_guest_serialized
    def attach_guest(self) -> dict[str, Any]:
        """Open an agent session for an attached VM; it is one of the run's recoveries."""
        self._check()
        if self.qga_path is None:
            raise LifecycleError('qga-not-configured', self)
        if self.qga is not None:
            raise LifecycleError('qga-session-exists', self)
        if self.qga_recoveries >= self.qga_recovery_limit:
            raise LifecycleError('qga-recovery-limit', self)
        self._spend('qga_recoveries')
        self.qga_recoveries += 1
        self.qga_reason = 'attach'
        try:
            self._new_qga()
        except (OSError, ValueError):
            raise LifecycleError('qga-attach-failed', self) from None
        return self._observe_guest()

    def wait_initial_guest(self, *, timeout: int | float, clock: Callable[[], float] = time.monotonic,
                           sleep: Callable[[float], Any] = time.sleep, try_seconds: int | float = 10) -> dict[str, Any]:
        """Bound first-agent startup separately from post-operation recovery.

        `try_seconds` is how long one try may take: the synchronization with an agent that has not started waits its
        whole time, and a Windows guest needs up to a minute to start it, then a moment for the program that reads its
        boot ID.
        """
        if self.last_boot_id is not None or not 0 < timeout <= 300 or not 0 < try_seconds <= 60:
            raise LifecycleError('initial-guest-wait-requires-unobserved-boot', self)
        deadline, previous = clock() + timeout, self.timeout
        try:
            for attempt in range(20):
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                self.timeout = min(try_seconds, remaining)
                try:
                    return self.observe_guest()
                except LifecycleError:
                    if self.process.poll() is not None or self.evidence_failed:
                        raise
                    self.qga.close()
                    if not self.qga.closed:
                        raise LifecycleError('initial-qga-close-unconfirmed', self)
                    self._sync_seed = (self._sync_seed + 1) % 2**63
                    self._new_qga()
                    sleep(min(15, max(0, deadline - clock())))
            raise LifecycleError('initial-guest-deadline', self)
        finally:
            self.timeout = previous

    @_guest_serialized
    def recover_guest(self) -> dict[str, Any]:
        """Replace a confirmed closed client under the original live lease."""
        self._check()
        if self.qga_path is None:
            raise LifecycleError('qga-not-configured', self)
        if self.process is None or self.process.poll() is not None or self.exited:
            raise LifecycleError('vm-child-has-exited', self)
        if self.qga_recoveries >= self.qga_recovery_limit:
            raise LifecycleError('qga-recovery-limit', self)
        if self.qga_observations >= self.qga_observation_limit:
            raise LifecycleError('qga-observation-limit', self)
        self._spend('qga_recoveries')
        self.qga_recoveries += 1
        self.guest_observation = None
        old = self.qga.session_id
        deadline = time.monotonic() + self.timeout
        try:
            self.qga.close()
            if not self.qga.closed:
                raise LifecycleError('qga-close-unconfirmed', self)
            self._check()
            self._new_qga()
        except (OSError, ValueError):
            self.qga.invalidate()
            self._spend('qga_observations')
            self.qga_observations += 1
            self._guest_row(dict(self._observation_row(), operation='recovery',
                                 old_session_id=old, reason=self.qga_reason,
                                 new_session_id=None,
                                 recovery_attempt=self.qga_recoveries,
                                 result='qga-session-replacement-failed'))
            raise LifecycleError('qga-session-replacement-failed', self) from None
        return self._observe_guest(deadline=deadline, old_session_id=old)

    def _observation_row(self) -> dict[str, Any]:
        return {'run_id': self.run._identity[0], 'vm_uuid': self.vm_uuid,
                'qga_session_id': self.qga.session_id,
                'sync_id': self.qga.sync_id,
                'utc': datetime.now(timezone.utc).isoformat(), 'result': 'error',
                'agent': None, 'boot_id': None, 'previous_boot_id': self.last_boot_id,
                'reset_boot_id': self.reset_boot_id, 'reset_pending': self.reset_pending,
                'boot_comparison': 'unobserved', 'new_boot_confirmed': False}

    def _guest_row(self, row: dict[str, Any]) -> None:
        try:
            append_row(self.run, 'qga-observations.jsonl', row, forbid=self.run._identity[2])
        except (OSError, ValueError):
            self.evidence_failed = True
            raise LifecycleError('qga-evidence-write-failed', self) from None

    def _observe_guest(self, *, deadline: float | None = None, old_session_id: str | None = None) -> dict[str, Any]:
        """Observe agent availability and Linux boot identity, never OS readiness."""
        self._check()
        self.guest_observation = None
        if self.qga is None:
            raise LifecycleError('qga-not-configured', self)
        # A reset the guest made is told by QMP, not by the agent: take it in before judging any boot ID.
        self._sync_resets()
        if self.qga_observations >= self.qga_observation_limit:
            raise LifecycleError('qga-observation-limit', self)
        self._spend('qga_observations')
        self.qga_observations += 1
        row = dict(self._observation_row(), operation='recovery' if old_session_id else 'observe',
                   old_session_id=old_session_id, reason=self.qga_reason,
                   new_session_id=self.qga.session_id if old_session_id else None,
                   recovery_attempt=self.qga_recoveries)
        self.qga.deadline = deadline if deadline is not None else time.monotonic() + self.timeout
        kind = self.reset_kind
        try:
            if not self.qga.attempted:
                remaining = self.qga.deadline - time.monotonic()
                self.qga.connect(_limit(remaining))
            row['agent'] = self.qga.probe(self.timeout)
            # Guest supplied strings must never publish the local owner token.
            if self.run._identity[2] in json.dumps(row):
                row['agent'] = None
                raise LifecycleError('invalid-qga-observation')
            row['boot_id'] = self.qga.read_boot_id(self.timeout)
            baseline = self.reset_boot_id if self.reset_pending else self.last_boot_id
            row['boot_comparison'] = ('unknown' if baseline is None else
                                      'same' if baseline == row['boot_id'] else 'changed')
            row['new_boot_confirmed'] = self.reset_pending and row['boot_comparison'] == 'changed'
            if row['boot_comparison'] == 'changed' and not self.reset_pending:
                raise _BootRefused('boot-id-changed-without-reset')
            if self.reset_kind in ('guest', 'power-cycle') and self.reset_pending and row['boot_comparison'] == 'same':
                # The guest that made the reset is gone: an agent that still reports the old boot is no new boot.
                raise _BootRefused('guest-reset-boot-id-unchanged')
            if row['new_boot_confirmed'] and row['boot_id'] in self.boot_chain:
                raise _BootRefused('boot-id-repeated')
            boot_id = str(row['boot_id'])
            self.last_boot_id = boot_id
            if row['new_boot_confirmed']:
                self.reset_pending = False
                self.reset_kind = None
                self.reset_first_us, self.reset_merged = None, 0
            elif not self.boot_chain:
                self.boot_chain = [boot_id]
            row['result'] = 'observed'
            row['sync_id'] = self.qga.sync_id
            self.qga_reason = 'explicit'
        except _BootRefused as error:
            self.qga_reason = row['result'] = str(error)
            self.operation_errors.append(str(error))
            raise LifecycleError(str(error), self) from None
        except QgaError as error:
            row['result'] = str(error)
            row['cause'] = error.cause
            self.qga_reason = str(error)
            raise LifecycleError(str(error), self, error.cause) from None
        except (OSError, ValueError):
            self.qga_reason = row['result'] = 'guest-observation-failed'
            raise LifecycleError('guest-observation-failed', self) from None
        finally:
            if row['result'] != 'observed':
                self.qga.invalidate()
            self._guest_row(row)
        if row['new_boot_confirmed']:
            self._extend_chain(boot_id, kind)
        self.guest_observation = row
        return row

    def watch_resets(self) -> None:
        """Read the resets QEMU has reported since the last look; an unplanned one is an error.

        The wait of a job calls it every few seconds, because QMP events are only read while the controller
        looks. It sends no command and spends no QMP budget, and it writes a row only for a reset it finds.
        """
        self._check()
        self._sync_resets()

    def wait_guest_reset(self, *, timeout: int | float, clock: Callable[[], float] = time.monotonic,
                         sleep: Callable[[float], Any] = time.sleep, every: int | float = 2) -> None:
        """After the guest was asked to restart: read QMP until its RESET is registered, within `timeout` seconds.

        QMP events are read only while the controller looks, so it looks every `every` seconds. Whatever a reset of
        the wrong kind or a second one before the boot is taken ends this with its own error, as in any look.
        """
        deadline = clock() + timeout
        while True:
            self.watch_resets()
            if self.reset_pending and self.reset_kind == 'guest':
                return
            if self.process.poll() is not None:
                raise LifecycleError('vm-child-has-exited', self)
            remaining = deadline - clock()
            if remaining <= 0:
                raise LifecycleError('guest-reset-deadline', self)
            sleep(min(every, remaining))

    def _windows_session(self) -> None:
        """The agent session a Windows guest's program may use: observed on a confirmed boot, none reset since."""
        self._check()
        if not self.windows:
            raise LifecycleError('guest-is-not-windows', self)
        if self.qga is None or self.qga.closed or not self.qga.valid or self.qga.info is None:
            raise LifecycleError('qga-session-unusable', self)
        if self.reset_pending or self.last_boot_id is None:
            raise LifecycleError('guest-boot-not-confirmed', self)

    @_guest_serialized
    def guest_powershell(self, script: str, *, seconds: int | float = 60,
                         limit: int = windows_guest.SCRIPT_LIMIT) -> str:
        """One PowerShell script on the current session of a Windows guest: the text it returned, as UTF-8."""
        self._windows_session()
        self.qga.deadline = time.monotonic() + seconds + 5
        try:
            return self.qga.powershell(script, self.timeout, seconds=seconds, limit=limit)
        except (QgaError, windows_guest.GuestAnswerError) as error:
            raise LifecycleError(str(error), self, getattr(error, 'cause', None)) from None

    @_guest_serialized
    def guest_program(self, path: str, arguments: Sequence[str], *, seconds: int | float = 30) -> Any:
        """One program on the current session of a Windows guest, without a shell: its exit code and both streams.

        For what must come back at once and cost the least: reading a small file with `cmd /c type`, which starts
        in a moment where a PowerShell may take a minute. A program that runs past `seconds` ends the session.
        """
        self._windows_session()
        self.qga.deadline = time.monotonic() + seconds + 5
        try:
            return self.qga.run_program(path, list(arguments), self.timeout, seconds=seconds)
        except QgaError as error:
            raise LifecycleError(str(error), self, error.cause) from None

    @_guest_serialized
    def _ping_guest(self, timeout: int | float) -> tuple[int, str | None]:
        """One `guest-ping`, asked again once when no reply comes: (pings asked, what ended it or None)."""
        self._check()
        if self.qga is None or self.qga.closed or not self.qga.valid or self.qga.info is None:
            return 0, 'qga-session-unusable'
        self.qga.deadline = time.monotonic() + 2 * timeout + 5
        try:
            return self.qga.ping(timeout), None
        except QgaError as error:
            return 2, str(error) + (':' + error.cause if error.cause else '')

    def ready_guest(self, *, timeout: int | float = 10) -> dict[str, Any]:
        """Make the session fit for the first exchange after a long wait: a cheap ping, and a new session when it fails.

        A session that has sat idle for minutes may be dead without anyone having said so, and the first real exchange
        on it (a window marker, which must not be sent twice) would be the one to find out. So the agent is pinged
        first, the ping is asked again once, and when that does not answer either the session is replaced
        (`recover_guest`, one of the run's QGA recoveries) before anything is sent. Returns what was done, for the
        run's evidence: `pings` asked, whether the session was `recovered`, and what ended the check.
        """
        pings, ended = self._ping_guest(timeout)
        if ended is None:
            return dict(pings=pings, recovered=False, ended=None)
        self.recover_guest()
        return dict(pings=pings, recovered=True, ended=ended)

    @_guest_serialized
    def request_guest_reboot(self) -> None:
        """Ask a Windows guest to restart itself, as the plan says it will: `shutdown /r /t 0` through the agent.

        The program is started and not waited for: the agent goes down with the guest, so the session is of no more
        use after the request, and the guest's RESET is what tells the restart happened (`wait_guest_reset`). The
        agent's own `guest-shutdown` is not used: it does not answer on this guest.
        """
        self._windows_session()
        if self.guest_resets >= self._planned_reboots:
            raise LifecycleError('guest-reboot-not-planned', self)
        self._reserve(2)
        self._event('guest-reboot', 'intent')
        self.qga.deadline = time.monotonic() + self.timeout
        try:
            self.qga.start_program(windows_guest.SHUTDOWN, list(windows_guest.REBOOT_ARGUMENTS), self.timeout)
        except QgaError as error:
            self._event('guest-reboot', 'error ' + str(error))
            raise LifecycleError(str(error), self, error.cause) from None
        self.qga.invalidate()
        self._event('guest-reboot', 'requested')

    def _sync_resets(self) -> None:
        if self.unplanned_reset is not None:
            raise LifecycleError(self.unplanned_reset, self)
        if self.qmp is None:
            return
        try:
            self.qmp.pump(RESET_PUMP_SECONDS)
            resets = self.qmp.take_resets()
        except (OSError, ValueError):
            # A channel that failed earlier cannot tell a reset. A run that plans none still has the boot ID to
            # catch one (`boot-id-changed-without-reset`); a run that plans one cannot go on without the event.
            if self._planned_reboots == 0:
                return
            raise LifecycleError('qmp-events-unavailable', self) from None
        self._ingest_resets(resets)

    def _ingest_resets(self, resets: Sequence[Any], *, expected_host: int = 0) -> None:
        """Register each RESET: only a guest's own reset within the plan is accepted, the host's `reset()` apart.

        A guest RESET that comes while the boot of an earlier one is unconfirmed, within `RESET_MERGE_US` of that one
        by QEMU's time, is the same reboot and spends nothing of the plan. One after that window is a reboot of a guest
        whose earlier boot was never observed, and ends the run: `guest-reboot-unobserved`.
        """
        for event in resets:
            if not event.guest and expected_host > 0:
                expected_host -= 1
                continue
            if not event.guest:
                self._refuse_reset('host-reset-outside-reset', event)
            if self._merges(event):
                self._merge_guest_reset(event)
                continue
            if self.reset_pending and self.reset_kind == 'guest':
                # The boot of the earlier reboot was never taken, so the chain would lose a boot ID.
                self._refuse_reset('guest-reboot-unobserved', event)
            if not self.boot_chain:
                self._refuse_reset('guest-reset-before-first-boot', event)
            if self.guest_resets >= self._planned_reboots:
                self._refuse_reset('unplanned-guest-reset', event)
            self._register_guest_reset(event)

    @staticmethod
    def _described(event: Any) -> str:
        """What QEMU said of a RESET, as the tail of a journal result: its reason and its time, as far as it gave them."""
        text = '' if event is None or event.reason is None else ' reason=%s' % event.reason
        if event is not None and event.at is not None:
            text += ' qemu=%d.%06d' % divmod(event.at, 10**6)
        return text

    def _refuse_reset(self, reason: str, event: Any = None) -> None:
        """An unplanned reset ends the run: no boot ID is taken after it, and the row says what was seen."""
        self.unplanned_reset = reason
        self.reset_pending = True
        self.operation_errors.append(reason)
        self._event('guest-reset-observed', reason + self._described(event))
        raise LifecycleError(reason, self)

    def _merges(self, event: Any) -> bool:
        """Whether a guest RESET is one more of the reboot already pending; with no time to judge by, it is not."""
        if not (self.reset_pending and self.reset_kind == 'guest' and self.unplanned_reset is None):
            return False
        if self.reset_first_us is None or event.at is None:
            return False
        return 0 <= event.at - self.reset_first_us <= RESET_MERGE_US

    def _merge_guest_reset(self, event: Any) -> None:
        if self.reset_merged >= RESET_MERGE_LIMIT:
            self._refuse_reset('guest-reset-merge-limit', event)
        # The row of the merge and, still to come, the one that confirms the boot.
        self._reserve(RESET_ROWS)
        self.reset_merged += 1
        self._record_reset_time()
        assert self.reset_first_us is not None
        self._event('guest-reset-coalesced', '%d-of-%d merged=%d +%dms%s' % (
            self.guest_resets, self._planned_reboots, self.reset_merged,
            (event.at - self.reset_first_us) // 1000, self._described(event)))

    def _record_reset_time(self) -> None:
        """Keep the first RESET's time and the merged count with the run state, so that an attached controller goes on."""
        if self.state is None or self.reset_first_us is None:
            return
        try:
            self.state.update('collected', **{'guest_reset_%d_us' % self.guest_resets: self.reset_first_us,
                                              'guest_reset_%d_merged' % self.guest_resets: self.reset_merged})
        except (OSError, ValueError):
            self.evidence_failed = True
            raise LifecycleError('run-state-write-failed', self) from None

    def _step(self, name: str, status: str) -> None:
        """One step of the run state, in the phase it is in; it says that a reset was seen or that its boot was taken."""
        if self.state is not None:
            try:
                self.state.transition(self.state.phase, name, status)
            except (OSError, ValueError):
                self.evidence_failed = True
                raise LifecycleError('run-state-write-failed', self) from None

    def _register_guest_reset(self, event: Any) -> None:
        self._reserve(RESET_ROWS)
        self.guest_resets += 1
        self.reset_first_us, self.reset_merged = event.at, 0
        self._record_reset_time()
        # The intent goes to disk first: a controller that dies from here on is attached with the reset pending.
        self._step('guest-reset-%d' % self.guest_resets, 'intent')
        self.reset_boot_id = self.boot_chain[-1]
        self.reset_pending = True
        self.reset_kind = 'guest'
        self.qga_reason = 'guest-reset'
        self.guest_observation = None
        if self.qga is not None:
            self.qga.invalidate()
        self._event('guest-reset-observed', '%d-of-%d%s' % (self.guest_resets, self._planned_reboots,
                                                            self._described(event)))

    def _extend_chain(self, boot_id: str, kind: str | None) -> None:
        """Take a boot ID the controller confirmed: the run state first, then the journal."""
        if self.state is not None:
            try:
                self.state.planned_reboots = self._planned_reboots
                self.state.planned_power_cuts = self._planned_power_cuts
                self.state.planned_session_rotations = self._planned_session_rotations
                if not self.state.boot_chain:
                    # The run that never wrote its first boot into the state starts the chain here.
                    self.state.update('identities', boot_id=self.boot_chain[0])
                self.state.extend_boot_chain(boot_id)
            except (OSError, ValueError):
                self.evidence_failed = True
                raise LifecycleError('run-state-write-failed', self) from None
            if kind == 'guest':
                self._step('guest-reset-%d' % self.guest_resets, 'done')
            elif kind == 'power-cycle':
                self._step('power-cycle-%d' % self.power_cycles, 'done')
        self.boot_chain.append(boot_id)
        self._event('boot-chain-extended', str(len(self.boot_chain)))

    def await_rebooted_guest(self, *, timeout: int | float, clock: Callable[[], float] = time.monotonic,
                             sleep: Callable[[float], Any] = time.sleep, attempts: int = RESET_ATTEMPTS,
                             try_seconds: int | float = 10, retry_seconds: int | float = RESET_RETRY_SECONDS) -> dict[str, Any]:
        """After a planned guest reset or power cycle: the one recovery it earns, then bounded tries until the new boot answers.

        The first try is `recover_guest` and spends the recovery. The guest needs a while to boot, so a try that
        fails is followed by new sessions that, like those of the first boot, spend no recovery but each one an
        observation. Every outcome that refuses a boot ends the run at once. A Windows guest takes longer to answer
        than a Linux one: its caller says how many tries there are, how long each one may take and how far apart they
        are.
        """
        if not self.reset_pending or self.reset_kind not in ('guest', 'power-cycle'):
            raise LifecycleError('no-guest-reset-pending', self)
        if type(attempts) is not int or not 0 < attempts <= 32 or not 0 < try_seconds <= 60 or retry_seconds < 0:
            raise LifecycleError('invalid-reboot-wait', self)
        deadline, previous = clock() + timeout, self.timeout
        try:
            for attempt in range(attempts):
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                self.timeout = min(try_seconds, remaining)
                try:
                    if attempt:
                        return self.observe_guest()
                    # A controller that attaches to a run with a reset pending has no session yet.
                    return self.attach_guest() if self.qga is None else self.recover_guest()
                except LifecycleError as error:
                    if (str(error) in BOOT_REFUSALS or self.process.poll() is not None or self.evidence_failed
                            or str(error) in ('qga-recovery-limit', 'qga-observation-limit')):
                        raise
                    if self.qga is not None:
                        self.qga.close()
                        if not self.qga.closed:
                            raise LifecycleError('rebooted-qga-close-unconfirmed', self)
                    self._sync_seed = (self._sync_seed + 1) % 2**63
                    self._new_qga()
                    sleep(min(retry_seconds, max(0, deadline - clock())))
            raise LifecycleError('rebooted-guest-deadline', self)
        finally:
            self.timeout = previous

    def status(self) -> dict[str, Any]:
        self._check()
        if self.process.poll() is not None:
            raise LifecycleError('vm-child-has-exited')
        if self.stderr is not None and (self.stderr.overflow or self.stderr.error):
            raise LifecycleError('stderr-limit-or-error', self)
        value = self.qmp.command('query-status', self.timeout)
        if (type(value) is not dict or type(value.get('running')) is not bool
                or type(value.get('status')) is not str):
            raise LifecycleError('invalid-qmp-status')
        return value

    def _control(self, name: str, expected: str | None = None) -> dict[str, Any]:
        self._check()
        if self.process.poll() is not None:
            raise LifecycleError('vm-child-has-exited')
        self._reserve(4)  # intent, command-accepted, confirmed or requested, error
        self._event(name, 'intent')
        try:
            self.qmp.command(name, self.timeout)
            self._event(name, 'command-accepted')
            value = self.status()
            if expected is not None and (value['status'] != expected
                    or value['running'] is not (expected == 'running')):
                raise LifecycleError('qmp-state-not-confirmed')
            self._event(name, 'confirmed' if expected else 'requested')
            return value
        except (OSError, ValueError):
            self.operation_errors.append(name + '-unconfirmed')
            self._event(name, 'error')
            raise LifecycleError('control-operation-unconfirmed', self) from None

    def set_link(self, up: bool) -> None:
        """Raise or drop the carrier of this machine's lab wire; the journal says which and whether QEMU took it."""
        if type(up) is not bool:
            raise ValueError('invalid-link-state')
        self._check()
        if self.wire is None:
            raise LifecycleError('vm-has-no-wire', self)
        if self.process.poll() is not None:
            raise LifecycleError('vm-child-has-exited')
        action = 'link-up' if up else 'link-down'
        self._reserve(3)  # intent, command-accepted, error
        self._event(action, 'intent')
        try:
            self.qmp.command('set_link', self.timeout, arguments=dict(name=self.wire, up=up))
            self._event(action, 'command-accepted')
        except (OSError, ValueError):
            self.operation_errors.append(action + '-unconfirmed')
            self._event(action, 'error')
            raise LifecycleError('control-operation-unconfirmed', self) from None

    def pause(self) -> dict[str, Any]:
        return self._control('stop', 'paused')

    def resume(self) -> dict[str, Any]:
        return self._control('cont', 'running')

    @_guest_serialized
    def reset(self) -> dict[str, Any]:
        """Confirm RESET, not guest boot readiness or a new guest boot ID."""
        self._check()
        # A reset the guest made before this one is registered first, so that this one is told apart from it.
        self._sync_resets()
        # intent, command-accepted, RESET-observed, confirmed, then on failure
        # command-accepted-event-unconfirmed and error.
        self._reserve(6)
        self.guest_observation = None
        self.reset_boot_id = self.last_boot_id
        self.reset_pending = True
        self.reset_kind = 'controller'
        self.qga_reason = 'reset'
        if self.qga is not None:
            self.qga.invalidate()
        self._event('reset', 'intent')
        try:
            self.qmp.command('system_reset', self.timeout, event='RESET')
            self._event('reset', 'command-accepted')
            self._event('reset', 'RESET-observed')
            self._event('reset', 'confirmed')
            value = self.status()
        except (OSError, ValueError):
            self.operation_errors.append('reset-unconfirmed')
            if getattr(self.qmp, 'last_command_accepted', False):
                self._event('reset', 'command-accepted-event-unconfirmed')
            self._event('reset', 'error')
            raise LifecycleError('reset-unconfirmed', self) from None
        # The one RESET this command caused has been read; anything else read with it is the guest's.
        self._ingest_resets(self.qmp.take_resets(), expected_host=1)
        return value

    def powerdown(self) -> dict[str, Any]:
        """Compatibility API: request ACPI only, without confirming shutdown."""
        return self._control('system_powerdown')

    def screendump(self, name: str = windows_run.SCREENSHOT, form: str = 'png') -> None:
        """Ask QEMU to write the guest's display into a registered, empty file of the run; an empty result is an error."""
        self._check()
        if self.process.poll() is not None:
            raise LifecycleError('vm-child-has-exited')
        self._reserve(3)  # intent, command-accepted, error
        path = resource_path(self.run.directory, name)
        if not any(r['kind'] == 'file' and r['path'] == name for r in self.run._read()['resources']):
            raise LifecycleError('screendump-not-registered', self)
        self._event('screendump', 'intent')
        try:
            self.qmp.command('screendump', self.timeout, arguments=dict(filename=str(path), format=form))
            self._event('screendump', 'command-accepted')
            if path.stat().st_size <= 0:
                raise ValueError('screendump-empty')
        except (OSError, ValueError):
            self.operation_errors.append('screendump-unconfirmed')
            self._event('screendump', 'error')
            raise LifecycleError('control-operation-unconfirmed', self) from None

    def request_shutdown(self, *, timeout: int | float | None = None,
                         wait: int | float | None = None) -> int | None:
        """ACPI request plus bounded child-exit observation. Timeout stays an error.

        `wait` is how long the child may take to exit, up to ten minutes: a guest that shuts itself down needs more
        than the minute a control command may take, which `timeout` still bounds.
        """
        timeout = self.timeout if timeout is None else _limit(timeout)
        if wait is not None and (type(wait) not in (int, float) or not math.isfinite(wait) or not 0 < wait <= 600):
            raise LifecycleError('invalid-shutdown-wait')
        self._check()
        self._reserve(4)  # intent, command-accepted, child-exit-observed, confirmed
        self._event('shutdown', 'intent')
        try:
            self.qmp.command('system_powerdown', timeout)
            self._event('shutdown', 'command-accepted')
            self.process.wait(timeout=timeout if wait is None else wait)
            self._event('shutdown', 'child-exit-observed')
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.operation_errors.append('shutdown-unconfirmed')
            self._event('shutdown', 'error')
            raise LifecycleError('shutdown-unconfirmed', self) from None
        self._event('shutdown', 'confirmed')
        self.close()
        return self.process.returncode

    def hard_off(self) -> None:
        """Kill/reap the owned process; no ACPI and no physical disk power-loss claim."""
        return self.close(hard=True)

    @_guest_serialized
    def power_cycle(self) -> None:
        """Abruptly kill QEMU (SIGKILL) and restart QEMU + swtpm in the same run on the same disk/NVRAM/TPM.

        Models sudden power loss without ACPI shutdown or QMP quit. Requires `planned_power_cuts > 0`
        and a live run launched by `start()`. Leaves the restarted VM paused (`prelaunch`); the caller
        must call `resume()` and then `await_rebooted_guest()`.
        """
        self._check()
        if self.attached or self._launch is None:
            raise LifecycleError('power-cycle-unavailable', self)
        if self.reset_pending or not self.boot_chain:
            raise LifecycleError('power-cycle-requires-confirmed-boot', self)
        if self.power_cycles >= self._planned_power_cuts:
            raise LifecycleError('power-cycle-not-planned', self)
        launch = self._launch
        if launch['lab'] is not None and not getattr(launch['lab'], 'reconnectable', False):
            raise LifecycleError('power-cycle-wire-not-reconnectable', self)
        self._reserve(8)
        self.power_cycles += 1
        index = self.power_cycles
        self._step(f'power-cycle-{index}', 'intent')
        self._event('power-cycle', f'intent {index}-of-{self._planned_power_cuts}')
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
        if self.process is not None:
            try:
                self.process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                raise LifecycleError('power-cycle-kill-unconfirmed', self) from None
        self._stop_swtpm()
        if self.qmp is not None:
            self.qmp.close()
            self.qmp = None
        if self.qga is not None:
            self.qga.close()
            self.qga = None
        if self.stderr is not None:
            self.stderr.close()
            if self.stderr.overflow or self.stderr.error:
                raise LifecycleError('stderr-limit-or-error', self)
            self.stderr = None
        for stale in (launch['qmp_socket'], launch['qga_socket'], launch['tpm_socket']):
            if stale is not None and os.path.lexists(stale):
                try:
                    os.unlink(stale)
                except OSError:
                    raise LifecycleError('power-cycle-socket-cleanup-failed', self) from None
        try:
            self.run._read()
            argv = list(launch['base_argv'])
            descriptors = []
            if launch['lab'] is not None:
                network_argv, network_fd = launch['lab'].reconnect_network(self.run, adapter=launch['windows'])
                argv += network_argv
                descriptors.append(network_fd)
            argv += launch['qga_argv']
            if launch['windows']:
                self._start_swtpm(launch['swtpm_argv'], launch['swtpm_executable'],
                                  launch['tpm_socket'], identifier=f'swtpm-{index}')
            self.stderr = StderrSink(resource_path(self.run.directory, 'qemu-stderr.log'),
                                     self.run._identity[2], append=True)
            self.process = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, shell=False, close_fds=True, bufsize=0,
                pass_fds=tuple(descriptors), start_new_session=True, umask=0o177)
            if launch['lab'] is not None:
                launch['lab'].release_child(self.run)
            self.stderr.start(self.process.stderr)
            qemu_id = f'qemu-{index}'
            self.run.register(_identity(self.process, launch['config'].executable, qemu_id))
            self._processes[qemu_id] = self.process
            stream = _open_control(launch['qmp_socket'], self.timeout, self._alive)
            self.launch_sockets.append(stream)
            self.qmp = self._new_qmp(stream)
            self.launch_sockets.remove(stream)
            self.qmp.handshake(self.timeout)
            if self.qmp.command('query-uuid', self.timeout) != {'UUID': self.vm_uuid}:
                raise LifecycleError('qmp-uuid-mismatch', self)
            kvm = self.qmp.command('query-kvm', self.timeout)
            if type(kvm) is not dict or kvm.get('enabled') is not True or kvm.get('present') is not True:
                raise LifecycleError('qmp-kvm-not-enabled', self)
            if self.status()['status'] != 'prelaunch':
                raise LifecycleError('qmp-initial-state-mismatch', self)
            if launch['config'].qga:
                self._new_qga()
        except BaseException as error:
            if isinstance(error, LifecycleError):
                raise
            if not isinstance(error, Exception) or isinstance(error, AssertionError):
                raise
            raise LifecycleError('power-cycle-restart-failed', self) from None
        self.reset_boot_id = self.boot_chain[-1]
        self.reset_pending = True
        self.reset_kind = 'power-cycle'
        self.qga_reason = 'power-cycle'
        self.guest_observation = None
        self._event('power-cycle', f'restarted {index}-of-{self._planned_power_cuts}')

    @_guest_serialized
    def close(self, *, hard: bool = False) -> None:
        if self.completed:
            return
        self._check()
        try:
            self._close(hard)
        except KeyboardInterrupt:
            # Preserve interruption after a second bounded teardown attempt.
            self.operation_errors.append('close-interrupted')
            try:
                self._event('close', 'interrupted', teardown=True)
            except (OSError, ValueError):
                pass
            self._close(True)
            raise

    def _close(self, hard: bool) -> None:
        try:
            try:
                if self.run._read()['state'] != 'stopping':
                    self.run.mark('stopping')
                self._event('hard-off' if hard else 'close', 'intent', teardown=True)
            except (OSError, ValueError):
                self.evidence_failed = True
            if self.process is not None and not self.exited:
                if not hard and self.process.poll() is None and self.qmp is not None:
                    try:
                        self.qmp.command('quit', self.timeout)
                    except (OSError, ValueError):
                        pass
                for action in (('kill',) if hard else (None, 'terminate', 'kill')):
                    if self.process.poll() is not None:
                        break
                    if action:
                        self.run._read()
                        getattr(self.process, action)()
                    try:
                        self.process.wait(timeout=self.timeout)
                    except subprocess.TimeoutExpired:
                        continue
                if self.process.poll() is None:
                    raise LifecycleError('vm-exit-unconfirmed', self)
                self.process.wait(timeout=self.timeout)
            self._stop_swtpm()
            self.exited = True
            self._event('exit', 'exit-observed' if self.attached else 'child-reaped', teardown=True)
            for stream in list(self.launch_sockets):
                stream.close()
                self.launch_sockets.remove(stream)
            if self.qmp is not None:
                self.qmp.close()
            if self.qga is not None:
                self.qga.close()
                self._event('qga', 'closed', teardown=True)
            elif self.attached and self.qga_path is not None:
                # This controller never opened an agent session, so none is left open.
                self._event('qga', 'closed', teardown=True)
            if self.stderr is not None:
                self.stderr.close()
                if self.stderr.overflow:
                    self._event('stderr', 'truncated', teardown=True)
            self.controls_closed = True
            if self.evidence_failed:
                raise LifecycleError('completion-evidence-unavailable', self)
            manifest = self.run._read()
            processes = [r for r in manifest['resources'] if r['kind'] == 'process']
            exits = self._exits(processes)
            self._event('hard-off' if hard else 'close', 'confirmed', teardown=True)
            self.run.mark('exited')
            self._event('completion', 'controls-closed-child-reaped', teardown=True)
            assert self.vm_uuid is not None
            self.run._complete(exits, self.vm_uuid)
            self.completed = True
        except (OSError, ValueError, subprocess.TimeoutExpired):
            reason = ('vm-exit-unconfirmed' if not self.exited else
                      'vm-control-close-unconfirmed' if not self.controls_closed else
                      'completion-evidence-unconfirmed')
            self.operation_errors.append(reason)
            try:
                self._event('close', reason, teardown=True)
            except (OSError, ValueError):
                pass
            try:
                self.run.mark('quarantined', reason)
            except (OSError, ValueError):
                pass
            raise LifecycleError(reason, self) from None
        finally:
            # A reaped child permits dropping the in-memory guard only after
            # controls are closed. Quarantined ledger still blocks a new lease.
            if self.exited:
                controls_closed = True
                for control in (*self.launch_sockets, self.qmp, self.qga, self.stderr):
                    if control is not None:
                        try:
                            control.close()
                        except (OSError, ValueError):
                            controls_closed = False
                if controls_closed:
                    self.run._lease._active.discard(self)
                    if self.completed:
                        self._release_control_lock()

    def _exits(self, processes: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        """The exit of each recorded process in the ledger's order; a process that is not this VM's refuses completion."""
        if self._processes:
            known = dict(self._processes)
        else:
            known = {'qemu': self.process}
            if self.windows:
                known['swtpm'] = self.swtpm
        if (self.process is None or len(processes) != len(known) or {r['id'] for r in processes} != set(known)
                or any(known[r['id']] is None or r['pid'] != known[r['id']].pid for r in processes)):
            raise LifecycleError('completion-process-identity-missing', self)
        return [{'resource': r, 'returncode': known[r['id']].returncode} for r in processes]

    def _start_swtpm(self, argv: Sequence[str], executable: str, path: Path, identifier: str = 'swtpm') -> None:
        """Start the TPM and wait for its control socket. The controller never connects to it: swtpm ends when
        the first connection closes, and that connection is QEMU's."""
        self.run._read()
        self.windows = True
        self.ordinary_rows = ORDINARY_ROWS - windows_run.JOURNAL_MARGIN
        self.swtpm = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, shell=False, close_fds=True, start_new_session=True,
                                      umask=0o177)
        self.swtpm_done = False
        self.run.register(_identity(self.swtpm, executable, identifier))
        self._processes[identifier] = self.swtpm
        self._event('swtpm', 'started', teardown=True)
        deadline = time.monotonic() + self.timeout
        while not os.path.lexists(path):
            if self.swtpm.poll() is not None:
                raise LifecycleError('swtpm-exited', self)
            if time.monotonic() >= deadline:
                raise LifecycleError('swtpm-socket-unavailable', self)
            time.sleep(.05)
        _own_socket(path)

    def _stop_swtpm(self) -> None:
        """The TPM ends by itself once QEMU is gone (`--terminate`); a signal is for one that does not."""
        if self.swtpm is None or self.swtpm_done:
            return
        # With no QEMU ever started nothing will end it, so waiting for it to end is waiting for nothing.
        for action in ((None, 'terminate', 'kill') if self.process is not None else ('terminate', 'kill')):
            if self.swtpm.poll() is not None:
                break
            if action:
                self.run._read()
                getattr(self.swtpm, action)()
            try:
                self.swtpm.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                continue
        if self.swtpm.poll() is None:
            raise LifecycleError('vm-exit-unconfirmed', self)
        self.swtpm.wait(timeout=self.timeout)
        self.swtpm_done = True
        self._event('swtpm', 'exit-observed' if self.attached else 'child-reaped', teardown=True)

    def _release_control_lock(self) -> None:
        for process in (self.process, self.swtpm):
            if isinstance(process, ForeignProcess):
                process.close()
        if self.control_lock is not None:
            lock, self.control_lock = self.control_lock, None
            try:
                unlock_run(lock)
            except (OSError, ValueError):
                pass

    def __enter__(self) -> Vm:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def attach(run: Any, *, timeout: int | float = 5) -> Vm:
    """Connect again to the live VM of a run whose controller is gone.

    Refuses and leaves the run as it was unless the recorded process is alive
    with the same boot and start identity, this controller takes the run's
    control lock and QMP answers with the recorded UUID. The budgets continue
    from the run state; the journal continues from its last row.
    """
    timeout = _limit(timeout)
    manifest = run._read()
    resources = {r['id']: r for r in manifest['resources']}
    processes = [r for r in manifest['resources'] if r['kind'] == 'process']
    by_id = {r['id']: r for r in processes}
    def _process_gen(item_id: str) -> tuple[str | None, int]:
        if item_id in ('qemu', 'swtpm'):
            return item_id, 0
        head, sep, tail = item_id.partition('-')
        if sep and head in ('qemu', 'swtpm') and tail.isdigit() and not tail.startswith('0'):
            return head, int(tail)
        return None, -1

    latest: dict[str, tuple[int, dict[str, Any]]] = {}
    valid_ids = True
    for r in processes:
        kind, gen = _process_gen(r['id'])
        if kind is None:
            valid_ids = False
            break
        if kind not in latest or gen > latest[kind][0]:
            latest[kind] = (gen, r)
    if (manifest['state'] not in ('starting', 'running', 'stopping') or len(by_id) != len(processes)
            or not valid_ids or 'qemu' not in latest
            or resources.get('qmp-socket', {}).get('kind') != 'socket'):
        raise LifecycleError('run-not-attachable')
    try:
        plan = _json(local_file(resource_path(run.directory, 'launch-plan.json')).read_bytes())
        vm_uuid = plan['uuid']
        windows = 'windows_run' in plan
        # One in-memory copy per run: a second one would write back stale budgets.
        state = run_state.of(run) or run_state.RunState.load(run)
        events = _journal_rows(run)
    except (KeyError, TypeError, OSError, ValueError):
        raise LifecycleError('run-records-unusable') from None
    if windows != ('swtpm' in latest):
        raise LifecycleError('run-not-attachable')
    if state.document['host']['boot_id'] != run_state.host_boot_id():
        raise LifecycleError('host-boot-changed')
    process = ForeignProcess(latest['qemu'][1])
    swtpm: ForeignProcess | _Gone | None = None
    if windows:
        # The TPM ends when QEMU's connection to it does; one that is gone already is closed with the run.
        try:
            swtpm = ForeignProcess(latest['swtpm'][1])
        except LifecycleError:
            swtpm = _Gone(latest['swtpm'][1])
    vm = Vm(run, timeout)
    vm.process, vm.attached, vm.state, vm.vm_uuid, vm.events = process, True, state, vm_uuid, events
    vm.swtpm, vm.windows = swtpm, windows
    if windows:
        vm.ordinary_rows = ORDINARY_ROWS - windows_run.JOURNAL_MARGIN
    vm.qga_recoveries = state.budget('qga_recoveries')
    vm.qga_observations = state.budget('qga_observations')
    vm.boot_chain = list(state.document['boot_chain'])
    vm.last_boot_id = vm.boot_chain[-1] if vm.boot_chain else state.document['identities']['boot_id']
    # A reset whose intent is the last of its kind was seen by the dead controller, who did not confirm its boot.
    resets = [row for row in state.document['transitions'] if row['step'].startswith('guest-reset-')]
    vm.guest_resets = sum(row['status'] == 'intent' for row in resets)
    if resets and resets[-1]['status'] == 'intent' and vm.boot_chain:
        vm.reset_boot_id, vm.reset_pending, vm.reset_kind = vm.boot_chain[-1], True, 'guest'
        vm.qga_reason = 'guest-reset'
        # The merge window goes on from the time of the first RESET the dead controller recorded, if it recorded one.
        collected = state.document['collected']
        first = collected.get('guest_reset_%d_us' % vm.guest_resets)
        merged = collected.get('guest_reset_%d_merged' % vm.guest_resets)
        if type(first) is int and type(merged) is int and 0 <= merged <= RESET_MERGE_LIMIT:
            vm.reset_first_us, vm.reset_merged = first, merged
    try:
        vm.control_lock = lock_run(run.directory)
    except (OSError, ValueError):
        vm._release_control_lock()
        raise LifecycleError('run-control-locked') from None
    if 'qga-socket' in resources:
        vm.qga_path = socket_path(run.directory, QGA_SOCKET)
    run._lease._active.add(vm)
    try:
        stream = _open_control(socket_path(run.directory, QMP_SOCKET), timeout, vm._alive)
        vm.launch_sockets.append(stream)
        vm.qmp = vm._new_qmp(stream)
        vm.launch_sockets.remove(stream)
        vm.qmp.handshake(timeout)
        if vm.qmp.command('query-uuid', timeout) != {'UUID': vm_uuid}:
            raise LifecycleError('qmp-uuid-mismatch')
        vm._event('attach', 'qmp-connected')
    except BaseException as error:
        # Leave the run as it was found: disconnect, give the lock back, never signal.
        for control in (*vm.launch_sockets, vm.qmp):
            if control is not None:
                try:
                    control.close()
                except (OSError, ValueError):
                    pass
        run._lease._active.discard(vm)
        vm._release_control_lock()
        if not isinstance(error, Exception):
            raise
        raise LifecycleError(str(error) if isinstance(error, LifecycleError) else 'qmp-attach-failed') from None
    return vm


def start(run: Any, *, timeout: int | float = 5, executor: Callable[..., CommandResult] = execute,
          lab: Any = None) -> Vm:
    """Launch one verified prepared VM, initially paused, with optional lab ownership.

    Executor replaces only prelaunch qemu-img observations in offline tests.
    Startup failures expose .vm for a bounded close retry if exit is unconfirmed.
    """
    timeout = _limit(timeout)
    manifest = run._read()
    if lab is not None:
        from .lab import LabPair
        if not isinstance(lab, LabPair):
            raise LifecycleError('invalid-lab-capability')
        lab.check_start(run)
    if manifest['state'] != 'prepared' or (lab is None and run._lease._active):
        raise LifecycleError('launch-requires-prepared-idle-run')
    _host()
    expected: dict[str, str | None] = {'preparation': 'preparation.jsonl', 'launch-plan': 'launch-plan.json',
                                       'overlay': 'root.qcow2'}
    expected.update({r['id']: r['path'] for r in execution_resources(manifest)})
    # A Windows run holds copies of the image's firmware variables and TPM state; `windows_run` checks them below.
    expected.update({r['id']: r['path'] for r in manifest['resources']
                     if r['id'] == windows_run.VARS_ID or r['id'].startswith(windows_run.TPM_ID)})
    if lab is not None:
        expected.update(lab.resources(run))
    stage = 'l2'
    if any(r['id'].startswith('l2-media-') for r in manifest['resources']):
        from .l2_media import resources
        # The media registers the paths of its own stage profile, named by its record.
        try:
            record = _json(local_file(resource_path(run.directory, 'launch-plan.json')).read_bytes())
            stage = record['l2_media']['package'].get('profile', 'l2')
            resources(stage)
        except (KeyError, TypeError, AttributeError, OSError, ValueError):
            raise LifecycleError('l2-media-preparation-incomplete') from None
        expected.update({'l2-media-' + str(i): n for i, n in enumerate(resources(stage))})
    if {r['id']: r.get('path') for r in manifest['resources']} != expected:
        raise LifecycleError('incomplete-preparation-resources')
    plan_path = local_file(resource_path(run.directory, 'launch-plan.json'))
    if plan_path.stat().st_size > OUTPUT_LIMIT:
        raise LifecycleError('launch-plan-too-large')
    plan = _json(plan_path.read_bytes())
    try:
        if run._identity[2] in json.dumps(plan):
            raise LifecycleError('ownership-identity-in-launch-input')
        image = image_of(plan['image'])
        config = qemu_config_of(plan['config'])
        overlay = local_file(resource_path(run.directory, 'root.qcow2'))
        windows = isinstance(image, WindowsImageDescriptor)
        if windows != ('windows_run' in plan) or windows != any(r['id'] == windows_run.VARS_ID
                                                               for r in manifest['resources']):
            raise LifecycleError('windows-preparation-incomplete')
        if windows and lab is not None and lab.role(run) != 'test':
            # Only the test machine of the lab is a Windows guest: the lab machine is the Linux image of the lab.
            raise LifecycleError('windows-lab-role-mismatch')
        image.validate(run.directory)
        if windows:
            windows_run.check_resources(manifest, image)
            windows_run.verify_files(run.directory, image)
        media = plan.get('l2_media')
        if (media is not None) != any(r['id'].startswith('l2-media-') for r in manifest['resources']):
            raise LifecycleError('l2-media-preparation-incomplete')
        if media is not None:
            from .l2_media import verify_media
            if media['path'] != str(resource_path(run.directory, 'l2-media.iso')):
                raise LifecycleError('l2-media-path-mismatch')
            verify_media(media)
        if plan != _launch_plan(config, image, overlay, plan['uuid'], media=media):
            raise LifecycleError('launch-plan-mismatch')
        result = executor([config.image_executable, 'info', '--output=json', '--backing-chain',
                           '-f', 'qcow2', str(overlay)], timeout=timeout, output_limit=OUTPUT_LIMIT)
        if (not isinstance(result, CommandResult) or result.returncode != 0
                or type(result.stdout) is not bytes or type(result.stderr) is not bytes
                or max(len(result.stdout), len(result.stderr)) > OUTPUT_LIMIT):
            raise LifecycleError('prelaunch-image-check-failed')
        image_chain(result.stdout, [overlay, Path(image.path)])
        image.verify_bytes(run.directory)
    except (KeyError, TypeError, OSError, ValueError):
        raise LifecycleError('prelaunch-validation-failed') from None
    _private_directory(run.directory)
    sockets = {'qmp-socket': socket_path(run.directory, QMP_SOCKET)}
    if config.qga:
        sockets['qga-socket'] = socket_path(run.directory, QGA_SOCKET)
    tpm_socket = socket_path(run.directory, windows_run.SWTPM_SOCKET) if windows else None
    if any(os.path.lexists(path) for path in (*sockets.values(), resource_path(run.directory, RUN_LOCK),
                                              *([tpm_socket] if tpm_socket is not None else []))):
        raise LifecycleError('control-path-exists')
    # No process exists yet, so a failure here leaves partial resources and a
    # quarantined run instead of a prepared one that later starts refuse.
    try:
        run.register({'id': 'control-lock', 'kind': 'file', 'path': RUN_LOCK})
        for identifier, path in sockets.items():
            run.register({'id': identifier, 'kind': 'socket', 'path': path.name})
        if not any(r['id'] == run_state.RESOURCE['id'] for r in manifest['resources']):
            # A run whose controller keeps no state of its own still gets one for its budgets.
            run.register(dict(run_state.RESOURCE))
        state = run_state.of(run) or run_state.RunState.create(run, phase='running')
        for name in (('qemu-stderr.log', 'completion.json', 'qga-observations.jsonl', 'job-evidence.jsonl')
                     if config.qga else ('qemu-stderr.log', 'completion.json')):
            run.register({'id': name.split('.')[0], 'kind': 'file', 'path': name})
        if windows:
            run.register({'id': 'swtpm-socket', 'kind': 'socket', 'path': windows_run.SWTPM_SOCKET})
            run.register({'id': 'swtpm-log', 'kind': 'file', 'path': windows_run.SWTPM_LOG})
            resource_path(run.directory, windows_run.SWTPM_LOG).touch(mode=0o600, exist_ok=False)
            run.register({'id': 'screendump', 'kind': 'file', 'path': windows_run.SCREENSHOT})
            resource_path(run.directory, windows_run.SCREENSHOT).touch(mode=0o600, exist_ok=False)
        # The Linux guest's evidence and smoke package are of its own job; a Windows run has neither yet.
        if config.qga and not windows:
            from .linux_l2 import evidence_files
            for index, name in enumerate(evidence_files(stage)):
                relative = 'linux-' + stage + '/' + name
                run.register({'id': 'linux-' + stage + '-' + str(index), 'kind': 'file', 'path': relative})
                path = resource_path(run.directory, relative)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch(exist_ok=False)
            # Reserve one fixed smoke package before running; registration stays closed.
            for index, name in enumerate(('guest/launch.sh', 'guest/start.sh', 'guest/lib.sh',
                                          'guest/run-smoke.sh', 'job.env', 'manifest.sha256',
                                          'digest.sha256', 'staging.jsonl')):
                path = resource_path(run.directory, 'smoke-package/' + name)
                run.register({'id': 'smoke-stage-' + str(index), 'kind': 'file',
                              'path': 'smoke-package/' + name})
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch(exist_ok=False)
        journal = resource_path(run.directory, 'lifecycle.jsonl')
        run.register({'id': 'lifecycle', 'kind': 'file', 'path': 'lifecycle.jsonl'})
        with journal.open('x', encoding='utf-8'):
            pass
    except BaseException as error:
        try:
            run.mark('quarantined', 'vm-start-failed')
        except (OSError, ValueError):
            pass
        if not isinstance(error, Exception) or isinstance(error, AssertionError):
            raise
        raise LifecycleError('vm-start-failed') from None
    vm = Vm(run, timeout)
    vm.state = state
    if lab is not None and (getattr(lab, 'journal_full', False) or getattr(lab, 'lockdown', False)) and lab.role(run) == 'test':
        # The whole journal of the service (or the multi-boot Lockdown collection) comes back in one reply.
        vm.qga_line_limit = DIAGNOSTIC_LINE_LIMIT
    vm.vm_uuid = plan['uuid']
    vm.wire = f'{lab.role(run)}-wire' if lab is not None else None
    vm._l2_media = media
    run._lease._active.add(vm)
    try:
        run.mark('starting')
        vm._event('start', 'intent', teardown=True)
        vm.control_lock = lock_run(run.directory)
        vm.stderr = StderrSink(resource_path(run.directory, 'qemu-stderr.log'), run._identity[2])
        # QEMU listens and the controller connects, so the channels outlive the controller.
        argv = [*plan['argv'], '-S', '-chardev', f'socket,id=control,path={sockets["qmp-socket"]},server=on,wait=off',
                '-mon', 'chardev=control,mode=control']
        descriptors = []
        if lab is not None:
            network_argv, network_fd = lab.network(run, adapter=windows)
            if windows:
                assert isinstance(image, WindowsImageDescriptor)
                # The image's own adapter takes the wire; the guest's addresses are set in it during the run.
                try:
                    argv = windows_run.join_wire(argv, image.facts()['mac'])
                except ValueError as error:
                    raise LifecycleError(str(error)) from None
            base_argv = list(argv)
            argv += network_argv
            descriptors.append(network_fd)
        else:
            base_argv = list(argv)
        qga_argv = []
        if config.qga:
            vm.qga_path = sockets['qga-socket']
            qga_argv = ['-chardev', f'socket,id=guestagent,path={vm.qga_path},server=on,wait=off',
                        '-device', plan['windows_run']['qga_device'] if windows else 'virtio-serial-pci,id=guestserial',
                        '-device', 'virtserialport,bus=guestserial.0,chardev=guestagent,name=org.qemu.guest_agent.0']
            argv += qga_argv
            resource_path(run.directory, 'qga-observations.jsonl').touch(exist_ok=False)
            resource_path(run.directory, 'job-evidence.jsonl').touch(exist_ok=False)
        run._read()
        if media is not None:
            verify_media(media)
        if windows:
            assert isinstance(config, WindowsQemuConfig)
            assert tpm_socket is not None
            # QEMU connects to the TPM while it starts, so the TPM goes first.
            vm._start_swtpm(plan['windows_run']['swtpm_argv'], config.swtpm, tpm_socket)
        # umask 0177: QEMU creates the sockets owner read-write only.
        vm.process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.PIPE, shell=False, close_fds=True, bufsize=0,
                                      pass_fds=tuple(descriptors), start_new_session=True, umask=0o177)
        if lab is not None and getattr(lab, 'reconnectable', False):
            lab.release_child(run)
        vm.stderr.start(vm.process.stderr)
        run.register(_identity(vm.process, config.executable))
        vm._processes['qemu'] = vm.process
        vm._launch = dict(
            base_argv=base_argv, qmp_socket=sockets['qmp-socket'], qga_socket=sockets.get('qga-socket'),
            qga_argv=qga_argv, config=config, windows=windows,
            swtpm_argv=plan['windows_run']['swtpm_argv'] if windows else None,
            swtpm_executable=config.swtpm if isinstance(config, WindowsQemuConfig) else None,
            tpm_socket=tpm_socket, lab=lab)
        stream = _open_control(sockets['qmp-socket'], timeout, vm._alive)
        vm.launch_sockets.append(stream)
        vm.qmp = vm._new_qmp(stream)
        vm.launch_sockets.remove(stream)
        vm.qmp.handshake(timeout)
        if vm.qmp.command('query-uuid', timeout) != {'UUID': plan['uuid']}:
            raise LifecycleError('qmp-uuid-mismatch')
        kvm = vm.qmp.command('query-kvm', timeout)
        if type(kvm) is not dict or kvm.get('enabled') is not True or kvm.get('present') is not True:
            raise LifecycleError('qmp-kvm-not-enabled')
        if vm.status()['status'] != 'prelaunch':
            raise LifecycleError('qmp-initial-state-mismatch')
        if config.qga:
            vm._new_qga()
        state.update('identities', vm_uuid=plan['uuid'])
        run.mark('running')
        vm._event('start', 'qmp-ready-paused', teardown=True)
        return vm
    except BaseException as error:
        try:
            vm.close()
        except BaseException:
            pass
        try:
            if not vm.completed:
                vm._event('start', 'interrupted' if not isinstance(error, Exception) else 'error',
                      teardown=True)
        except (OSError, ValueError):
            pass
        try:
            run.mark('quarantined', 'vm-start-failed')
        except (OSError, ValueError):
            pass
        if not isinstance(error, Exception) or isinstance(error, AssertionError):
            raise
        raise LifecycleError('vm-start-failed', vm) from None
    finally:
        if vm.process is None and not vm.completed:
            # Nothing was spawned, so nothing can still need the lock.
            vm._release_control_lock()
