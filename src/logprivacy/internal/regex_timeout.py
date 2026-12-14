"""Cross-platform time-bounded execution for standard-library regex searches.

Two strategies bound execution time:

- on POSIX, in the main thread, with no other ``SIGALRM`` user, a private
  real-time alarm interrupts the regex engine in-process;
- everywhere else (Windows, worker threads of web servers, applications that
  own ``SIGALRM``) one persistent isolated Python worker runs the regex and is
  killed and replaced when a deadline expires.

The worker is shared by field-rule regexes and ``CustomRegexRule``; it is
started once per process instead of once per call.
"""

from __future__ import annotations

import atexit
import contextlib
import math
import pickle
import queue
import re
import signal
import struct
import subprocess
import sys
import threading
from collections.abc import Callable
from re import Pattern
from types import FrameType
from typing import IO, Any, TypeVar, cast

from logprivacy.exceptions import InputLimitExceededError

DEFAULT_REGEX_TIMEOUT_SECONDS = 0.25
_WORKER_STARTUP_SECONDS = 10.0
_LIMIT_REGEX_EXECUTION_MS = "regex_execution_ms"
_LIMIT_REGEX_WORKER_STARTUP_MS = "regex_worker_startup_ms"
_LIMIT_REGEX_WORKER_UNAVAILABLE = "regex_worker_unavailable"
_LIMIT_MAX_MATCHES = "max_matches"
_FRAME_HEADER_SIZE = 4

RegexMatchSpan = tuple[int, int, str]

_GetSignal = Callable[[int], Any]
_SetSignal = Callable[[int, Any], Any]
_GetITimer = Callable[[int], tuple[float, float]]
_SetITimer = Callable[[int, float, float], tuple[float, float]]

_GETSIGNAL = cast(_GetSignal, signal.getsignal)
_SET_SIGNAL = cast(_SetSignal, signal.signal)
_SIGALRM = cast(int | None, getattr(signal, "SIGALRM", None))
_ITIMER_REAL = cast(int | None, getattr(signal, "ITIMER_REAL", None))
_GETITIMER = cast(_GetITimer | None, getattr(signal, "getitimer", None))
_SETITIMER = cast(_SetITimer | None, getattr(signal, "setitimer", None))

_WORKER_CODE = r"""
import pickle
import re
import struct
import sys


def read_exact(stream, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


stdin = sys.stdin.buffer
stdout = sys.stdout.buffer
stdout.write(b"READY\n")
stdout.flush()

while True:
    header = stdin.read(4)
    if not header:
        break
    if len(header) != 4:
        break
    try:
        size = struct.unpack("!I", header)[0]
        payload = read_exact(stdin, size)
        operation, pattern, flags, text, max_matches = pickle.loads(payload)
        compiled = re.compile(pattern, flags)
        if operation == "search":
            response = ("ok", compiled.search(text) is not None)
        else:
            matches = []
            response = None
            for match in compiled.finditer(text):
                if max_matches is not None and len(matches) >= max_matches:
                    response = ("max_matches", None)
                    break
                matches.append((match.start(), match.end(), match.group(0)))
            if response is None:
                response = ("ok", matches)
    except Exception:
        response = ("error", None)
    encoded = pickle.dumps(response, protocol=pickle.HIGHEST_PROTOCOL)
    stdout.write(struct.pack("!I", len(encoded)))
    stdout.write(encoded)
    stdout.flush()
"""


class _RegexExecutionTimeout(Exception):
    """Internal signal used to interrupt the stdlib regex engine."""


class _RegexWorkerUnavailable(Exception):
    """Internal marker for a worker that exited before returning a result."""


class _PersistentRegexWorker:
    """Reuse one isolated Python worker for sequential regex searches."""

    def __init__(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", _WORKER_CODE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        stdin_pipe = process.stdin
        stdout_pipe = process.stdout
        assert stdin_pipe is not None
        assert stdout_pipe is not None

        self._process: subprocess.Popen[bytes] = process
        self._stdin: IO[bytes] = stdin_pipe
        self._stdout: IO[bytes] = stdout_pipe
        self._responses: queue.Queue[bytes | None] = queue.Queue()
        self._request_lock = threading.Lock()
        self._ready = threading.Event()
        self._startup_ok = False
        self._closed = False
        self._reader = threading.Thread(target=self._read_responses, daemon=True)
        self._reader.start()

        if not self._ready.wait(_WORKER_STARTUP_SECONDS):
            self.close()
            raise InputLimitExceededError(
                limit=_LIMIT_REGEX_WORKER_STARTUP_MS,
                maximum=math.ceil(_WORKER_STARTUP_SECONDS * 1_000),
            )
        if not self._startup_ok:
            self.close()
            raise RuntimeError("regex worker failed to start")

    @property
    def is_alive(self) -> bool:
        """Return whether the worker can accept another request."""
        return not self._closed and self._process.poll() is None

    def search(self, pattern: Pattern[str], text: str, *, timeout_seconds: float) -> bool:
        """Run one search while serializing access to the shared worker."""
        status, result = self._request(
            ("search", pattern.pattern, pattern.flags & ~re.DEBUG, text, None),
            timeout_seconds=timeout_seconds,
        )
        if status != "ok" or type(result) is not bool:
            raise RuntimeError("regex worker failed")
        return result

    def finditer(
        self,
        pattern: Pattern[str],
        text: str,
        *,
        max_matches: int | None,
        timeout_seconds: float,
    ) -> list[RegexMatchSpan]:
        """Return match spans, or raise when ``max_matches`` would be exceeded."""
        status, result = self._request(
            ("finditer", pattern.pattern, pattern.flags & ~re.DEBUG, text, max_matches),
            timeout_seconds=timeout_seconds,
        )
        if status == "max_matches" and max_matches is not None:
            raise InputLimitExceededError(limit=_LIMIT_MAX_MATCHES, maximum=max_matches)
        if status != "ok" or not isinstance(result, list):
            raise RuntimeError("regex worker failed")
        return [_validated_span(item) for item in result]

    def _request(self, request: tuple[object, ...], *, timeout_seconds: float) -> tuple[Any, Any]:
        payload = pickle.dumps(request, protocol=pickle.HIGHEST_PROTOCOL)
        frame = struct.pack("!I", len(payload)) + payload

        with self._request_lock:
            if not self.is_alive:
                raise _RegexWorkerUnavailable
            try:
                self._stdin.write(frame)
                self._stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise _RegexWorkerUnavailable from exc

            try:
                encoded = self._responses.get(timeout=timeout_seconds)
            except queue.Empty:
                self.close()
                raise _execution_limit_error(timeout_seconds) from None

            if encoded is None:
                raise _RegexWorkerUnavailable
            try:
                status, result = pickle.loads(encoded)
            except Exception as exc:
                raise RuntimeError("regex worker returned an invalid result") from exc
            return status, result

    def close(self) -> None:
        """Stop the worker and release its pipes without waiting indefinitely."""
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(OSError, ValueError):
            self._stdin.close()
        if self._process.poll() is None:
            with contextlib.suppress(OSError):
                self._process.terminate()
            try:
                self._process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    self._process.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    self._process.wait(timeout=0.2)
        with contextlib.suppress(OSError, ValueError):
            self._stdout.close()

    def _read_responses(self) -> None:
        try:
            if self._stdout.readline() != b"READY\n":
                return
            self._startup_ok = True
            self._ready.set()

            while True:
                header = _read_exact(self._stdout, _FRAME_HEADER_SIZE)
                if header is None:
                    return
                size = struct.unpack("!I", header)[0]
                payload = _read_exact(self._stdout, size)
                if payload is None:
                    return
                self._responses.put(payload)
        except (EOFError, OSError, ValueError, struct.error):
            return
        finally:
            self._ready.set()
            self._responses.put(None)


_ACTIVE_WORKER: _PersistentRegexWorker | None = None
_ACTIVE_WORKER_LOCK = threading.Lock()


def regex_search_with_timeout(
    pattern: Pattern[str],
    text: str,
    *,
    timeout_seconds: float = DEFAULT_REGEX_TIMEOUT_SECONDS,
) -> bool:
    """Return whether ``pattern`` matches while enforcing an execution deadline."""
    if _signal_timeout_available():
        return _search_with_signal(pattern, text, timeout_seconds=timeout_seconds)
    return _search_in_worker(pattern, text, timeout_seconds=timeout_seconds)


def regex_finditer_with_timeout(
    pattern: Pattern[str],
    text: str,
    *,
    max_matches: int | None,
    timeout_seconds: float = DEFAULT_REGEX_TIMEOUT_SECONDS,
    use_signal: bool | None = None,
) -> list[RegexMatchSpan]:
    """Return ``(start, end, text)`` spans of all matches within a deadline.

    Raises ``InputLimitExceededError`` with limit ``max_matches`` before more
    than ``max_matches`` spans are materialized, and with limit
    ``regex_execution_ms`` when the deadline expires. ``use_signal`` overrides
    the automatic choice of strategy (used by callers that patch it in tests).
    """
    if use_signal is None:
        use_signal = _signal_timeout_available()
    if use_signal:
        return _finditer_with_signal(
            pattern,
            text,
            max_matches=max_matches,
            timeout_seconds=timeout_seconds,
        )
    return _with_worker(
        lambda worker: worker.finditer(
            pattern,
            text,
            max_matches=max_matches,
            timeout_seconds=timeout_seconds,
        )
    )


def _search_with_signal(
    pattern: Pattern[str],
    text: str,
    *,
    timeout_seconds: float,
) -> bool:
    sigalrm = _SIGALRM
    itimer_real = _ITIMER_REAL
    setitimer = _SETITIMER
    if sigalrm is None or itimer_real is None or setitimer is None:
        return _search_in_worker(pattern, text, timeout_seconds=timeout_seconds)

    def raise_timeout(signum: int, frame: FrameType | None) -> None:
        del signum, frame
        raise _RegexExecutionTimeout

    previous_handler = _GETSIGNAL(sigalrm)
    _SET_SIGNAL(sigalrm, raise_timeout)
    setitimer(itimer_real, timeout_seconds, 0.0)
    try:
        return pattern.search(text) is not None
    except _RegexExecutionTimeout:
        raise _execution_limit_error(timeout_seconds) from None
    finally:
        setitimer(itimer_real, 0.0, 0.0)
        _SET_SIGNAL(sigalrm, previous_handler)


def _finditer_with_signal(
    pattern: Pattern[str],
    text: str,
    *,
    max_matches: int | None,
    timeout_seconds: float,
) -> list[RegexMatchSpan]:
    sigalrm = _SIGALRM
    itimer_real = _ITIMER_REAL
    setitimer = _SETITIMER
    if sigalrm is None or itimer_real is None or setitimer is None:
        return _with_worker(
            lambda worker: worker.finditer(
                pattern,
                text,
                max_matches=max_matches,
                timeout_seconds=timeout_seconds,
            )
        )

    def raise_timeout(signum: int, frame: FrameType | None) -> None:
        del signum, frame
        raise _RegexExecutionTimeout

    previous_handler = _GETSIGNAL(sigalrm)
    _SET_SIGNAL(sigalrm, raise_timeout)
    setitimer(itimer_real, timeout_seconds, 0.0)
    try:
        spans: list[RegexMatchSpan] = []
        for match in pattern.finditer(text):
            if max_matches is not None and len(spans) >= max_matches:
                raise InputLimitExceededError(limit=_LIMIT_MAX_MATCHES, maximum=max_matches)
            spans.append((match.start(), match.end(), match.group(0)))
        return spans
    except _RegexExecutionTimeout:
        raise _execution_limit_error(timeout_seconds) from None
    finally:
        setitimer(itimer_real, 0.0, 0.0)
        _SET_SIGNAL(sigalrm, previous_handler)


def _search_in_worker(
    pattern: Pattern[str],
    text: str,
    *,
    timeout_seconds: float,
) -> bool:
    return _with_worker(
        lambda worker: worker.search(pattern, text, timeout_seconds=timeout_seconds)
    )


_R = TypeVar("_R")


def _with_worker(operation: Callable[[_PersistentRegexWorker], _R]) -> _R:
    """Run ``operation`` on the shared worker, replacing it once if it died."""
    if not worker_supported():
        raise InputLimitExceededError(limit=_LIMIT_REGEX_WORKER_UNAVAILABLE, maximum=0)
    for attempt in range(2):
        worker = _get_worker()
        try:
            return operation(worker)
        except _RegexWorkerUnavailable:
            _discard_worker(worker)
            if attempt == 1:
                raise RuntimeError("regex worker failed") from None
    raise AssertionError("unreachable")


def worker_supported() -> bool:
    """Return whether ``sys.executable`` can safely start the isolated worker.

    Frozen applications (PyInstaller, cx_Freeze, py2exe, Nuitka) set
    ``sys.executable`` to the application itself; launching it would start a
    second copy of the application instead of a Python interpreter.
    """
    if not sys.executable:
        return False
    if getattr(sys, "frozen", False):
        return False
    return "__compiled__" not in globals()


def _validated_span(item: object) -> RegexMatchSpan:
    if (
        isinstance(item, tuple)
        and len(item) == 3
        and type(item[0]) is int
        and type(item[1]) is int
        and type(item[2]) is str
    ):
        return item[0], item[1], item[2]
    raise RuntimeError("regex worker returned an invalid result")


def _get_worker() -> _PersistentRegexWorker:
    global _ACTIVE_WORKER
    with _ACTIVE_WORKER_LOCK:
        worker = _ACTIVE_WORKER
        if worker is None or not worker.is_alive:
            if worker is not None:
                worker.close()
            worker = _PersistentRegexWorker()
            _ACTIVE_WORKER = worker
        return worker


def _discard_worker(worker: _PersistentRegexWorker) -> None:
    global _ACTIVE_WORKER
    with _ACTIVE_WORKER_LOCK:
        if _ACTIVE_WORKER is worker:
            _ACTIVE_WORKER = None
    worker.close()


def _shutdown_worker() -> None:
    """Close the shared worker during interpreter shutdown and test cleanup."""
    global _ACTIVE_WORKER
    with _ACTIVE_WORKER_LOCK:
        worker = _ACTIVE_WORKER
        _ACTIVE_WORKER = None
    if worker is not None:
        worker.close()


def _read_exact(stream: IO[bytes], size: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return None
            raise EOFError
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _signal_timeout_available() -> bool:
    """Return whether a private real-time alarm can safely bound this call."""
    sigalrm = _SIGALRM
    itimer_real = _ITIMER_REAL
    getitimer = _GETITIMER
    setitimer = _SETITIMER
    if sigalrm is None or itimer_real is None or getitimer is None or setitimer is None:
        return False
    if threading.current_thread() is not threading.main_thread():
        return False
    if _GETSIGNAL(sigalrm) is not signal.SIG_DFL:
        return False
    remaining, interval = getitimer(itimer_real)
    return remaining == 0 and interval == 0


def _execution_limit_error(timeout_seconds: float) -> InputLimitExceededError:
    return InputLimitExceededError(
        limit=_LIMIT_REGEX_EXECUTION_MS,
        maximum=max(1, math.ceil(timeout_seconds * 1_000)),
    )


atexit.register(_shutdown_worker)
