#!/usr/bin/env python3
"""Owned, bounded and serialized Cargo runner for PULCHRA local work."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Iterator, Sequence
import uuid

GIB = 1024**3
DEFAULT_QUOTA_GIB = 60
DEFAULT_MIN_FREE_GIB = 15
ROOT_MARKER = ".pulchra-cargo-cache-v1.json"
LANE_MARKER = ".pulchra-cargo-lane-v1.json"
TARGET_SENTINEL = "PULCHRA_TRACKED_CARGO_TARGET_GUARD_V1\n"
LANE_TOOLCHAINS = {
    "stable": "1.97.1",
    "msrv": "1.95.0",
    "nightly": "nightly-2026-08-01",
}
ROOT_ALLOWED = {ROOT_MARKER, ".cargo-guard.lock", *LANE_TOOLCHAINS}
SKIP_DIRS = {".git", "node_modules", ".angular", "dist", "coverage"}
ACTIVE_TEXT_SUFFIXES = { ".ps1", ".sh", ".yml", ".yaml"}
CARGO_TARGET_ASSIGNMENT = re.compile(r"(?i)(?:CARGO_TARGET_DIR|CARGO_BUILD_TARGET_DIR)\s*(?:=|:)")
DIRECT_CARGO_BUILD = re.compile(
    r"(?i)(?:^\s*|[;&|]\s*)(?:&\s*)?(?:cargo(?:\.exe)?(?:\s+\+\S+)?|"
    r"rustup\s+run\s+\S+\s+cargo)\s+"
    r"(?:build|check|test|clippy|doc|run|bench|install|clean|rustc)(?:\s|$)"
)
WORKFLOW_COMPILE = re.compile(
    r"(?i)\b(?:cargo(?:\s+\+\S+)?|rustup\s+run\s+\S+\s+cargo)\s+"
    r"(?:build|check|test|clippy|doc|run|fuzz|rustc|bench)(?:\s|$)"
)
WORKFLOW_CARGO_ACTIONS = ("Swatinem/rust-cache@", "taiki-e/install-action@")


class GuardError(RuntimeError):
    pass


class ProcessReapError(GuardError):
    """The complete compiler descendant family could not be proven absent."""


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def cache_root() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise GuardError("LOCALAPPDATA is unavailable")
        cache_base = Path(base) / "PulchraProtocol" / "build-cache"
    else:
        cache_base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) \
            / "pulchra-protocol" / "build-cache"
    checkout = hashlib.sha256(str(repo_root().resolve()).encode("utf-8")).hexdigest()[:24]
    return (cache_base / checkout).resolve(strict=False)


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve(strict=False).relative_to(parent.resolve(strict=False))
        return True
    except ValueError:
        return False


def is_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(
        attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def reject_reparse_ancestors(path: Path) -> None:
    current = path.absolute()
    existing: list[Path] = []
    while True:
        if current.exists() or current.is_symlink():
            existing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for candidate in reversed(existing):
        if is_reparse(candidate):
            raise GuardError(f"reparse/symlink path is forbidden: {candidate}")


def synchronized_roots(root: Path) -> list[Path]:
    roots: set[Path] = set()
    for name in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
        value = os.environ.get(name)
        if value:
            roots.add(Path(value).expanduser().resolve(strict=False))
    for ancestor in (root, *root.parents):
        if ancestor.name.casefold().startswith("onedrive"):
            roots.add(ancestor.resolve(strict=False))
    return sorted(roots, key=str)


def validate_external_path(path: Path, root: Path, purpose: str) -> Path:
    reject_reparse_ancestors(path)
    resolved = path.resolve(strict=False)
    if any(is_within(resolved, item) for item in [root.resolve(), *synchronized_roots(root)]):
        raise GuardError(f"{purpose} must be outside protected storage: {resolved}")
    if resolved.parent == resolved:
        raise GuardError(f"{purpose} cannot be a filesystem root")
    return resolved


def parse_positive_gib(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise GuardError(f"{name} must be a whole number of GiB") from exc
    if value < 1:
        raise GuardError(f"{name} must be at least 1 GiB")
    return value


def configured_limits() -> tuple[int, int]:
    quota = parse_positive_gib("PULCHRA_CARGO_CACHE_QUOTA_GIB", DEFAULT_QUOTA_GIB)
    reserve = parse_positive_gib("PULCHRA_MIN_FREE_GIB", DEFAULT_MIN_FREE_GIB)
    if quota > DEFAULT_QUOTA_GIB:
        raise GuardError(
            f"PULCHRA_CARGO_CACHE_QUOTA_GIB may only tighten the {DEFAULT_QUOTA_GIB} GiB limit"
        )
    if reserve < DEFAULT_MIN_FREE_GIB:
        raise GuardError(
            f"PULCHRA_MIN_FREE_GIB may only tighten the {DEFAULT_MIN_FREE_GIB} GiB reserve"
        )
    return quota * GIB, reserve * GIB


def atomic_json(path: Path, value: dict[str, str | int]) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    data = json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    with temporary.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def root_identity(root: Path) -> str:
    return hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()


def initialize_or_load_cache(cache: Path, root: Path) -> str:
    cache = validate_external_path(cache, root, "build cache")
    if not cache.exists():
        cache.mkdir(parents=True, exist_ok=False)
        owner = str(uuid.uuid4())
        atomic_json(cache / ROOT_MARKER, {
            "schema": 1,
            "application": "pulchra-protocol-cargo-guard",
            "owner": owner,
            "repository": root_identity(root),
            "canonical_path": str(cache),
        })
        return owner
    if not cache.is_dir() or is_reparse(cache):
        raise GuardError(f"cache root is not an owned regular directory: {cache}")
    marker = cache / ROOT_MARKER
    if not marker.is_file() or is_reparse(marker):
        raise GuardError(f"existing cache has no ownership marker; refusing to adopt {cache}")
    try:
        value = json.loads(marker.read_text(encoding="utf-8"))
        owner = str(uuid.UUID(value["owner"]))
    except (OSError, KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise GuardError(f"invalid cache ownership marker: {marker}") from exc
    expected = {
        "schema": 1,
        "application": "pulchra-protocol-cargo-guard",
        "owner": owner,
        "repository": root_identity(root),
        "canonical_path": str(cache),
    }
    if value != expected:
        raise GuardError(f"cache ownership marker does not match this checkout: {marker}")
    unknown = {entry.name for entry in cache.iterdir()} - ROOT_ALLOWED
    if unknown:
        raise GuardError(f"unknown data in managed cache root: {sorted(unknown)}")
    return owner


def validate_lane(cache: Path, target: Path, lane: str, owner: str) -> None:
    expected = cache.resolve() / lane
    if target.resolve(strict=False) != expected or target.parent.resolve() != cache.resolve():
        raise GuardError(f"lane escaped managed cache: {target}")
    if not target.is_dir() or is_reparse(target):
        raise GuardError(f"lane is not a regular owned directory: {target}")
    marker = target / LANE_MARKER
    if not marker.is_file() or is_reparse(marker):
        raise GuardError(f"lane ownership marker is missing: {target}")
    try:
        value = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardError(f"invalid lane ownership marker: {marker}") from exc
    if value != {"schema": 1, "owner": owner, "lane": lane}:
        raise GuardError(f"lane ownership mismatch: {target}")


def ensure_lane(cache: Path, lane: str, owner: str) -> Path:
    target = cache / lane
    if not target.exists():
        target.mkdir()
        atomic_json(target / LANE_MARKER, {"schema": 1, "owner": owner, "lane": lane})
    validate_lane(cache, target, lane, owner)
    return target


def safe_remove_tree(path: Path) -> None:
    if is_reparse(path):
        raise GuardError(f"refusing to traverse reparse/symlink lane: {path}")
    with os.scandir(path) as entries:
        for entry in entries:
            child = Path(entry.path)
            if entry.is_symlink() or is_reparse(child):
                child.unlink()
            elif entry.is_dir(follow_symlinks=False):
                safe_remove_tree(child)
            else:
                child.unlink()
    path.rmdir()


def remove_owned_lane(cache: Path, lane: str, owner: str) -> None:
    target = cache / lane
    if not target.exists():
        return
    validate_lane(cache, target, lane, owner)
    safe_remove_tree(target)


def tree_size(path: Path) -> int:
    total = 0
    if not path.exists():
        return total
    for current, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = [name for name in dirs if not is_reparse(Path(current, name))]
        for name in files:
            try:
                total += Path(current, name).lstat().st_size
            except (FileNotFoundError, PermissionError):
                pass
    return total


@contextlib.contextmanager
def exclusive_lock(path: Path, timeout_seconds: int) -> Iterator[None]:
    handle = path.open("a+b")
    handle.seek(0, os.SEEK_END)
    if handle.tell() == 0:
        handle.write(b"0")
        handle.flush()
    deadline = time.monotonic() + timeout_seconds
    acquired = False
    try:
        while not acquired:
            try:
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError:
                if time.monotonic() >= deadline:
                    raise GuardError(f"timed out waiting for Cargo lock: {path}")
                time.sleep(0.1)
        yield
    finally:
        if acquired:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


class ProcessGroup:
    """Own and reap the complete compiler process family on every exit path."""

    def __init__(self, command: Sequence[str], cwd: Path, env: dict[str, str]):
        options: dict[str, object] = {"cwd": cwd, "env": env}
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            options["start_new_session"] = True
        self.process = subprocess.Popen(command, **options)
        self.job: int | None = None
        if os.name == "nt":
            try:
                self.job = self._create_windows_job()
            except Exception:
                self._taskkill()
                self.process.wait()
                raise

    def _create_windows_job(self) -> int:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32
        ]
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise GuardError("CreateJobObjectW failed")
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x00002000  # KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            kernel32.CloseHandle(job)
            raise GuardError("SetInformationJobObject failed")
        if not kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(int(self.process._handle))):
            kernel32.CloseHandle(job)
            raise GuardError("AssignProcessToJobObject failed")
        return int(job)

    def _taskkill(self) -> None:
        subprocess.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _posix_group_exists(self) -> bool:
        try:
            os.killpg(self.process.pid, 0)
            return True
        except ProcessLookupError:
            return False

    def _windows_active_processes(self) -> int:
        class Accounting(ctypes.Structure):
            _fields_ = [
                ("TotalUserTime", ctypes.c_longlong), ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", ctypes.c_uint32), ("TotalProcesses", ctypes.c_uint32),
                ("ActiveProcesses", ctypes.c_uint32), ("TotalTerminatedProcesses", ctypes.c_uint32),
            ]
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
        ]
        accounting = Accounting()
        if not kernel32.QueryInformationJobObject(
            ctypes.c_void_p(self.job), 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None
        ):
            raise ProcessReapError("cannot query compiler Job Object descendants")
        return int(accounting.ActiveProcesses)

    def close(self) -> None:
        if os.name == "nt":
            if not self.job:
                self._taskkill()
                raise ProcessReapError("compiler process has no owned Job Object")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            if not kernel32.TerminateJobObject(ctypes.c_void_p(self.job), 75):
                raise ProcessReapError("TerminateJobObject failed")
            try:
                self.process.wait(timeout=15)
                deadline = time.monotonic() + 10
                while self._windows_active_processes() and time.monotonic() < deadline:
                    time.sleep(0.1)
                if self._windows_active_processes():
                    raise ProcessReapError("compiler Job Object descendants remain active")
            finally:
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle(ctypes.c_void_p(self.job))
                self.job = None
            return

        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        deadline = time.monotonic() + 10
        while self._posix_group_exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        if self._posix_group_exists():
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            deadline = time.monotonic() + 10
            while self._posix_group_exists() and time.monotonic() < deadline:
                time.sleep(0.1)
        if self._posix_group_exists() or self.process.poll() is None:
            raise ProcessReapError("compiler process group absence could not be proven")


def reject_overrides(arguments: Sequence[str]) -> None:
    if os.environ.get("CARGO_TARGET_DIR") is not None:
        raise GuardError("inherited CARGO_TARGET_DIR is forbidden")
    if os.environ.get("CARGO_BUILD_TARGET_DIR") is not None:
        raise GuardError("inherited CARGO_BUILD_TARGET_DIR is forbidden")
    lowered = [item.casefold() for item in arguments]
    for index, item in enumerate(lowered):
        if item == "clean":
            raise GuardError("cargo clean is forbidden; use cargo-guard clean")
        if item == "--target-dir" or item.startswith("--target-dir="):
            raise GuardError("Cargo --target-dir override is forbidden")
        if item == "--config" or item.startswith("--config="):
            raise GuardError("Cargo --config is forbidden in guarded builds")


def cargo_command(lane: str, arguments: Sequence[str]) -> list[str]:
    toolchain = LANE_TOOLCHAINS[lane]
    return ["rustup", "run", toolchain, "cargo", *arguments]


def bounded_process(command: Sequence[str], cwd: Path, env: dict[str, str], cache: Path,
                    poll_seconds: float) -> int:
    quota, reserve = configured_limits()
    initial_size = tree_size(cache)
    free_start = shutil.disk_usage(cache).free
    if initial_size >= quota:
        raise GuardError("managed cache is already at or above quota")
    if free_start <= reserve:
        raise GuardError("free space is already at or below reserve")
    family: ProcessGroup | None = None
    violation: str | None = None
    code = 75
    last_exact = time.monotonic()
    try:
        family = ProcessGroup(command, cwd, env)
        while family.process.poll() is None:
            time.sleep(poll_seconds)
            free_now = shutil.disk_usage(cache).free
            conservative = initial_size + max(0, free_start - free_now)
            if free_now <= reserve:
                violation = "free-space reserve reached"
            elif conservative >= quota:
                violation = "cache growth quota reached"
            elif time.monotonic() - last_exact >= 15:
                if tree_size(cache) >= quota:
                    violation = "exact cache quota reached"
                last_exact = time.monotonic()
            if violation:
                break
        if not violation:
            code = family.process.wait()
            if tree_size(cache) >= quota:
                violation = "post-run cache quota reached"
    except BaseException as exc:
        violation = f"monitor/process failure: {exc}"
    finally:
        if family is not None:
            family.close()
    if violation:
        raise GuardError(violation)
    return code


def bounded_cargo(lane: str, arguments: Sequence[str], cache: Path, target: Path,
                  poll_seconds: float) -> int:
    reject_overrides(arguments)
    root = repo_root()
    cwd = Path.cwd().resolve()
    if not is_within(cwd, root):
        raise GuardError(f"working directory must be within {root}")
    env = os.environ.copy()
    # SQLCipher's vendored OpenSSL needs native Windows Perl (Git's MSYS Perl
    # cannot configure the MSVC target). Honor an explicit PERL first.
    if os.name == "nt" and not env.get("PERL"):
        tool_roots = [Path(env["LOCALAPPDATA"]) / "PulchraProtocol" / "tools"] if env.get("LOCALAPPDATA") else []
        for tool_root in (*tool_roots, root / ".tools", root.parent / ".tools"):
            candidates = sorted(tool_root.glob("strawberry-perl-*/perl/bin/perl.exe"), reverse=True)
            if candidates:
                reject_reparse_ancestors(candidates[0])
                env["PERL"] = str(candidates[0].resolve())
                break
    # Release binaries must not embed the builder's home or checkout paths.
    if "--release" in arguments:
        encoded = env.get("CARGO_ENCODED_RUSTFLAGS")
        flags = encoded.split("\x1f") if encoded is not None else env.get("RUSTFLAGS", "").split()
        # Match release.py before path remapping so verification reuses its artifacts.
        if flags[-2:] != ["-D", "warnings"]:
            flags.extend(["-D", "warnings"])
        paths = [Path.home(), Path(env.get("CARGO_HOME", Path.home() / ".cargo")), root]
        for source, replacement in zip(paths, ("/build/home", "/build/cargo", "/build/source")):
            for prefix in dict.fromkeys((str(source), source.as_posix())):
                flags.append(f"--remap-path-prefix={prefix}={replacement}")
        if os.name == "nt":
            # Make the PE timestamp content-derived. Pass this through rustc
            # so Cargo also invalidates cached binaries linked in clock mode.
            flags.append("-Clink-arg=/Brepro")
            # MSVC needs deterministic mode for /pathmap to rewrite __FILE__.
            native_flags = env.get("AWS_LC_SYS_CFLAGS", env.get("CFLAGS", ""))
            mapping = subprocess.list2cmdline([f"/pathmap:{Path.home()}=/build/home"])
            env["AWS_LC_SYS_CFLAGS"] = native_flags + " /experimental:deterministic " + mapping
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    env.pop("CARGO_BUILD_TARGET_DIR", None)
    env["CARGO_TARGET_DIR"] = str(target)
    print(
        f"cargo-guard: lane={lane} toolchain={LANE_TOOLCHAINS[lane]} target={target}",
        file=sys.stderr,
        flush=True,
    )
    return bounded_process(cargo_command(lane, arguments), cwd, env, cache, poll_seconds)


def cargo_lock_roots(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS and not name.startswith("target")
                   and not name.startswith(".target") and not is_reparse(Path(current, name))]
        if "Cargo.lock" in files:
            found.append(Path(current))
    return sorted(found, key=str)


def sentinel_problems(root: Path) -> list[str]:
    problems: list[str] = []
    for workspace in cargo_lock_roots(root):
        sentinel = workspace / "target"
        if not sentinel.is_file() or is_reparse(sentinel):
            problems.append(f"missing tracked regular target sentinel: {sentinel.relative_to(root)}")
        elif sentinel.read_text(encoding="utf-8") != TARGET_SENTINEL:
            problems.append(f"invalid target sentinel: {sentinel.relative_to(root)}")
        elif os.environ.get("GITHUB_ACTIONS") == "true":
            tracked = subprocess.run(
                ["git", "ls-files", "--error-unmatch", "--", str(sentinel.relative_to(root))],
                cwd=root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if tracked.returncode != 0:
                problems.append(f"target sentinel is not tracked: {sentinel.relative_to(root)}")
    return problems


def active_policy_paths(root: Path) -> Iterator[Path]:
    # Enforce executable policy directly. Prose is not a build input.
    scopes = [root / "research", root / "tools" / "verification",
              root / "tools" / "performance", root / "release" / "scripts"]
    for scope in scopes:
        if scope.exists():
            for path in scope.rglob("*"):
                if path.is_file() and path.suffix.casefold() in ACTIVE_TEXT_SUFFIXES:
                    yield path


def text_policy_problems(root: Path) -> list[str]:
    problems: list[str] = []
    for path in active_policy_paths(root):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if CARGO_TARGET_ASSIGNMENT.search(line) or DIRECT_CARGO_BUILD.search(line):
                problems.append(f"{path.relative_to(root)}:{number}: {line.strip()}")
    return problems


def workflow_job_blocks(path: Path) -> Iterator[tuple[str, list[str]]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        jobs_index = next(index for index, line in enumerate(lines) if line == "jobs:")
    except StopIteration:
        return
    starts: list[tuple[int, str]] = []
    job_pattern = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
    for index in range(jobs_index + 1, len(lines)):
        matched = job_pattern.match(lines[index])
        if matched:
            starts.append((index, matched.group(1)))
    for position, (start, name) in enumerate(starts):
        end = starts[position + 1][0] if position + 1 < len(starts) else len(lines)
        yield name, lines[start:end]


def workflow_steps(lines: list[str]) -> list[list[str]]:
    starts = [index for index, line in enumerate(lines) if re.match(r"^\s{6}-\s+", line)]
    result: list[list[str]] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        result.append(lines[start:end])
    return result


def valid_runner_temp_setup(step: list[str]) -> bool:
    text = "\n".join(step)
    return all((
        re.search(r"(?m)^\s+shell:\s*pwsh\s*$", text),
        "$env:RUNNER_TEMP" in text,
        "$env:GITHUB_ENV" in text,
        "GetFullPath" in text,
        re.search(r"Join-Path\s+\$[A-Za-z][A-Za-z0-9]*\s+['\"]pulchra-[A-Za-z0-9_-]+['\"]", text),
        "DirectorySeparatorChar" in text,
        ".StartsWith(" in text,
        re.search(r"CARGO_TARGET_DIR=\$[A-Za-z][A-Za-z0-9]*", text),
        "${{ runner.temp }}" not in text,
        "github.workspace" not in text,
    ))


def workflow_policy_problems(root: Path) -> list[str]:
    problems: list[str] = []
    workflow_root = root / ".github" / "workflows"
    if not workflow_root.exists():
        return problems
    for path in sorted([*workflow_root.glob("*.yml"), *workflow_root.glob("*.yaml")]):
        for job, lines in workflow_job_blocks(path):
            steps = workflow_steps(lines)
            sensitive_indices = [
                index for index, step in enumerate(steps)
                if any(WORKFLOW_COMPILE.search(line) for line in step)
                or any(action in "\n".join(step) for action in WORKFLOW_CARGO_ACTIONS)
            ]
            if not sensitive_indices:
                continue
            label = f"{path.relative_to(root)}:{job}"
            if any(re.match(r"^\s+CARGO_TARGET_DIR:\s*", line) for line in lines):
                problems.append(f"{label}: job-level CARGO_TARGET_DIR is forbidden")
            if any("${{ runner.temp }}" in line or "github.workspace }}/.." in line for line in lines):
                problems.append(f"{label}: expression-based Cargo target path is forbidden")
            setup_indices = [index for index, step in enumerate(steps) if valid_runner_temp_setup(step)]
            if not setup_indices:
                problems.append(f"{label}: missing canonical pwsh RUNNER_TEMP Cargo setup")
            elif min(setup_indices) >= min(sensitive_indices):
                problems.append(f"{label}: Cargo target setup occurs after a Cargo-sensitive step")
            for line in lines:
                lowered = line.casefold()
                if "target-ci" in lowered or re.search(r"(?<![\w$])target[/\\]", lowered):
                    problems.append(f"{label}: repository-local Cargo target reference: {line.strip()}")
            for step in [step for step in steps if "Swatinem/rust-cache@" in "\n".join(step)]:
                if not any(re.match(r"^\s+cache-targets:\s*false\s*$", item) for item in step):
                    problems.append(f"{label}: rust-cache must set cache-targets: false")
                if any(re.match(r"^\s+workspaces:\s*", item) for item in step):
                    problems.append(f"{label}: rust-cache target/workspace mapping is forbidden")
            if path.name == "relay-package.yml":
                expected = '"$CARGO_TARGET_DIR/release/pulchra-relay"'
                if not any(expected in line for line in lines):
                    problems.append(f"{label}: relay artifact must come from $CARGO_TARGET_DIR")
    return problems


def validate_relative(relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise GuardError(f"path must be a contained relative path: {relative}")
    return path


def contained_child(parent: Path, relative: str, require_regular: bool = False) -> Path:
    relative_path = validate_relative(relative)
    child = parent.joinpath(relative_path)
    if not is_within(child, parent):
        raise GuardError(f"path escaped parent: {relative}")
    current = parent
    for part in relative_path.parts:
        current /= part
        if current.exists() and is_reparse(current):
            raise GuardError(f"reparse/symlink path is forbidden: {current}")
    if require_regular and (not child.is_file() or is_reparse(child)):
        raise GuardError(f"artifact is not a regular file: {child}")
    return child


def owned_context(timeout: int) -> tuple[Path, str, contextlib.AbstractContextManager[None]]:
    root = repo_root()
    cache = cache_root()
    owner = initialize_or_load_cache(cache, root)
    return cache, owner, exclusive_lock(cache / ".cargo-guard.lock", timeout)


def run_command(args: argparse.Namespace) -> int:
    cache, owner, lock = owned_context(args.lock_timeout)
    with lock:
        owner = initialize_or_load_cache(cache, repo_root())
        target = ensure_lane(cache, args.lane, owner)
        try:
            return bounded_cargo(args.lane, args.cargo_args, cache, target, args.poll_seconds)
        except ProcessReapError:
            # Preserve the lane for diagnosis: deletion is unsafe while any
            # descendant may still hold or mutate its files.
            raise
        except BaseException:
            remove_owned_lane(cache, args.lane, owner)
            raise


def path_command(args: argparse.Namespace) -> int:
    cache, owner, lock = owned_context(30)
    with lock:
        owner = initialize_or_load_cache(cache, repo_root())
        target = ensure_lane(cache, args.lane, owner)
        value = contained_child(target, args.relative) if args.relative else target
        print(value.resolve(strict=False))
    return 0


def clean_command(args: argparse.Namespace) -> int:
    cache = validate_external_path(cache_root(), repo_root(), "build cache")
    if not cache.exists():
        raise GuardError("managed cache does not exist")
    owner = initialize_or_load_cache(cache, repo_root())
    lanes = list(LANE_TOOLCHAINS) if args.all_owned else [args.lane]
    with exclusive_lock(cache / ".cargo-guard.lock", 30):
        owner = initialize_or_load_cache(cache, repo_root())
        for lane in lanes:
            remove_owned_lane(cache, lane, owner)
    return 0


def recover_orphaned_lane_command(args: argparse.Namespace) -> int:
    """Remove only a fixed lane whose marker was lost during guarded cleanup."""
    cache = validate_external_path(cache_root(), repo_root(), "build cache")
    if not cache.exists():
        raise GuardError("managed cache does not exist")
    owner = initialize_or_load_cache(cache, repo_root())
    if args.confirm_owner != owner:
        raise GuardError("confirmed owner does not match this checkout's cache")
    with exclusive_lock(cache / ".cargo-guard.lock", 30):
        owner = initialize_or_load_cache(cache, repo_root())
        if args.confirm_owner != owner:
            raise GuardError("confirmed owner changed while acquiring the cache lock")
        target = cache / args.lane
        expected = cache.resolve() / args.lane
        if target.resolve(strict=False) != expected or target.parent.resolve() != cache.resolve():
            raise GuardError(f"lane escaped managed cache: {target}")
        if not target.exists():
            raise GuardError(f"orphaned lane does not exist: {target}")
        if not target.is_dir() or is_reparse(target):
            raise GuardError(f"orphaned lane is not a regular directory: {target}")
        marker = target / LANE_MARKER
        if marker.exists() or marker.is_symlink():
            raise GuardError("lane has an ownership marker; use cargo-guard clean instead")
        safe_remove_tree(target)
    return 0


def snapshot_command(args: argparse.Namespace) -> int:
    output = validate_external_path(Path(args.output).expanduser(), repo_root(), "snapshot output")
    if output.exists():
        raise GuardError(f"snapshot output must not exist: {output}")
    mappings: list[tuple[str, str]] = []
    for item in args.artifact:
        if "=" not in item:
            raise GuardError(f"artifact mapping requires source=destination: {item}")
        source, destination = item.split("=", 1)
        validate_relative(source)
        validate_relative(destination)
        mappings.append((source, destination))
    if not mappings:
        raise GuardError("at least one --artifact mapping is required")
    candidate_cache = validate_external_path(cache_root(), repo_root(), "build cache")
    if is_within(output, candidate_cache) or is_within(candidate_cache, output):
        raise GuardError("snapshot output must not overlap the managed cache or lock")
    cache, owner, lock = owned_context(args.lock_timeout)
    with lock:
        owner = initialize_or_load_cache(cache, repo_root())
        if args.fresh:
            remove_owned_lane(cache, args.lane, owner)
        target = ensure_lane(cache, args.lane, owner)
        staging = output.with_name(f".{output.name}.pulchra-snapshot-{uuid.uuid4().hex}")
        staging_created = False
        descendants_reaped = True
        try:
            try:
                code = bounded_cargo(args.lane, args.cargo_args, cache, target, args.poll_seconds)
            except ProcessReapError:
                descendants_reaped = False
                raise
            if code != 0:
                return code
            sources = [(contained_child(target, source, True), destination) for source, destination in mappings]
            output.parent.mkdir(parents=True, exist_ok=True)
            reject_reparse_ancestors(output.parent)
            staging.mkdir(exist_ok=False)
            staging_created = True
            for source, destination in sources:
                target_file = contained_child(staging, destination)
                target_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target_file)
            os.replace(staging, output)
            staging_created = False
            return 0
        finally:
            if descendants_reaped:
                remove_owned_lane(cache, args.lane, owner)
            if staging_created and staging.exists():
                safe_remove_tree(staging)


def policy_command() -> int:
    problems = (
        sentinel_problems(repo_root())
        + text_policy_problems(repo_root())
        + workflow_policy_problems(repo_root())
    )
    if problems:
        print("cargo-guard policy violations:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print("cargo-guard policy: PASS")
    return 0


def status_command() -> int:
    problems = sentinel_problems(repo_root())
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1
    cache = cache_root()
    if not cache.exists():
        print(f"cache: {cache} (not initialized)")
        return 0
    owner = initialize_or_load_cache(cache, repo_root())
    print(f"cache: {cache}")
    for lane in LANE_TOOLCHAINS:
        target = cache / lane
        if target.exists():
            validate_lane(cache, target, lane, owner)
        print(f"{lane}: {tree_size(target) / GIB:.2f} GiB")
    return 0


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--lane", choices=LANE_TOOLCHAINS, default="stable")
    run.add_argument("--lock-timeout", type=int, default=1800)
    run.add_argument("--poll-seconds", type=float, default=2)
    run.add_argument("cargo_args", nargs=argparse.REMAINDER)
    path = commands.add_parser("path")
    path.add_argument("--lane", choices=LANE_TOOLCHAINS, default="stable")
    path.add_argument("--relative")
    clean = commands.add_parser("clean")
    choice = clean.add_mutually_exclusive_group(required=True)
    choice.add_argument("--lane", choices=LANE_TOOLCHAINS)
    choice.add_argument("--all-owned", action="store_true")
    recover = commands.add_parser("recover-orphaned-lane")
    recover.add_argument("--lane", choices=LANE_TOOLCHAINS, required=True)
    recover.add_argument("--confirm-owner", required=True)
    snapshot = commands.add_parser("snapshot")
    snapshot.add_argument("--lane", choices=LANE_TOOLCHAINS, default="stable")
    snapshot.add_argument("--fresh", action="store_true", required=True)
    snapshot.add_argument("--output", required=True)
    snapshot.add_argument("--artifact", action="append", default=[])
    snapshot.add_argument("--lock-timeout", type=int, default=1800)
    snapshot.add_argument("--poll-seconds", type=float, default=2)
    snapshot.add_argument("cargo_args", nargs=argparse.REMAINDER)
    commands.add_parser("status")
    commands.add_parser("policy")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if hasattr(args, "cargo_args") and args.cargo_args[:1] == ["--"]:
        args.cargo_args = args.cargo_args[1:]
    try:
        if args.command == "run" and not args.cargo_args:
            raise GuardError("provide a Cargo subcommand after --")
        if args.command == "snapshot":
            if not args.cargo_args:
                raise GuardError("provide a Cargo subcommand after --")
        return {"run": run_command, "path": path_command, "clean": clean_command,
                "recover-orphaned-lane": recover_orphaned_lane_command,
                "snapshot": snapshot_command, "status": lambda _args: status_command(),
                "policy": lambda _args: policy_command()}[args.command](args)
    except GuardError as exc:
        print(f"cargo-guard: ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
