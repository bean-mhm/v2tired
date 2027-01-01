#!/usr/bin/env python3
"""v2tired keeps a SOCKS proxy on the best working V2Ray config.

it gathers share links from files and URLs, tests and scores configs,
switches the proxy to a working config, and provides a web control panel.
settings live in settings.toml and persistent config data in state.toml.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import collections
import contextlib
import copy
import hmac
import http.server
import json
import logging
import math
import os
import random
import re
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any


from utils import (
    APP_NAME,
    CHECK_MAX_BYTES,
    SETTINGS_PATH,
    INDEX_PATH,
    IS_WINDOWS,
    FONT_FILES,
    FONTS_DIR,
    LOCAL_CONFIGS_PATH,
    LOG_PATH,
    SCRIPT_DIR,
    SEC_PER_MIN,
    SOURCE_MAX_BYTES,
    STATE_PATH,
    VERSION,
    check_environment,
    ensure_ca_bundle,
    ensure_fonts,
    ensure_xray,
    network_is_disconnected,
    replace_file,
    stable_clock_s,
)
from settings import (
    SettingsError,
    DEFAULT_SETTINGS_TEXT,
    Settings,
    Source,
    compile_regex,
    toml_loads,
    load_settings_file,
    parse_settings_text,
    write_text_atomic,
)
from share_links import (
    LINK_PATTERN,
    ShareLinkError,
    extract_share_links,
    parse_share_link,
)
from proxy import (
    FetchCanceled,
    FetchError,
    XrayProcess,
    build_main_config,
    build_test_config,
    cancel_fetch_sockets,
    check_direct_urls,
    clear_tls_contexts,
    connect_host,
    fetch,
    guess_lan_ip,
    kill_all_processes,
    kill_task_processes,
    kill_temporary_processes,
    outbound_from_link,
    pick_free_port,
    verify_response,
)



# logging with an in-memory ring buffer for the control panel

LOG: logging.Logger = logging.getLogger(APP_NAME)
XRAY_LOG: logging.Logger = logging.getLogger(APP_NAME + ".xray")
LOG_LEVEL: str = "info"
LOG_LEVELS: dict = {
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "info": logging.INFO,
    "debug": logging.DEBUG,
}


class RingHandler(logging.Handler):
    """keeps the latest log lines so the control panel can show them."""

    def __init__(self, capacity: int = 3000) -> None:
        super().__init__()
        self.lines: collections.deque = collections.deque(maxlen=capacity)
        self.sequence: int = 0
        self.guard: threading.Lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        text = self.format(record)
        with self.guard:
            self.sequence += 1
            self.lines.append((self.sequence, text))

    def since(self, after: int) -> tuple:
        """return (lines newer than 'after', latest sequence number)."""
        with self.guard:
            fresh = [text for seq, text in self.lines if seq > after]
            return fresh, self.sequence


RING: RingHandler = RingHandler()


class FileLineHandler(logging.Handler):
    """append log lines to a file, keeping at most max_lines of them."""

    def __init__(self, path: str, max_lines: int) -> None:
        super().__init__()
        self.path: str = path
        self.max_lines: int = max_lines
        self.batch: int = max(1, max_lines // 10)
        self.stream: Any = None
        self.count: int = 0
        os.makedirs(
            os.path.dirname(os.path.abspath(self.path)),
            mode=0o700,
            exist_ok=True,
        )
        self._trim(self.max_lines)
        atexit.register(self.close)

    def _trim(self, keep: int) -> None:
        """keep only the newest keep lines of the file."""
        try:
            with open(
                self.path, "r", encoding="utf-8", errors="replace"
            ) as handle:
                lines = handle.readlines()
        except OSError:
            lines = []
        if len(lines) > keep:
            lines = lines[-keep:] if keep > 0 else []
            with open(
                self.path, "w", encoding="utf-8", errors="replace"
            ) as handle:
                handle.writelines(lines)
        self.count = len(lines)
        self.stream = open(
            self.path, "a", encoding="utf-8", errors="replace"
        )

    def emit(self, record: logging.LogRecord) -> None:
        if self.stream is None:
            return
        try:
            if self.count >= self.max_lines:
                self.stream.close()
                self.stream = None
                self._trim(self.max_lines - self.batch)
            self.stream.write(self.format(record) + "\n")
            self.stream.flush()
            self.count += 1
        except OSError:
            self.handleError(record)

    def close(self) -> None:
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        super().close()


class LocalLogFormatter(logging.Formatter):
    """format log levels compactly and timestamps in the local time zone."""

    def format(self, record: logging.LogRecord) -> str:
        formatted_record = copy.copy(record)
        if formatted_record.levelname == "WARNING":
            formatted_record.levelname = "WARN"
        return super().format(formatted_record)

    def formatTime(
        self, record: logging.LogRecord, datefmt: str | None = None
    ) -> str:
        local_time = time.localtime(record.created)

        # build the UTC offset by hand, because %z of strftime may print
        # a time zone name instead of +hhmm on Windows
        offset_s = local_time.tm_gmtoff or 0
        sign = "-" if offset_s < 0 else "+"
        hours, remainder_s = divmod(abs(offset_s), 3600)
        offset_text = "%s%02d%02d" % (sign, hours, remainder_s // 60)
        template = datefmt or "%Y-%m-%d  %H:%M:%S %z"
        return time.strftime(template.replace("%z", offset_text), local_time)


def setup_logging(
    level_name: str, log_file: str | None, log_lines: int
) -> None:
    """install console and ring handlers, plus an optional file handler."""
    global LOG_LEVEL
    if not LOG.handlers:
        formatter = LocalLogFormatter(
            "%(asctime)s  %(levelname)-5s %(message)s",
            "%Y-%m-%d  %H:%M:%S %z",
        )
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(formatter)
        RING.setFormatter(formatter)
        LOG.addHandler(console)
        LOG.addHandler(RING)
        if log_file is not None:
            try:
                file_handler = FileLineHandler(log_file, log_lines)
            except OSError as error:
                print(
                    f"{APP_NAME}: cannot open log file {log_file}: "
                    f"{error}"
                )
            else:
                file_handler.setFormatter(formatter)
                LOG.addHandler(file_handler)
        LOG.propagate = False
    LOG_LEVEL = "warning" if level_name == "warn" else level_name
    LOG.setLevel(LOG_LEVELS[level_name])



# config model and global state


def credibility_window_bonus(recent_credibility_windows: list) -> float:
    """return the share of recorded credibility windows that passed.

    a credibility window passes when the config had at least one check
    in it and all of its checks passed. the count is divided by
    n_credibility_windows, so a young config with fewer completed
    credibility windows earns only a partial bonus. 0 when the count is 0.
    """
    count = settings.n_credibility_windows if settings is not None else 0
    if count <= 0:
        return 0.0

    # only the latest n_credibility_windows credibility windows are counted
    passed = sum(1 for ok in recent_credibility_windows[-count:] if ok)
    return passed / count


def score_value(
    checked: bool,
    ping: float,
    speed: float,
    speed_test_passed: bool,
    recent_credibility_windows: list,
) -> float:
    """the score used for display, sorting and picking the best."""
    check_score = 0.0
    if checked and ping < 999.0:
        check_score = 1.0 / (ping + 1.0)

    speed_score = 0.0
    last_check_failed = checked and ping >= 999.0
    if speed_test_passed and not last_check_failed:
        speed_mib = speed / 1048576.0
        speed_score = speed_mib / (speed_mib + 2.0)

    return (
        check_score + speed_score
        + credibility_window_bonus(recent_credibility_windows)
    )


@dataclass(eq=False)
class Config:
    name: str
    share_link: str
    # completed credibility windows, oldest first, newest last. true means
    # the credibility window had checks and none of them failed. a
    # credibility window with no checks at all counts as failed.
    recent_credibility_windows: list = field(default_factory=list)
    # stable-clock start of the currently open credibility window
    credibility_window_started_at: float = field(
        default_factory=lambda: stable_clock_s()
    )
    credibility_window_checked: bool = False
    credibility_window_failed: bool = False
    # consecutive failed checks, reset by a passed check
    consecutive_fails: int = 0
    ping: float = 999.0
    speed: float = 0.0  # bytes per second
    speed_test_passed: bool = False
    speed_test_attempted: bool = False
    checked: bool = False  # true once a check has finished on this item
    pinned: bool = False
    key: str = ""  # identity used for deduplication
    protocol: str = ""
    address: str = ""  # server as host:port, IPv6 as [host]:port

    def bonus(self) -> float:
        """the share of recorded credibility windows that were fully
        successful."""
        return credibility_window_bonus(self.recent_credibility_windows)

    def score(self) -> float:
        """the score used for display, sorting and picking the best."""
        return score_value(
            self.checked,
            self.ping,
            self.speed,
            self.speed_test_passed,
            self.recent_credibility_windows,
        )


@dataclass
class BlockedConfig:
    name: str
    share_link: str
    key: str
    checked: bool = False
    ping: float = 999.0
    speed: float = 0.0
    speed_test_passed: bool = False
    speed_test_attempted: bool = False
    recent_credibility_windows: list = field(default_factory=list)

    def bonus(self) -> float:
        """the share of recorded credibility windows that were fully
        successful."""
        return credibility_window_bonus(self.recent_credibility_windows)

    def score(self) -> float:
        """the score used for display, sorting and picking the best."""
        return score_value(
            self.checked,
            self.ping,
            self.speed,
            self.speed_test_passed,
            self.recent_credibility_windows,
        )


@dataclass
class DeprivedConfig(BlockedConfig):
    expires_at: float = 0.0


# all mutable state below is guarded by STATE_LOCK
STATE_LOCK: threading.RLock = threading.RLock()
configs: list = []  # list[Config], the global config list
blocked_configs: list = []  # list[BlockedConfig]
deprived_configs: list = []  # list[DeprivedConfig]
auto_select: bool = True
active_key: str | None = None
active_name: str = ""
state_rev: int = 0
state_dirty: bool = False
settings: Settings = None
alerts: list = []  # recent (id, kind, text) shown as toasts
alert_counter: int = 0
network_outage_reported: bool = False
refresh_network_canceled: bool = False
refresh_finalized: bool = False
active_link: str = ""
crisis_until_s: float | None = None
crisis_paused_since_s: float | None = None

# set (stable clock) from the first crisis refresh until a refresh is not a
# crisis: the credibility-window clock, history and failure counts freeze
credibility_windows_frozen_since_s: float | None = None

# changes on every program start; the control panel uses it to notice a
# restart, because the alert ids above start over from 1
BOOT_ID: str = secrets.token_hex(4)


def bump_rev() -> None:
    """mark the shared state as changed (also schedules a save)."""
    global state_rev, state_dirty
    with STATE_LOCK:
        state_rev += 1
        state_dirty = True


def count_noun(
    count: int, singular: str, plural: str | None = None
) -> str:
    """format a count with a singular or plural noun."""
    noun = singular if count == 1 else (plural or singular + "s")
    return f"{count} {noun}"


def count_unit(value: float, singular: str) -> str:
    """format a numeric duration with a singular or plural unit."""
    noun = singular if value == 1 else singular + "s"
    return f"{value:g} {noun}"


def push_alert(kind: str, text: str) -> None:
    """queue a toast for the control panel."""
    global alert_counter
    with STATE_LOCK:
        alert_counter += 1
        alerts.append({"id": alert_counter, "kind": kind, "text": text})
        del alerts[:-20]


def find_config(key: str | None) -> Config | None:
    """look up a config by its dedup key (caller holds STATE_LOCK)."""
    for config in configs:
        if config.key == key:
            return config
    return None


def make_config(link: str) -> Config | None:
    """create a Config from a share link, or None if it is not valid."""
    try:
        parsed = parse_share_link(link)
    except ShareLinkError:
        return None
    return Config(
        name=parsed.name,
        share_link=link.strip(),
        key=parsed.key,
        protocol=parsed.protocol,
        address=parsed.address,
    )


def archive_config(config: Config, archive_type: Any = BlockedConfig) -> Any:
    """copy the fields needed to manage and inspect a removed config."""
    return archive_type(
        name=config.name,
        share_link=config.share_link,
        key=config.key,
        checked=config.checked,
        ping=config.ping,
        speed=config.speed,
        speed_test_passed=config.speed_test_passed,
        speed_test_attempted=config.speed_test_attempted,
        recent_credibility_windows=list(config.recent_credibility_windows),
    )


def expire_deprived_locked(now_ts: float | None = None) -> int:
    """drop expired deprivation records (caller holds STATE_LOCK)."""
    now = time.time() if now_ts is None else now_ts
    before = len(deprived_configs)
    deprived_configs[:] = [
        item for item in deprived_configs if item.expires_at > now
    ]
    return before - len(deprived_configs)


# temporary Xray processes and config checks

STOP: threading.Event = threading.Event()
CANCEL_REFRESH: threading.Event = threading.Event()
WAKE: threading.Event = threading.Event()


# running tasks (refresh and manual checks)

@dataclass
class Task:
    """a cancellable background operation shown in the control panel."""

    id: int
    name: str
    kind: str
    stage: str = ""
    done: int = 0
    total: int = 0
    check_total: int = 0
    cancel_event: threading.Event = field(default_factory=threading.Event)


TASKS: dict = {}  # task id -> Task
TASK_COUNTER: int = 0
CURRENT_TASK: threading.local = threading.local()
refresh_task: Task | None = None


def current_task() -> Task | None:
    """the task running on this thread, if any."""
    return getattr(CURRENT_TASK, "task", None)


def current_cancel_event() -> threading.Event | None:
    """the cancel event of the task running on this thread, if any."""
    task = current_task()
    return task.cancel_event if task is not None else None


@contextlib.contextmanager
def task_context(task: Task | None):
    """make a task current for this thread; None is a no-op."""
    if task is None:
        yield
        return
    previous = current_task()
    CURRENT_TASK.task = task
    try:
        yield
    finally:
        CURRENT_TASK.task = previous


def create_task(name: str, kind: str) -> Task:
    global TASK_COUNTER
    with STATE_LOCK:
        TASK_COUNTER += 1
        task = Task(TASK_COUNTER, name, kind)
        TASKS[task.id] = task
    bump_rev()
    return task


def finish_task(task: Task) -> None:
    global refresh_task
    with STATE_LOCK:
        TASKS.pop(task.id, None)
        if refresh_task is task:
            refresh_task = None
    bump_rev()


def task_stage_text(task: Task) -> str:
    """the current stage, with its progress and the total config count."""
    if task.total <= 0:
        return task.stage
    prefix = task.stage + " " if task.stage else ""
    text = f"{prefix}{task.done}/{task.total}"
    if task.stage == "checking" and task.check_total:
        text += f" ({task.check_total})"
    return text


def tasks_payload_locked() -> list:
    return [
        {
            "id": task.id,
            "name": task.name,
            "stage": task_stage_text(task),
            "done": task.done,
            "total": task.total,
        }
        for task in TASKS.values()
    ]


def cancel_task(task_id: int) -> bool:
    """cancel one running task; false when it already finished."""
    with STATE_LOCK:
        task = TASKS.get(task_id)
        if task is None:
            return False
        task.cancel_event.set()
        if task.kind == "refresh":
            CANCEL_REFRESH.set()
    cancel_fetch_sockets(task.cancel_event)
    kill_task_processes(task.id)
    return True


def aborted(task: Task | None = None) -> bool:
    """true when the program is stopping or the current task was canceled."""
    if STOP.is_set():
        return True
    task = task or current_task()
    if task is not None:
        return task.cancel_event.is_set()
    return CANCEL_REFRESH.is_set()


@contextlib.contextmanager
def temporary_proxy(outbound: dict):
    """run a throwaway Xray for one outbound; yields its SOCKS port."""
    process: XrayProcess | None = None
    error: str | None = "not started"
    for _attempt in range(2):
        port = pick_free_port()
        process = XrayProcess(build_test_config(outbound, port), "temp", True)
        task = current_task()
        process.task_id = task.id if task is not None else None
        error = process.start("127.0.0.1", port, 8.0)
        if error is None:
            break
        process.stop()
        process = None
        if "in use" not in error.lower() and "bind" not in error.lower():
            break
    if process is None:
        raise FetchError(f"temporary xray failed: {error}")
    try:
        yield port
    finally:
        process.stop()


def check_config_link(share_link: str, cfg: Settings) -> tuple | None:
    """check one config; returns (ok, average seconds), or None."""
    if aborted():
        return None
    try:
        outbound = outbound_from_link(share_link, cfg)
        elapsed: list = []
        with temporary_proxy(outbound) as port:
            for item in cfg.check_urls:
                if aborted():
                    return None
                result = fetch(
                    item.url,
                    ("127.0.0.1", port),
                    None,
                    cfg.timeout_sec,
                    cfg.max_redirects,
                    cfg.verify_tls,
                    CHECK_MAX_BYTES,
                    cfg.user_agent,
                    connect_timeout_s=cfg.timeout_sec,
                    cancel_event=current_cancel_event(),
                )
                if not verify_response(item, result):
                    LOG.debug("check failed (verification): %s", item.url)
                    return False, 999.0
                elapsed.append(result.elapsed_s)
        return True, sum(elapsed) / len(elapsed)
    except (FetchError, ShareLinkError) as error:
        if aborted():
            return None
        LOG.debug("check failed: %s", error)
        return False, 999.0


def format_speed(speed: float) -> str:
    """human readable speed in B/s, KiB/s, MiB/s, GiB/s or TiB/s."""
    units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"]
    index = 0
    while speed >= 1024 and index < len(units) - 1:
        speed /= 1024
        index += 1
    return f"%.{max(0, index - 1)}f %s" % (speed, units[index])


def speed_test_config(
    config: Config, cfg: Settings, in_refresh: bool = False
) -> bool | None:
    """download every speed test URL; None when the task was canceled."""
    if aborted():
        return None
    try:
        outbound = outbound_from_link(config.share_link, cfg)
        speeds: list = []
        with temporary_proxy(outbound) as port:
            for item in cfg.speed_test_urls:
                if aborted():
                    return None
                result = fetch(
                    item.url,
                    ("127.0.0.1", port),
                    None,
                    cfg.download_timeout_sec,
                    cfg.max_redirects,
                    cfg.verify_tls,
                    1024**4,
                    cfg.user_agent,
                    connect_timeout_s=cfg.timeout_sec,
                    cancel_event=current_cancel_event(),
                )
                if not verify_response(item, result):
                    raise FetchError(
                        f"speed test response did not match: {item.url}"
                    )
                if result.elapsed_s <= 0:
                    raise FetchError(
                        "speed test returned an invalid duration"
                    )
                speeds.append(len(result.body) / result.elapsed_s)
        speed = sum(speeds) / len(speeds)
    except Exception as error:
        LOG.debug("speed test failed: %s", error)
        if aborted():
            # a canceled task or shutdown is not a failed speed test
            return None
        with STATE_LOCK:
            update_config_score(
                config, cfg, speed_test_passed=False, in_refresh=in_refresh
            )
            bump_rev()
        return False

    with STATE_LOCK:
        update_config_score(
            config, cfg, speed=speed, speed_test_passed=True
        )
        bump_rev()
    return True


# persistent state (state.toml)

def toml_text(value: Any) -> str:
    """render a bool, number or string as a TOML value."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return repr(value if math.isfinite(value) else 0.0)
    if isinstance(value, int):
        return str(value)
    text = str(value)
    text = text.encode("utf-16-le", "surrogatepass").decode(
        "utf-16-le", "replace"
    )
    return json.dumps(text, ensure_ascii=False)


def archive_state_lines(section: str, item: BlockedConfig) -> list:
    """serialize a blocked or deprived config table."""
    lines = [
        "",
        f"[[{section}]]",
        "share_link = " + toml_text(item.share_link),
        "checked = " + toml_text(item.checked),
        "ping = " + toml_text(float(item.ping)),
        "speed = " + toml_text(float(item.speed)),
        "speed_test_passed = " + toml_text(item.speed_test_passed),
        "speed_test_attempted = " + toml_text(
            item.speed_test_attempted
        ),
        "recent_credibility_windows = " + toml_text(
            "".join(
                "1" if ok else "0"
                for ok in item.recent_credibility_windows
            )
        ),
    ]
    if isinstance(item, DeprivedConfig):
        lines.append("expires_at = " + toml_text(float(item.expires_at)))
    return lines


def advance_config_credibility_window(
    config: Config, cfg: Settings, now_s: float | None = None
) -> bool:
    """close every fully elapsed credibility window on one config."""
    now_s = stable_clock_s() if now_s is None else now_s
    limit = cfg.n_credibility_windows
    if limit <= 0:
        changed = (
            bool(config.recent_credibility_windows)
            or config.credibility_window_checked
            or config.credibility_window_failed
        )
        config.recent_credibility_windows.clear()
        config.credibility_window_checked = False
        config.credibility_window_failed = False
        config.credibility_window_started_at = now_s
        return changed

    if credibility_windows_frozen_since_s is not None:
        return False  # the credibility-window clock is paused during an outage

    interval_s = cfg.credibility_window_duration_min * SEC_PER_MIN
    changed = False
    if (
        not math.isfinite(config.credibility_window_started_at)
        or config.credibility_window_started_at <= 0
        or config.credibility_window_started_at > now_s
    ):
        config.credibility_window_started_at = now_s
        changed = True

    elapsed = now_s - config.credibility_window_started_at
    if elapsed < interval_s:
        return changed

    completed = int(elapsed // interval_s)
    # the pending checks belong to the first elapsed credibility window,
    # which passed only if it had checks and none
    # failed. later elapsed credibility windows had no checks observed
    # at all, so they count as failed.
    fresh = [
        config.credibility_window_checked
        and not config.credibility_window_failed
    ]
    fresh.extend([False] * min(completed - 1, limit))
    config.recent_credibility_windows.extend(fresh)
    if len(config.recent_credibility_windows) > limit:
        del config.recent_credibility_windows[:-limit]
    config.credibility_window_checked = False
    config.credibility_window_failed = False
    config.credibility_window_started_at += completed * interval_s
    return True


def advance_all_credibility_windows(
    cfg: Settings, now_s: float | None = None
) -> bool:
    """close elapsed credibility windows for all configs (hold STATE_LOCK)."""
    now_s = stable_clock_s() if now_s is None else now_s
    changed = False
    for config in configs:
        advanced = advance_config_credibility_window(config, cfg, now_s)
        changed = advanced or changed
    return changed


def thaw_credibility_windows_locked() -> bool:
    """resume the credibility-window clock after an outage freeze.

    the frozen time does not count towards a credibility window.
    """
    global credibility_windows_frozen_since_s
    if credibility_windows_frozen_since_s is None:
        return False
    now_s = stable_clock_s()
    paused_s = max(0.0, now_s - credibility_windows_frozen_since_s)
    for config in configs:
        # a config added during the outage only pauses since it was added
        open_s = max(0.0, now_s - config.credibility_window_started_at)
        config.credibility_window_started_at += min(paused_s, open_s)
    credibility_windows_frozen_since_s = None
    bump_rev()
    return True


def end_crisis_and_outage_freeze_locked() -> bool:
    """end crisis mode and thaw the outage freeze (hold STATE_LOCK)."""
    global crisis_until_s, crisis_paused_since_s
    ended = False
    if crisis_until_s is not None:
        crisis_until_s = None
        crisis_paused_since_s = None
        ended = True
    if thaw_credibility_windows_locked():
        ended = True
    return ended


def dump_state_locked() -> str:
    """serialize the persistent state (caller holds STATE_LOCK)."""
    lines = [
        f"# {APP_NAME} state, managed automatically",
        "version = 1",
        "auto_select = " + toml_text(auto_select),
        "active_key = " + toml_text(active_key or ""),
        "active_name = " + toml_text(active_name),
        "active_link = " + toml_text(active_link),
    ]
    if credibility_windows_frozen_since_s is not None:
        lines.append(
            "credibility_windows_frozen_since = "
            + toml_text(float(credibility_windows_frozen_since_s))
        )
    lines.append("")
    for config in configs:
        lines += [
            "",
            "[[configs]]",
            "share_link = " + toml_text(config.share_link),
            "recent_credibility_windows = " + toml_text(
                "".join(
                    "1" if ok else "0"
                    for ok in config.recent_credibility_windows
                )
            ),
            "credibility_window_started_at = " + toml_text(
                float(config.credibility_window_started_at)
            ),
            "credibility_window_checked = " + toml_text(
                config.credibility_window_checked
            ),
            "credibility_window_failed = " + toml_text(
                config.credibility_window_failed
            ),
            "consecutive_fails = " + toml_text(config.consecutive_fails),
            "ping = " + toml_text(float(config.ping)),
            "speed = " + toml_text(float(config.speed)),
            "speed_test_passed = " + toml_text(config.speed_test_passed),
            "speed_test_attempted = " + toml_text(
                config.speed_test_attempted
            ),
            "checked = " + toml_text(config.checked),
            "pinned = " + toml_text(config.pinned),
        ]
    for blocked in blocked_configs:
        lines.extend(archive_state_lines("blocked", blocked))
    for deprived in deprived_configs:
        lines.extend(archive_state_lines("deprived", deprived))
    return "\n".join(lines) + "\n"


FLUSH_LOCK: threading.Lock = threading.Lock()


def flush_state(force: bool = False) -> None:
    """write state.toml if anything changed since the last write."""
    global state_dirty

    # the snapshot is taken inside FLUSH_LOCK, so an older snapshot can
    # never overwrite a newer one (lock order: FLUSH_LOCK, STATE_LOCK)
    with FLUSH_LOCK:
        with STATE_LOCK:
            if not (state_dirty or force):
                return
            state_dirty = False
            text = dump_state_locked()
        try:
            write_text_atomic(STATE_PATH, text)
        except OSError as error:
            LOG.error("cannot write %s: %s", STATE_PATH, error)
            with STATE_LOCK:
                state_dirty = True  # try again on the next save tick


def saver_loop() -> None:
    """background thread saving the state a few seconds after changes."""
    while not STOP.wait(3.0):
        with STATE_LOCK:
            expired = expire_deprived_locked()
            if (
                settings is not None
                and advance_all_credibility_windows(settings)
            ):
                bump_rev()
            if expired:
                bump_rev()
        flush_state()


def restore_archive_item(
    item: dict, archive_type: Any = BlockedConfig
) -> BlockedConfig | None:
    """restore the inspectable fields of a blocked or deprived config."""
    config = make_config(str(item.get("share_link", "")))
    if config is None:
        return None
    try:
        ping = float(item.get("ping", 999.0))
        speed = float(item.get("speed", 0.0))
    except (TypeError, ValueError):
        ping, speed = 999.0, 0.0
    speed_test_passed = bool(item.get("speed_test_passed", False))
    if not math.isfinite(ping) or ping < 0:
        ping = 999.0
    if not math.isfinite(speed) or speed < 0:
        speed = 0.0
        speed_test_passed = False
    history = item.get("recent_credibility_windows", "")
    if isinstance(history, str):
        recorded = [char == "1" for char in history if char in "01"]
        limit = settings.n_credibility_windows
        recent_credibility_windows = recorded[-limit:] if limit else []
    else:
        recent_credibility_windows = []
    values = {
        "name": config.name,
        "share_link": config.share_link,
        "key": config.key,
        "checked": bool(item.get("checked", False)),
        "ping": ping,
        "speed": speed,
        "speed_test_passed": speed_test_passed,
        "speed_test_attempted": bool(
            item.get("speed_test_attempted", False)
        ),
        "recent_credibility_windows": recent_credibility_windows,
    }
    if item.get("speed_test_attempted") is None:
        # older state files had no explicit attempt flag
        values["speed_test_attempted"] = (
            values["speed_test_passed"] or speed > 0
        )
    if values["speed_test_passed"]:
        values["speed_test_attempted"] = True
    if not values["speed_test_passed"]:
        values["speed"] = 0.0
    if archive_type is DeprivedConfig:
        try:
            values["expires_at"] = float(item.get("expires_at", 0.0))
        except (TypeError, ValueError):
            values["expires_at"] = 0.0
        if (
            not math.isfinite(values["expires_at"])
            or values["expires_at"] < 0
        ):
            values["expires_at"] = 0.0
    return archive_type(**values)


def load_state() -> None:
    """restore configs, blocked configs and deprivation records."""
    global auto_select, active_key, active_name, active_link
    global credibility_windows_frozen_since_s
    if not os.path.exists(STATE_PATH):
        return
    try:
        with open(STATE_PATH, encoding="utf-8") as handle:
            raw = handle.read()
        data = toml_loads(raw)
    except (OSError, ValueError, RecursionError) as error:
        backup = STATE_PATH + ".bad"
        LOG.error("state.toml unreadable (%s), moved to %s", error, backup)
        try:
            replace_file(STATE_PATH, backup)
        except OSError:
            pass
        return

    def table_list(key: str) -> list:
        """the tables of one state section, ignoring a malformed value."""
        value = data.get(key, [])
        if not isinstance(value, list):
            LOG.warning("state.toml '%s' is not a list, ignoring it", key)
            return []
        return [item for item in value if isinstance(item, dict)]

    state_changed = False
    with STATE_LOCK:
        auto_select = bool(data.get("auto_select", True))

        # configs, skipping duplicates and anything unparsable
        seen: set = set()
        for item in table_list("configs"):
            config = make_config(str(item.get("share_link", "")))
            if config is None or config.key in seen:
                continue
            seen.add(config.key)
            try:
                config.ping = float(item.get("ping", 999))
                config.speed = float(item.get("speed", 0.0))
            except (TypeError, ValueError):
                pass
            if not math.isfinite(config.ping) or config.ping < 0:
                config.ping = 999.0
            if not math.isfinite(config.speed) or config.speed < 0:
                config.speed = 0.0
                config.speed_test_passed = False
            else:
                config.speed_test_passed = bool(
                    item.get("speed_test_passed", False)
                )
            attempted = item.get("speed_test_attempted")
            if attempted is None:
                # older state files had no explicit attempt flag
                attempted = config.speed_test_passed or config.speed > 0
            config.speed_test_attempted = bool(attempted)
            if config.speed_test_passed:
                # a passed speed test necessarily was attempted
                config.speed_test_attempted = True
            if not config.speed_test_passed:
                config.speed = 0.0
            config.checked = bool(item.get("checked", False))
            config.pinned = bool(item.get("pinned", False))
            try:
                config.credibility_window_started_at = float(
                    item.get(
                        "credibility_window_started_at", stable_clock_s()
                    )
                )
            except (TypeError, ValueError):
                pass
            config.credibility_window_failed = bool(
                item.get("credibility_window_failed", False)
            )

            config.credibility_window_checked = bool(
                item.get("credibility_window_checked", False)
            )
            try:
                config.consecutive_fails = max(
                    0, int(item.get("consecutive_fails", 0))
                )
            except (TypeError, ValueError):
                pass

            # history uses 1 for a passed credibility window and 0 for a
            # credibility window with one or more failed checks
            history = item.get("recent_credibility_windows", "")
            if isinstance(history, str):
                limit = settings.n_credibility_windows
                recorded = [
                    char == "1" for char in history if char in "01"
                ]
                config.recent_credibility_windows = (
                    recorded[-limit:] if limit else []
                )
            configs.append(config)
        for item in table_list("blocked"):
            archived = restore_archive_item(item, BlockedConfig)
            if archived is not None and all(
                row.key != archived.key for row in blocked_configs
            ):
                blocked_configs.append(archived)
        for item in table_list("deprived"):
            archived = restore_archive_item(item, DeprivedConfig)
            if archived is not None and all(
                row.key != archived.key for row in deprived_configs
            ):
                deprived_configs.append(archived)
        state_changed = bool(expire_deprived_locked())
        link = str(data.get("active_link", ""))
        restored = make_config(link) if link else None
        if restored is not None:
            active_key = restored.key
            active_link = link
            active_name = str(data.get("active_name", ""))
            if not active_name:
                active_name = restored.name

        # an outage was going on when the state was saved
        frozen = data.get("credibility_windows_frozen_since")
        credibility_windows_frozen_since_s = None
        if frozen is not None:
            now_s = stable_clock_s()
            try:
                frozen_s = float(frozen)
            except (TypeError, ValueError):
                frozen_s = now_s
            if not math.isfinite(frozen_s) or not 0 < frozen_s <= now_s:
                frozen_s = now_s
            credibility_windows_frozen_since_s = frozen_s
        if settings.crisis_timeout_min <= 0:
            end_crisis_and_outage_freeze_locked()
        advance_all_credibility_windows(settings)
    LOG.info(
        "loaded %s, %s, and %s",
        count_noun(len(configs), "config"),
        count_noun(len(blocked_configs), "blocked config"),
        count_noun(len(deprived_configs), "deprived config"),
    )
    if state_changed:
        flush_state(force=True)


# the main Xray process (serves the exposed SOCKS proxy)

main_xray: XrayProcess | None = None
# lock order: MAIN_XRAY_LOCK may be held while taking STATE_LOCK, never the
# other way around
MAIN_XRAY_LOCK: threading.RLock = threading.RLock()
crash_count: int = 0

# key of the config that Xray was last announced as serving (guarded by
# MAIN_XRAY_LOCK); restarts of the same config stay silent
announced_key: str | None = None


def stop_main_xray() -> None:
    global main_xray
    with MAIN_XRAY_LOCK:
        if main_xray is not None:
            main_xray.stop()
            main_xray = None


def main_xray_running() -> bool:
    with MAIN_XRAY_LOCK:
        return main_xray is not None and main_xray.is_running()


def restart_main_xray(from_monitor: bool = False) -> bool:
    """(re)start Xray for the active config; false if it failed."""
    global main_xray, crash_count, announced_key
    with MAIN_XRAY_LOCK:
        stop_main_xray()
        if not from_monitor:
            crash_count = 0
        with STATE_LOCK:
            link, name, key = active_link, active_name, active_key
            cfg = settings
            lists = {
                "direct_domains": list(cfg.direct_domains),
                "direct_ips": list(cfg.direct_ips),
                "direct_geosites": list(cfg.direct_geosites),
                "blocked_domains": list(cfg.blocked_domains),
                "blocked_ips": list(cfg.blocked_ips),
                "blocked_geosites": list(cfg.blocked_geosites),
            }
        if not link:
            return True

        # build the config and start the process
        try:
            outbound = outbound_from_link(link, cfg)
        except ShareLinkError as error:
            push_alert("error", f"active config is invalid: {error}")
            return False
        process = XrayProcess(
            build_main_config(outbound, cfg, lists, LOG_LEVEL), "main", False
        )
        error_text = process.start(
            connect_host(cfg.socks_host), cfg.socks_port, 10.0, 0.6
        )
        if error_text:
            process.stop()
            LOG.error("xray failed to start: %s", error_text)
            push_alert(
                "xray_failed", "xray failed to start: " + error_text[:220]
            )
            return False
        main_xray = process

        # announce only a new config: restarts for changed settings or
        # after a crash serve the same config and stay silent
        if key != announced_key:
            announced_key = key
            LOG.info("now active: '%s'", name)
            push_alert("info", f"now active: {name}")
        return True


def monitor_loop() -> None:
    """background thread: restart Xray if it dies unexpectedly."""
    global main_xray, crash_count
    while not STOP.wait(2.0):
        with MAIN_XRAY_LOCK:
            process = main_xray
            dead = (
                process is not None
                and not process.is_running()
                and not process.stopping
            )
            if dead:
                crash_count += 1
                main_xray = None
                give_up = crash_count > 3
        if not dead:
            continue
        LOG.error(
            "xray stopped unexpectedly (%s)",
            count_noun(crash_count, "attempt"),
        )
        if give_up:
            push_alert("xray_failed", "xray keeps stopping, see the logs")
        else:
            try:
                restart_main_xray(from_monitor=True)
            except Exception:
                LOG.exception("could not restart xray")


def activate_config(key: str) -> bool:
    """make a config the active one; restart Xray when it changed."""
    global active_key, active_name, active_link
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            raise KeyError(key)
        changed = key != active_key
        active_key = config.key
        active_name = config.name
        active_link = config.share_link
        bump_rev()
    if changed or not main_xray_running():
        started = restart_main_xray()
    else:
        started = True
    return started


def deactivate_config() -> None:
    """clear the active config and stop Xray."""
    global active_key, active_name, active_link, announced_key
    with STATE_LOCK:
        active_key, active_name, active_link = None, "", ""
        bump_rev()
    stop_main_xray()
    with MAIN_XRAY_LOCK:
        announced_key = None


def remove_config(key: str, block: bool) -> bool:
    """remove a config, optionally blocking it from future refreshes."""
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            return False
        configs.remove(config)
        if block:
            blocked_configs[:] = [
                item for item in blocked_configs if item.key != config.key
            ]
            blocked_configs.append(archive_config(config))
        was_active = key == active_key
        bump_rev()
    if was_active:
        deactivate_config()
    return True


# local configs (local-configs.txt, always part of every refresh)

LOCAL_LOCK: threading.RLock = threading.RLock()


def read_local_text() -> str:
    try:
        with open(LOCAL_CONFIGS_PATH, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def local_entries() -> list:
    """valid, unique share links of the local file with their names."""
    rows: list = []
    seen: set = set()
    for link in extract_share_links(read_local_text()):
        config = make_config(link)
        if config is None or config.key in seen:
            continue
        seen.add(config.key)
        rows.append(
            {"key": config.key, "name": config.name, "share_link": link}
        )
    return rows


def local_add(links: list) -> int:
    """append new share links to the local file; returns how many."""
    with LOCAL_LOCK:
        existing = {row["key"] for row in local_entries()}
        fresh: list = []
        for link in links:
            config = make_config(link)
            if config is None or config.key in existing:
                continue
            existing.add(config.key)
            fresh.append(link.strip())
        if fresh:
            text = read_local_text()
            if text and not text.endswith("\n"):
                text += "\n"
            text += "\n".join(fresh) + "\n"
            write_text_atomic(LOCAL_CONFIGS_PATH, text)
        return len(fresh)


def local_remove(keys: set) -> int:
    """drop the lines of the local file that hold any of the given configs.

    returns how many of the given configs were found.
    """
    with LOCAL_LOCK:
        kept: list = []
        found: set = set()
        for line in read_local_text().splitlines():
            hits = {
                config.key
                for config in map(make_config, LINK_PATTERN.findall(line))
                if config is not None and config.key in keys
            }
            if hits:
                found |= hits
                continue
            kept.append(line)
        if found:
            text = "\n".join(kept) + ("\n" if kept else "")
            write_text_atomic(LOCAL_CONFIGS_PATH, text)
        return len(found)


def activate_local(key: str) -> bool:
    """activate a local config, adding it to the config list if needed."""
    for row in local_entries():
        if row["key"] != key:
            continue
        config = make_config(row["share_link"])
        with STATE_LOCK:
            if config is not None and find_config(key) is None:
                configs.append(config)
                bump_rev()
        return activate_config(key)
    raise KeyError(key)


# refresh

REFRESH_LOCK: threading.Lock = threading.Lock()
refresh_requested: bool = True
refresh_requested_by_recheck: bool = False
refresh_running: bool = False
refresh_phase: str = ""
refresh_done: int = 0
refresh_total: int = 0
refresh_check_total: int = 0
last_refresh_end: float | None = None  # stable_clock_s() value


def set_refresh_progress(
    phase: str | None = None,
    done: int | None = None,
    total: int | None = None,
    check_total: int | None = None,
) -> None:
    """update the refresh status and its running task together."""
    global refresh_phase, refresh_done, refresh_total, refresh_check_total
    with STATE_LOCK:
        task = refresh_task
        if phase is not None:
            refresh_phase = phase
            if task is not None:
                task.stage = phase
        if done is not None:
            refresh_done = done
            if task is not None:
                task.done = done
        if total is not None:
            refresh_total = total
            if task is not None:
                task.total = total
        if check_total is not None:
            refresh_check_total = check_total
            if task is not None:
                task.check_total = check_total
        bump_rev()


def set_refresh_cancel() -> None:
    """stop the running refresh without touching other tasks."""
    with STATE_LOCK:
        CANCEL_REFRESH.set()
        task = refresh_task
        if task is not None:
            task.cancel_event.set()
    if task is not None:
        cancel_fetch_sockets(task.cancel_event)
        kill_task_processes(task.id)


def cancel_refresh_for_network() -> bool:
    """cancel an offline refresh and preserve outage state."""
    global network_outage_reported, refresh_network_canceled
    global credibility_windows_frozen_since_s, crisis_paused_since_s
    with STATE_LOCK:
        if (
            not refresh_running or refresh_finalized
            or network_outage_reported
        ):
            return False
        network_outage_reported = True
        refresh_network_canceled = True
        now_s = stable_clock_s()
        if (
            settings.crisis_timeout_min > 0
            and credibility_windows_frozen_since_s is None
        ):
            credibility_windows_frozen_since_s = now_s
        if crisis_until_s is not None and crisis_paused_since_s is None:
            crisis_paused_since_s = now_s
        bump_rev()
    if settings.crisis_timeout_min > 0:
        LOG.warning(
            "network is disconnected; cancelling the refresh as a crisis"
        )
    else:
        LOG.warning("network is disconnected; cancelling the refresh")
    push_alert("warning", "network disconnected; refresh canceled")
    set_refresh_cancel()
    return True


def network_watch_loop(stop_event: threading.Event) -> None:
    """cancel a refresh promptly if all network interfaces go down."""
    while not stop_event.wait(1.0):
        if network_is_disconnected():
            cancel_refresh_for_network()
            return


def add_links(links: list, cfg: Settings | None = None) -> tuple:
    """add new, unblocked configs that pass the add filters.

    returns (links given, newly added, new but filtered out). configs
    that are already in the list are never touched by the filters.
    """
    added = 0
    filtered = 0
    with STATE_LOCK:
        rules = (cfg or settings).add_filters
        if expire_deprived_locked():
            bump_rev()
        existing = {config.key for config in configs}
        blocked = {item.key for item in blocked_configs}
        deprived = {item.key for item in deprived_configs}
        rejected: set = set()  # filtered keys, so duplicates count once
        for link in links:
            config = make_config(link)
            if config is None:
                continue
            if (
                config.key in existing
                or config.key in blocked
                or config.key in deprived
            ):
                continue
            if config.key in rejected:
                continue
            if not rules.allows(config):
                rejected.add(config.key)
                filtered += 1
                continue
            configs.append(config)
            existing.add(config.key)
            added += 1
        if added:
            bump_rev()
    return len(links), added, filtered


def fetch_source_text(url: str, cfg: Settings, via: tuple | None) -> str:
    """download a source; 'via' is a SOCKS (host, port) or None."""
    result = fetch(
        url,
        via,
        None,
        cfg.download_timeout_sec,
        cfg.max_redirects,
        cfg.verify_tls,
        SOURCE_MAX_BYTES,
        cfg.user_agent,
        connect_timeout_s=cfg.timeout_sec,
        cancel_event=current_cancel_event(),
    )
    if not 200 <= result.status <= 299:
        raise FetchError(f"http status {result.status}")
    return result.body.decode("utf-8", errors="replace")


def fetch_through_active(url: str, cfg: Settings) -> str | None:
    """download a source through the currently active config."""
    with STATE_LOCK:
        link = active_link
    if not link:
        LOG.info("no active config to fetch %s through", url)
        return None
    try:
        with temporary_proxy(outbound_from_link(link, cfg)) as port:
            return fetch_source_text(url, cfg, ("127.0.0.1", port))
    except FetchCanceled:
        return None
    except (FetchError, ShareLinkError, OSError) as error:
        if aborted():
            return None
        LOG.warning("fetching %s through the active config failed: %s",
                    url, error)
        return None


def load_source(
    source: Source, cfg: Settings, quiet: bool = False
) -> bool:
    """read one source, add its configs and report whether it was read."""
    if source.kind == "file":
        try:
            with open(source.target, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as error:
            if not quiet:
                LOG.warning("source file %s: %s", source.target, error)
            return False
    else:
        # direct connection first, then through the active config
        text: str | None = None
        try:
            text = fetch_source_text(source.target, cfg, None)
        except FetchCanceled:
            return False
        except FetchError as error:
            if aborted():
                return False
            LOG.info("direct fetch of %s failed (%s)", source.target, error)
            text = fetch_through_active(source.target, cfg)
        if text is None:
            if aborted():
                return False
            LOG.warning("source %s is unavailable", source.target)
            return False
    if aborted():
        return False
    found, added, filtered = add_links(extract_share_links(text), cfg)
    LOG.info(
        "source %s: %s, %s%s",
        source.target,
        count_noun(found, "valid link"),
        count_noun(added, "new link"),
        f", {count_noun(filtered, 'config')} skipped by the add "
        "filters" if filtered else "",
    )
    return True


def should_prune_config(config: Config, cfg: Settings) -> bool:
    """true when a config reached the failure limit and is not protected."""
    limit = cfg.max_consecutive_fails
    return (
        limit > 0
        and config.key != active_key
        and not config.pinned
        and config.consecutive_fails >= limit
    )


def prune_failed_configs(cfg: Settings) -> int:
    """remove configs at the consecutive-failure limit, except protected."""
    with STATE_LOCK:
        doomed = [item for item in configs if should_prune_config(item, cfg)]
        if doomed:
            # each config gets its own random timeout, within the
            # tolerance around deprive_timeout_min (0 disables deprivation)
            deprive_enabled = cfg.deprive_timeout_min > 0
            low_min = max(
                0.0, cfg.deprive_timeout_min - cfg.deprive_timeout_tolerance
            )
            high_min = cfg.deprive_timeout_min + cfg.deprive_timeout_tolerance
            if deprive_enabled:
                now_ts = time.time()
                for config in doomed:
                    timeout_s = random.uniform(low_min, high_min) * SEC_PER_MIN
                    deprived_configs[:] = [
                        item for item in deprived_configs
                        if item.key != config.key
                    ]
                    deprived = archive_config(config, DeprivedConfig)
                    deprived.expires_at = now_ts + timeout_s
                    deprived_configs.append(deprived)
            doomed_ids = {id(item) for item in doomed}
            configs[:] = [
                item for item in configs if id(item) not in doomed_ids
            ]
            bump_rev()
            if deprive_enabled:
                LOG.info(
                    "deprived %s for %s to %s after consecutive failures",
                    count_noun(len(doomed), "config"),
                    count_unit(low_min, "minute"),
                    count_unit(high_min, "minute"),
                )
        return len(doomed)


def update_config_score(
    config: Config,
    cfg: Settings,
    check_result: tuple | None = None,
    speed: float | None = None,
    speed_test_passed: bool | None = None,
    in_refresh: bool = False,
) -> None:
    """record check results and the outcome of the latest speed test.

    during an outage, refresh checks are recorded temporarily. a crisis
    restores the pre-refresh credibility state afterwards.

    a failed speed test counts as a failed check: it fails the ping, adds a
    consecutive failure, and makes the credibility window fail.

    pruning is not done here: refresh pruning happens when the refresh
    ends, recheck pruning when a recheck fails, and speed-test pruning in
    the caller after the tests finish.
    """
    if check_result is not None:
        ok, ping = check_result
        config.checked = True
        if in_refresh or credibility_windows_frozen_since_s is None:
            advance_config_credibility_window(config, cfg)
            config.credibility_window_checked = True
            if ok:
                config.consecutive_fails = 0
            else:
                config.credibility_window_failed = True
                config.consecutive_fails += 1

        config.ping = ping if ok else 999.0
        # A failed connectivity check is not a speed-test result. Keep the
        # latest real speed-test result; an untested config remains N/A.

    if speed_test_passed is not None:
        config.speed_test_attempted = True
        if not speed_test_passed:
            # a failed speed test fails the latest check too: it is recorded
            # as a failed check, counts towards consecutive failures, and the
            # callers prune configs that reached max_consecutive_fails
            config.speed = 0.0
            config.speed_test_passed = False
            config.checked = True
            config.ping = 999.0
            if in_refresh or credibility_windows_frozen_since_s is None:
                advance_config_credibility_window(config, cfg)
                config.credibility_window_checked = True
                config.credibility_window_failed = True
                config.consecutive_fails += 1
        else:
            if config.checked and config.ping >= 999.0:
                # the latest check failed, so this result is not usable
                config.speed = 0.0
                config.speed_test_passed = False
            else:
                config.speed_test_passed = True
                if speed is not None:
                    config.speed = speed


def check_task(config: Config, cfg: Settings) -> None:
    """one unit of the parallel check loop."""
    global refresh_done
    if aborted():
        return
    try:
        outcome = check_config_link(config.share_link, cfg)
    except Exception:  # never let one config break the whole refresh
        LOG.exception("unexpected error while checking a config")
        outcome = None if aborted() else (False, 999.0)
    if outcome is None:
        return
    with STATE_LOCK:
        refresh_done += 1
        if refresh_task is not None:
            refresh_task.done = refresh_done
        update_config_score(
            config, cfg, check_result=outcome, in_refresh=True
        )
        bump_rev()


def config_credibility_window_state(config: Config) -> tuple:
    """snapshot a config's credibility-window state and failure streak."""
    return (
        list(config.recent_credibility_windows),
        config.credibility_window_started_at,
        config.credibility_window_checked,
        config.credibility_window_failed,
        config.consecutive_fails,
    )


def restore_config_credibility_window_state(
    config: Config, state: tuple
) -> None:
    """restore a config from config_credibility_window_state().

    ping, speed and the checked flag are left as they are.
    """
    (
        config.recent_credibility_windows,
        config.credibility_window_started_at,
        config.credibility_window_checked,
        config.credibility_window_failed,
        config.consecutive_fails,
    ) = state


def restore_refresh_credibility_window_states_locked(
    snapshot: list,
    previous_states: dict,
    reset_unsnapshotted: bool = False,
) -> None:
    """roll back refresh-only credibility updates (hold STATE_LOCK)."""
    blocked = {item.key for item in blocked_configs}
    restored_keys: set = set()
    previous_ids = set(previous_states)
    for item in snapshot:
        state = previous_states.get(id(item))
        if state is None:
            continue
        restore_config_credibility_window_state(item, state)
        if (
            item not in configs
            and item.key not in blocked
            and find_config(item.key) is None
        ):
            configs.append(item)
            restored_keys.add(item.key)

    if reset_unsnapshotted:
        # configs added during a canceled refresh had no pre-refresh history.
        now_s = stable_clock_s()
        for item in configs:
            if id(item) in previous_ids:
                continue
            item.recent_credibility_windows.clear()
            item.credibility_window_started_at = now_s
            item.credibility_window_checked = False
            item.credibility_window_failed = False
            item.consecutive_fails = 0
    if restored_keys:
        # a config removed during this refresh may have been deprived before
        # the refresh was recognized as a connection-wide crisis.
        deprived_configs[:] = [
            item for item in deprived_configs
            if item.key not in restored_keys
        ]
    bump_rev()


def restore_if_crisis(
    snapshot: list, previous_states: dict
) -> bool:
    """restore the pre-refresh credibility state after an all-failing check."""
    global credibility_windows_frozen_since_s
    with STATE_LOCK:
        if settings.crisis_timeout_min <= 0:
            return False
        if any(item.ping < 999.0 for item in snapshot):
            return False
        text = (
            f"crisis: all {count_noun(len(snapshot), 'sample')} failed; "
            f"restoring their "
            f"credibility-window histories and failure counts; they stay "
            f"frozen until a refresh is not a crisis."
        )
        if credibility_windows_frozen_since_s is None:
            credibility_windows_frozen_since_s = stable_clock_s()
        restore_refresh_credibility_window_states_locked(
            snapshot, previous_states
        )
    LOG.warning(text)
    push_alert("info", text)
    return True


def run_checks(
    cfg: Settings,
    selected: list | None = None,
    phase: str = "checking",
) -> tuple:
    """check configs in parallel (pool size = max_concurrent_checks).

    when selected is omitted, max_checks_per_refresh may limit the sample.
    returns the sample, crisis status and pre-check credibility state.
    """
    with STATE_LOCK:
        snapshot = list(configs) if selected is None else list(selected)
        check_total = len(snapshot)
        limit = cfg.max_checks_per_refresh
        if selected is None and 0 < limit < len(snapshot):
            LOG.info(
                "checking a random sample of %s from %s",
                count_noun(limit, "config"),
                count_noun(len(snapshot), "config"),
            )
            snapshot = random.sample(snapshot, limit)
        previous_states = {
            id(item): config_credibility_window_state(item) for item in snapshot
        }
        set_refresh_progress(
            phase=phase,
            done=0,
            total=len(snapshot),
            check_total=check_total,
        )
    task = current_task()

    def check_one(item: Config) -> None:
        with task_context(task):
            check_task(item, cfg)

    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [pool.submit(check_one, item) for item in snapshot]
        for future in futures:
            future.result()
    crisis = False
    if selected is None and snapshot and not aborted():
        crisis = restore_if_crisis(snapshot, previous_states)
    return snapshot, crisis, previous_states


def speed_task(
    config: Config, cfg: Settings, in_refresh: bool = False
) -> None:
    """one unit of the speed test loop."""
    global refresh_done
    if aborted():
        return
    try:
        speed_test_config(config, cfg, in_refresh=in_refresh)
    except Exception:
        LOG.exception("unexpected error during a speed test")
    with STATE_LOCK:
        if in_refresh:
            refresh_done += 1
            if refresh_task is not None:
                refresh_task.done = refresh_done
        else:
            task = current_task()
            if task is not None:
                task.done += 1
        bump_rev()


def run_speed_tests(
    cfg: Settings,
    checked: list,
    limit: int | None = None,
    phase: str = "speed testing",
    in_refresh: bool = False,
) -> list:
    """speed test the best scoring configs among the given checked ones."""
    if limit is None:
        limit = cfg.top_configs_to_speed_test_after_refresh
    if limit <= 0:
        return []
    with STATE_LOCK:
        passed = [c for c in checked if c.ping < 999.0]
        passed.sort(key=lambda item: -item.score())
        candidates = passed[:limit]
        if in_refresh:
            set_refresh_progress(
                phase=phase, done=0, total=len(candidates)
            )
        else:
            bump_rev()
    task = current_task()

    def speed_one(item: Config) -> None:
        with task_context(task):
            speed_task(item, cfg, in_refresh)

    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [
            pool.submit(speed_one, item)
            for item in candidates
        ]
        for future in futures:
            future.result()
    return candidates


def manual_check(
    key: str,
    with_speed: bool,
    notify: bool = True,
    with_check: bool = True,
) -> tuple | None:
    """check and/or speed test a single config from the table menu."""
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            return
        cfg = settings
        name, link = config.name, config.share_link
    try:
        if not with_check:
            speed_passed = speed_test_config(config, cfg)
            if speed_passed is None:
                return None
            with STATE_LOCK:
                # a failed speed test counts as a failed check
                prune_failed_configs(cfg)
                bump_rev()
            if notify:
                if speed_passed:
                    push_alert(
                        "info",
                        f"{name}: speed test passed "
                        f"({format_speed(config.speed)})",
                    )
                else:
                    push_alert("info", f"{name}: speed test failed")
            return True, speed_passed
        outcome = check_config_link(link, cfg)
        if outcome is None:
            return
        ok, seconds = outcome
        with STATE_LOCK:
            update_config_score(
                config, cfg, check_result=(ok, seconds)
            )
            # the user asked for this check, so this is a pruning point
            prune_failed_configs(cfg)
            bump_rev()
        if not ok:
            if notify:
                push_alert("info", f"{name}: check failed")
            return False, None
        text = f"{name}: check passed in {seconds * 1000:.0f} ms"
        speed_passed = None
        if with_speed:
            task = current_task()
            if task is not None and task.total <= 1:
                with STATE_LOCK:
                    task.stage = "speed testing"
                    bump_rev()
            speed_passed = speed_test_config(config, cfg)
            if speed_passed is None:
                # canceled during the speed test; the check result stays
                return True, None
            with STATE_LOCK:
                # a failed speed test counts as a failed check
                prune_failed_configs(cfg)
                bump_rev()
            if speed_passed:
                text += ", " + format_speed(config.speed)
            else:
                text += ", speed test failed"
        if notify:
            push_alert("info", text)
        return True, speed_passed
    except Exception:
        LOG.exception("manual check failed")
        return None


def manual_check_many(
    keys: list,
    with_speed: bool,
    task: Task | None = None,
    with_check: bool = True,
) -> None:
    """check and/or speed test a selected batch with the concurrency limit."""
    with STATE_LOCK:
        cfg = settings
        wanted = set(keys)
        found = [
            config.key for config in configs
            if config.key in wanted
        ]
    if not found:
        return
    passed_checks = 0
    passed_speed_tests = 0
    task = task or current_task()

    def check_one(key: str) -> tuple | None:
        with task_context(task):
            return manual_check(key, with_speed, False, with_check)

    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [pool.submit(check_one, key) for key in found]
        for future in as_completed(futures):
            result = future.result()
            if task is not None:
                with STATE_LOCK:
                    task.done += 1
                    bump_rev()
            if result is None:
                continue
            check_passed, speed_passed = result
            if (
                with_check
                and check_passed
                and (not with_speed or speed_passed is True)
            ):
                passed_checks += 1
            if speed_passed is True:
                passed_speed_tests += 1
    if task is not None and task.cancel_event.is_set():
        return
    if not with_check:
        parts = [
            f"speed tested {count_noun(len(found), 'config')}: "
            f"{count_noun(passed_speed_tests, 'passed speed test')}",
            f"{len(found) - passed_speed_tests} failed",
        ]
        push_alert("info", ", ".join(parts))
        return
    parts = [
        f"checked {count_noun(len(found), 'config')}: "
        f"{count_noun(passed_checks, 'passed check')}",
    ]
    if with_speed:
        parts.append(
            count_noun(passed_speed_tests, "passed speed test")
        )
    parts.append(f"{len(found) - passed_checks} failed")
    push_alert("info", ", ".join(parts))


def run_manual_check_task(
    task: Task, keys: list, with_speed: bool, with_check: bool = True
) -> None:
    """run a manual check or speed test batch as a cancellable task."""
    try:
        with task_context(task):
            if len(keys) > 1:
                manual_check_many(keys, with_speed, task, with_check)
            else:
                manual_check(
                    keys[0], with_speed, with_check=with_check
                )
                with STATE_LOCK:
                    task.done = max(task.done, task.total)
                    bump_rev()
    except Exception:
        LOG.exception("manual check task failed")
    finally:
        finish_task(task)


def speed_test_top(count: int, activate_fastest: bool) -> None:
    """speed test the best scoring working configs.

    optionally activate the fastest config among the tested ones that
    passed, unless every tested config failed its speed test.
    """
    with STATE_LOCK:
        cfg = settings
        working = [
            item for item in configs
            if item.checked and item.ping < 999.0
        ]
        working.sort(key=lambda item: (-item.score(), item.ping))
        candidates = working[:count]
        working_total = len(working)
    if not candidates:
        LOG.info("no working configs to speed test")
        push_alert("info", "no working configs to speed test")
        return
    LOG.info(
        "speed testing the top %s of %s",
        count_noun(len(candidates), "config"),
        count_noun(working_total, "working config"),
    )
    tested = run_speed_tests(cfg, candidates, limit=len(candidates))
    if aborted():
        LOG.info("speed tests were canceled; not picking a fastest config")
        return
    if not tested:
        LOG.info("no configs were speed tested")
        push_alert("info", "no configs were speed tested")
        return
    with STATE_LOCK:
        prune_failed_configs(cfg)
        present = {item.key for item in configs}
        fastest = max(
            (
                item for item in tested
                if item.speed_test_passed and item.key in present
            ),
            key=lambda item: item.speed,
            default=None,
        )
        fastest_key = fastest.key if fastest is not None else None
    activated = False
    if activate_fastest and fastest_key is not None:
        try:
            activated = activate_config(fastest_key)
        except KeyError:
            activated = False
        if not activated:
            deactivate_config()
            LOG.warning(
                "could not activate the fastest config after speed tests"
            )
    passed = sum(1 for item in tested if item.speed_test_passed)
    text = (
        f"speed tested {count_noun(len(tested), 'config')}: "
        f"{count_noun(passed, 'passed speed test')}"
    )
    if activated and fastest is not None:
        text += (
            f", activated '{fastest.name}' ({format_speed(fastest.speed)})"
        )
    elif activate_fastest and fastest_key is None:
        text += ", no tested config passed"
    LOG.info("%s", text)
    push_alert("info", text)


def run_speed_test_top_task(
    task: Task, count: int, activate_fastest: bool
) -> None:
    """run a top-N speed test as a cancellable running task."""
    try:
        with task_context(task):
            speed_test_top(count, activate_fastest)
    except Exception:
        LOG.exception("speed test top task failed")
    finally:
        finish_task(task)


def finish_refresh(cfg: Settings, crisis: bool = False) -> None:
    """prune, sort and pick the active config after a successful refresh."""
    global refresh_network_canceled, refresh_finalized
    global network_outage_reported, credibility_windows_frozen_since_s
    outage_alert = False
    with STATE_LOCK:
        if network_is_disconnected():
            refresh_network_canceled = True
            if not network_outage_reported:
                network_outage_reported = True
                outage_alert = True
            if (
                settings.crisis_timeout_min > 0
                and credibility_windows_frozen_since_s is None
            ):
                credibility_windows_frozen_since_s = stable_clock_s()
        crisis = crisis or refresh_network_canceled
        if not crisis:
            if thaw_credibility_windows_locked():
                LOG.info(
                    "crisis is over, the credibility-window history resumes"
                )
            advance_all_credibility_windows(cfg)
            prune_failed_configs(cfg)
        configs.sort(
            key=lambda item: (-item.score(), item.ping)
        )
        wanted = auto_select and not crisis
        best = next(
            (c for c in configs if c.checked and c.ping < 999.0),
            None,
        )
        refresh_finalized = True
        bump_rev()
    if outage_alert:
        if settings.crisis_timeout_min > 0:
            LOG.warning(
                "network is disconnected; cancelling the refresh as a crisis"
            )
        else:
            LOG.warning("network is disconnected; cancelling the refresh")
        push_alert("warning", "network disconnected; refresh canceled")
        set_refresh_cancel()
    switched = False
    if wanted and best is not None:
        try:
            switched = activate_config(best.key)
        except KeyError:
            switched = False
        if not switched:
            with STATE_LOCK:
                still_selected = active_key == best.key
            if still_selected:
                deactivate_config()
            LOG.warning(
                "could not activate the highest-scoring config '%s' "
                "after refresh",
                best.name,
            )
    if not switched:
        with STATE_LOCK:
            orphan = active_key is not None and find_config(active_key) is None
        if orphan:
            deactivate_config()
    with STATE_LOCK:
        if not crisis:
            prune_failed_configs(cfg)
        configs.sort(
            key=lambda item: (-item.score(), item.ping)
        )
        working = (
            0 if crisis
            else sum(1 for c in configs if c.ping < 999.0)
        )
        total = len(configs)
    if crisis:
        LOG.warning(
            "refresh finished: %s, %s (crisis)",
            count_noun(total, "config"),
            count_noun(working, "working config"),
        )
    else:
        LOG.info(
            "refresh finished: %s, %s",
            count_noun(total, "config"),
            count_noun(working, "working config"),
        )


def check_refresh_crisis_urls(
    cfg: Settings, phase: str
) -> bool | None:
    """check the crisis URLs directly at one refresh boundary, if enabled.

    returns None when the refresh was canceled during the check.
    """
    if (
        cfg.crisis_timeout_min <= 0
        or not cfg.crisis_check_urls
        or not cfg.check_crisis_urls_during_refresh
    ):
        return True
    if aborted():
        return None
    try:
        return check_direct_urls(
            cfg.crisis_check_urls,
            cfg,
            cancel_event=current_cancel_event(),
        )
    except FetchCanceled:
        return None
    except Exception:
        LOG.exception("direct crisis check failed %s", phase)
        return False


def cancel_refresh_for_crisis(
    snapshot: list, previous_states: dict, phase: str
) -> None:
    """cancel a refresh and restore its pre-refresh credibility state."""
    global credibility_windows_frozen_since_s
    with STATE_LOCK:
        if (
            settings.crisis_timeout_min > 0
            and credibility_windows_frozen_since_s is None
        ):
            credibility_windows_frozen_since_s = stable_clock_s()
        restore_refresh_credibility_window_states_locked(
            snapshot, previous_states, reset_unsnapshotted=True
        )
    LOG.warning(
        "direct crisis_check_urls failed %s; refresh canceled", phase
    )
    push_alert("warning", "direct crisis check failed; refresh canceled")
    set_refresh_cancel()


def run_refresh(recheck_triggered: bool = False) -> None:
    """run a refresh without overlapping another scoring operation."""
    global refresh_task
    finished = False
    with REFRESH_LOCK:
        task = create_task("refresh", "refresh")
        with STATE_LOCK:
            refresh_task = task
        try:
            with task_context(task):
                finished = run_refresh_locked(recheck_triggered)
        finally:
            finish_task(task)
        if finished and not STOP.is_set():
            # verify the freshly selected config before the next interval;
            # run_recheck skips it if a recheck is already running
            if recheck_has_target():
                run_recheck(force=True)


def run_refresh_locked(recheck_triggered: bool = False) -> bool:
    """run a refresh, with direct crisis checks at both boundaries if enabled.

    returns True when the refresh finished normally and may be followed by
    an immediate recheck of the active config.
    """
    global refresh_running, refresh_phase, refresh_done, refresh_total
    global refresh_check_total
    global network_outage_reported, refresh_network_canceled
    global refresh_finalized, credibility_windows_frozen_since_s
    CANCEL_REFRESH.clear()
    crisis_to_enter = False
    crisis_probe_failed = False
    finished = False
    with STATE_LOCK:
        cfg = settings
        network_outage_reported = False
        refresh_network_canceled = False
        refresh_finalized = False
        refresh_running = True
        refresh_phase = (
            "checking direct connectivity"
            if (
                cfg.crisis_timeout_min > 0
                and cfg.crisis_check_urls
                and cfg.check_crisis_urls_during_refresh
            )
            else "reading sources"
        )
        refresh_done = refresh_total = 0
        refresh_check_total = 0
        task = refresh_task
        if task is not None:
            task.stage = refresh_phase
            task.done = task.total = task.check_total = 0
        pre_refresh_snapshot = list(configs)
        pre_refresh_states = {
            id(item): config_credibility_window_state(item)
            for item in pre_refresh_snapshot
        }
        bump_rev()

    watch_stop = threading.Event()
    threading.Thread(
        target=network_watch_loop, args=(watch_stop,), daemon=True
    ).start()
    LOG.info("refresh started")
    snapshot: list = []
    crisis = False
    try:
        start_check = check_refresh_crisis_urls(cfg, "at refresh start")
        if start_check is False:
            crisis_probe_failed = True
            cancel_refresh_for_crisis(
                pre_refresh_snapshot, pre_refresh_states, "at refresh start"
            )

        if not aborted():
            set_refresh_progress(phase="reading sources")

        if not aborted() and network_is_disconnected():
            cancel_refresh_for_network()

        if not aborted():
            sources_read = [
                load_source(
                    Source("file", LOCAL_CONFIGS_PATH), cfg, quiet=True
                )
            ]
            for source in cfg.sources:
                if aborted():
                    break
                sources_read.append(load_source(source, cfg))

            if not aborted():
                with STATE_LOCK:
                    available = len(configs)
                if not any(sources_read):
                    if available:
                        LOG.warning(
                            "all refresh sources failed; continuing with %s",
                            count_noun(available, "existing config"),
                        )
                    else:
                        LOG.warning(
                            "all refresh sources failed and no configs are "
                            "available"
                        )

                if not available:
                    if network_is_disconnected():
                        cancel_refresh_for_network()
                    if not aborted():
                        LOG.info(
                            "no configs available; skipping checks and "
                            "speed tests"
                        )
                else:
                    snapshot, crisis, _check_states = run_checks(cfg)
                    if not aborted():
                        if not crisis:
                            run_speed_tests(cfg, snapshot, in_refresh=True)
                        if network_is_disconnected():
                            cancel_refresh_for_network()

        # a start check that failed already canceled the refresh; do not
        # check the same crisis URLs again at the end
        if not crisis_probe_failed and not aborted():
            end_check = check_refresh_crisis_urls(cfg, "at refresh end")
            if end_check is False:
                crisis_probe_failed = True
                cancel_refresh_for_crisis(
                    pre_refresh_snapshot,
                    pre_refresh_states,
                    "at refresh end",
                )
            elif end_check is True and not aborted():
                finish_refresh(cfg, crisis=crisis)
                crisis_to_enter = crisis and recheck_triggered
                finished = not crisis

        with STATE_LOCK:
            network_canceled = refresh_network_canceled
        if network_canceled:
            with STATE_LOCK:
                if (
                    settings.crisis_timeout_min > 0
                    and credibility_windows_frozen_since_s is None
                ):
                    credibility_windows_frozen_since_s = stable_clock_s()
                restore_refresh_credibility_window_states_locked(
                    pre_refresh_snapshot,
                    pre_refresh_states,
                    reset_unsnapshotted=True,
                )
            crisis_to_enter = True
    finally:
        watch_stop.set()
        with STATE_LOCK:
            network_canceled = refresh_network_canceled
            refresh_running = False
            refresh_finalized = False
            refresh_phase = ""
            if refresh_task is not None:
                refresh_task.stage = ""
            bump_rev()
        if not STOP.is_set():
            CANCEL_REFRESH.clear()
        flush_state()

    if network_canceled or crisis_probe_failed:
        crisis_to_enter = settings.crisis_timeout_min > 0
        finished = False
    if crisis_to_enter:
        enter_crisis(cfg)
    return finished


def request_refresh(
    clear: bool = False, recheck_triggered: bool = False
) -> bool:
    """ask the scheduler to refresh now; false if one is already running."""
    global refresh_requested, refresh_requested_by_recheck
    if clear:
        set_refresh_cancel()
    with STATE_LOCK:
        if clear:
            configs.clear()
            bump_rev()
        elif refresh_running:
            return False
        refresh_requested = True
        if clear:
            refresh_requested_by_recheck = False
        else:
            refresh_requested_by_recheck = (
                refresh_requested_by_recheck or recheck_triggered
            )
    WAKE.set()
    return True


def cancel_refresh() -> bool:
    """stop the refresh that is running; false if none is running."""
    with STATE_LOCK:
        if not refresh_running:
            return False
    set_refresh_cancel()
    return True


def clear_failing_configs() -> int:
    """remove every config whose latest check failed.

    unlike pruning, this ignores consecutive-failure counts and the
    active/pinned exemptions: the user explicitly asked to clear them.
    """
    with STATE_LOCK:
        doomed = [
            item for item in configs
            if item.checked and item.ping >= 999.0
        ]
        if not doomed:
            return 0
        was_active = any(item.key == active_key for item in doomed)
        doomed_ids = {id(item) for item in doomed}
        configs[:] = [
            item for item in configs if id(item) not in doomed_ids
        ]
        bump_rev()
    if was_active:
        deactivate_config()
    return len(doomed)


def expire_crisis_if_needed() -> bool:
    """end crisis mode after its deadline (paused during outages), or
    immediately when crises are disabled.

    when the deadline passes, crisis_check_urls is checked directly first; a
    failed check restarts the timeout and keeps crisis mode active.
    """
    global crisis_until_s, crisis_paused_since_s
    if settings.crisis_timeout_min <= 0:
        with STATE_LOCK:
            ended = end_crisis_and_outage_freeze_locked()
        if ended:
            LOG.info(
                "crises are disabled; crisis mode and outage freeze ended"
            )
        return ended
    now_s = stable_clock_s()
    offline = network_is_disconnected()
    with STATE_LOCK:
        if crisis_until_s is None:
            crisis_paused_since_s = None
            return False
        if offline:
            if crisis_paused_since_s is None:
                crisis_paused_since_s = now_s
            return False
        if crisis_paused_since_s is not None:
            crisis_until_s += max(0.0, now_s - crisis_paused_since_s)
            crisis_paused_since_s = None
        expired = now_s >= crisis_until_s
        if expired:
            deadline_s = crisis_until_s
            cfg = settings
            urls = list(cfg.crisis_check_urls)
        else:
            deadline_s = 0.0
            cfg = settings
            urls = []
    if not expired:
        return False
    if urls:
        try:
            passed = check_direct_urls(
                urls, cfg, cancel_event=current_cancel_event()
            )
        except FetchCanceled:
            return False
        except Exception:
            LOG.exception("direct crisis check failed")
            passed = False
        if not passed:
            continued = False
            with STATE_LOCK:
                if crisis_until_s == deadline_s:
                    timeout_min = settings.crisis_timeout_min
                    if timeout_min <= 0:
                        end_crisis_and_outage_freeze_locked()
                    else:
                        crisis_until_s = now_s + timeout_min * SEC_PER_MIN
                        crisis_paused_since_s = None
                        continued = True
            if continued:
                LOG.warning(
                    "crisis_check_urls failed, continuing crisis mode"
                )
            return False
    with STATE_LOCK:
        if crisis_until_s != deadline_s:
            return False
        crisis_until_s = None
        crisis_paused_since_s = None
    LOG.info("crisis mode timed out")
    return True


def enter_crisis(cfg: Settings) -> None:
    """start or extend crisis mode after an outage or all-failing refresh."""
    global crisis_until_s, crisis_paused_since_s
    timeout_min = cfg.crisis_timeout_min
    if timeout_min <= 0:
        with STATE_LOCK:
            end_crisis_and_outage_freeze_locked()
        return
    now_s = stable_clock_s()
    with STATE_LOCK:
        crisis_until_s = now_s + timeout_min * SEC_PER_MIN
        crisis_paused_since_s = now_s if network_is_disconnected() else None
    LOG.warning(
        "entering crisis mode for %s", count_unit(timeout_min, "minute")
    )


def best_working_configs(exclude_key: str | None = None) -> list:
    """configs whose latest check passed, best score first."""
    with STATE_LOCK:
        rows = [
            item for item in configs
            if item.key != exclude_key
            and item.checked and item.ping < 999.0
        ]
        rows.sort(key=lambda item: (-item.score(), item.ping))
        return rows


RECHECK_LOCK: threading.Lock = threading.Lock()
recheck_task: Task | None = None  # internal, not listed in the panel
last_recheck_s: float | None = None  # stable_clock_s() value


def cancel_recheck() -> bool:
    """stop the recheck that is running; false if none is running."""
    with STATE_LOCK:
        task = recheck_task
        if task is None:
            return False
        task.cancel_event.set()
    cancel_fetch_sockets(task.cancel_event)
    kill_task_processes(task.id)
    return True


def recheck_due() -> bool:
    """true when the periodic recheck interval has elapsed."""
    with STATE_LOCK:
        interval_s = settings.recheck_interval_min * SEC_PER_MIN
        last_s = last_recheck_s
    return (
        interval_s > 0
        and last_s is not None
        and stable_clock_s() - last_s >= interval_s
    )


def recheck_has_target() -> bool:
    """true when there is an active or working config to recheck."""
    with STATE_LOCK:
        return active_link is not None or any(
            item.checked and item.ping < 999.0 for item in configs
        )


def run_recheck(force: bool = False) -> None:
    """run one recheck and reset its timer, unless one is already running.

    when force is false, the interval is checked first.
    """
    global recheck_task, last_recheck_s
    if not RECHECK_LOCK.acquire(blocking=False):
        return
    try:
        if not force and not recheck_due():
            return
        # rechecks are cancellable like tasks, but stay out of the panel
        task = Task(0, "recheck", "recheck")
        with STATE_LOCK:
            recheck_task = task
        try:
            with task_context(task):
                recheck_active()
        except Exception:
            LOG.exception("recheck of the active config failed")
        finally:
            with STATE_LOCK:
                if recheck_task is task:
                    recheck_task = None
                last_recheck_s = stable_clock_s()
    finally:
        RECHECK_LOCK.release()


def recheck_one(config: Config, cfg: Settings) -> bool | None:
    """check one config during a recheck; None when the check was aborted."""
    result = check_config_link(config.share_link, cfg)
    if result is None or aborted():
        return None
    with STATE_LOCK:
        update_config_score(config, cfg, check_result=result)
        if not result[0]:
            prune_failed_configs(cfg)
        bump_rev()
    return result[0]


def activate_replacement(config: Config) -> bool:
    """switch to a config that just passed its check."""
    try:
        started = activate_config(config.key)
    except KeyError:
        started = False
    if not started:
        deactivate_config()
        LOG.warning("could not activate replacement config '%s'", config.name)
    return started


def recheck_replacements(
    cfg: Settings, exclude_key: str | None
) -> bool | None:
    """check the two best working configs and switch to the first one that
    passes. None means the check was aborted."""
    to_recheck = best_working_configs(exclude_key)[:2]
    for i in range(len(to_recheck)):
        config = to_recheck[i]
        passed = recheck_one(config, cfg)
        if passed is None:
            return None
        if passed and not aborted() and activate_replacement(config):
            return True
        if not passed:
            LOG.info(
                "replacement config %d/%d failed its check: '%s'",
                i + 1,
                len(to_recheck),
                config.name
            )
    return False


def recheck_active() -> None:
    """recheck the active config or find one when the proxy is inactive."""
    global crisis_until_s, crisis_paused_since_s
    expire_crisis_if_needed()
    with STATE_LOCK:
        cfg = settings
        if refresh_running and CANCEL_REFRESH.is_set():
            return
        in_crisis = crisis_until_s is not None
        link, key, name = active_link, active_key, active_name
        busy = refresh_running
        select_best = auto_select
        active_config = find_config(key) if link else None

        # the latest check of the active config failed
        active_failed = (
            active_config is not None
            and active_config.checked
            and active_config.ping >= 999.0
        )
    if in_crisis:
        crisis_check_passed = False
        if cfg.crisis_check_urls:
            try:
                crisis_check_passed = check_direct_urls(
                    cfg.crisis_check_urls,
                    cfg,
                    cancel_event=current_cancel_event(),
                )
            except FetchCanceled:
                return
        expire_crisis_if_needed()
        if crisis_check_passed:
            with STATE_LOCK:
                was_in_crisis = crisis_until_s is not None
                if was_in_crisis:
                    crisis_until_s = None
                    crisis_paused_since_s = None
            if was_in_crisis:
                LOG.info("crisis is over")
                request_refresh()
        with STATE_LOCK:
            still_in_crisis = crisis_until_s is not None
        if still_in_crisis:
            return
        # recheck immediately after coming out of crisis mode, even when a
        # refresh is already running
        busy = False
    if busy:
        # while a refresh runs, only replace an active config that failed,
        # and only when auto select is on
        if (
            (active_config is not None and not active_failed)
            or not select_best
        ):
            return
        recheck_replacements(cfg, key)
        return

    if active_config is not None:
        passed = recheck_one(active_config, cfg)
        if passed is None:
            return
        if passed:
            LOG.info("active config still working: '%s'", name)
            return
        LOG.warning("active config '%s' no longer working", name)
    elif link:
        LOG.warning("active config '%s' is not in the config list", name)
    else:
        LOG.info("no active config; checking the best-scoring config")

    switched = recheck_replacements(cfg, key)
    if switched is None or switched:
        return
    LOG.info("no working replacement found, starting a refresh")
    if link:
        push_alert("info", "active config failed, refreshing")
    else:
        push_alert("info", "no working config is active, refreshing")
    request_refresh(recheck_triggered=True)


def recheck_loop() -> None:
    """background thread running recheck_active() on its own interval."""
    global last_recheck_s
    with STATE_LOCK:
        if last_recheck_s is None:
            last_recheck_s = stable_clock_s()
    while not STOP.wait(1.0):
        expire_crisis_if_needed()
        if not recheck_due():
            continue
        run_recheck()


# a blocking wait is not interrupted by ctrl+c on Windows, so the main
# thread wakes up more often there to notice the signal quickly
MAIN_WAIT_MAX_S: float = 0.5 if IS_WINDOWS else 5.0


def scheduler_loop() -> None:
    """run refreshes at startup, on request, and every interval.

    all timing uses stable_clock_s(), which ignores wall-clock changes and
    keeps counting while a phone sleeps. waits stay at a few seconds at
    most so requests and setting changes are noticed quickly.
    """
    global refresh_requested, refresh_requested_by_recheck
    global last_refresh_end
    while not STOP.is_set():
        now_s = stable_clock_s()
        with STATE_LOCK:
            interval_s = settings.refresh_interval_min * SEC_PER_MIN
            due_s = (
                last_refresh_end + interval_s
                if last_refresh_end is not None else 0.0
            )
            requested = refresh_requested
            recheck_triggered = refresh_requested_by_recheck
        if requested or now_s >= due_s:
            with STATE_LOCK:
                refresh_requested = False
                refresh_requested_by_recheck = False
            try:
                run_refresh(recheck_triggered=recheck_triggered)
            except Exception:
                LOG.exception("refresh failed")
            # the interval timer restarts once the refresh is finished
            with STATE_LOCK:
                last_refresh_end = stable_clock_s()
                bump_rev()
            continue
        WAKE.wait(min(MAIN_WAIT_MAX_S, max(0.0, due_s - now_s)))
        WAKE.clear()


# control panel HTTP server and API

README_PATH: str = os.path.join(SCRIPT_DIR, "README.md")
# images that README.md refers to by a relative path are served from here
README_FILES_PREFIX: str = "/readme-files/"
README_IMAGE_TYPES: dict = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".avif": "image/avif",
    ".svg": "image/svg+xml",
}
SESSION_COOKIE: str = f"{APP_NAME}_session"
MAX_SESSIONS: int = 64
sessions: dict = {}  # login token -> login time, oldest first
SESSIONS_LOCK: threading.Lock = threading.Lock()
panel_server: http.server.ThreadingHTTPServer | None = None


class ApiError(Exception):
    """an error reported to the browser as JSON."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status: int = status


def keys_from_body(body: dict) -> list:
    """return unique config keys from a body's 'keys' or single 'key'."""
    raw = body.get("keys")
    if raw is None:
        raw = [body.get("key", "")]
    if not isinstance(raw, list):
        return []
    keys: list = []
    seen: set = set()
    for value in raw:
        key = str(value)
        if key and key not in seen:
            seen.add(key)
            keys.append(key)
    return keys


def format_host_port(host: str, port: int) -> str:
    """format host:port, with brackets around an IPv6 host."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def socks_share_link(cfg: Settings) -> str:
    """a share link of the exposed SOCKS proxy, e.g. SOCKS://h:p#{APP_NAME}."""
    host = cfg.socks_host
    if host in ("0.0.0.0", "::", ""):
        host = guess_lan_ip()
    if ":" in host:
        host = f"[{host}]"
    userinfo = ""
    if cfg.socks_username:
        raw = f"{cfg.socks_username}:{cfg.socks_password}".encode("utf-8")
        userinfo = base64.b64encode(raw).decode("ascii").rstrip("=") + "@"
    return f"socks://{userinfo}{host}:{cfg.socks_port}#{APP_NAME}"


def status_payload() -> dict:
    """small, frequently polled summary of the program state."""
    # read before taking STATE_LOCK: the lock order is MAIN_XRAY_LOCK first
    xray_running = main_xray_running()
    with STATE_LOCK:
        cfg = settings
        if advance_all_credibility_windows(cfg):
            bump_rev()
        now_ts = time.time()

        # last_refresh_end is on the stable clock, the browser wants epoch
        last_ts = next_ts = None
        if last_refresh_end is not None:
            last_ts = now_ts - (stable_clock_s() - last_refresh_end)
            if not refresh_running:
                next_ts = last_ts + cfg.refresh_interval_min * SEC_PER_MIN
        working = sum(
            1 for item in configs
            if item.checked and item.ping < 999.0
        )
        return {
            "rev": state_rev,
            "now": now_ts,
            "refreshing": refresh_running,
            "phase": refresh_phase,
            "done": refresh_done,
            "total": refresh_total,
            "check_total": refresh_check_total,
            "tasks": tasks_payload_locked(),
            "last_refresh_ts": last_ts,
            "next_refresh_ts": next_ts,
            "auto_select": auto_select,
            "max_consecutive_fails": cfg.max_consecutive_fails,
            "active_key": active_key,
            "active_name": active_name,
            "xray_running": xray_running,
            "socks_addr": format_host_port(cfg.socks_host, cfg.socks_port),
            "socks_link": socks_share_link(cfg),
            "count": len(configs),
            "working": working,
            "alerts": list(alerts),
            "boot_id": BOOT_ID,
        }


def api_status(_query: dict) -> dict:
    return status_payload()


def api_configs(_query: dict) -> dict:
    with STATE_LOCK:
        if advance_all_credibility_windows(settings):
            bump_rev()
        rows = [
            {
                "key": item.key,
                "name": item.name,
                "share_link": item.share_link,
                "score": round(item.score(), 4),
                "bonus": (
                    round(item.bonus(), 4)
                    if settings.n_credibility_windows > 0 else None
                ),
                "ping": round(item.ping, 3),
                "speed": round(item.speed, 1),
                "speed_test_passed": item.speed_test_passed,
                "speed_test_attempted": item.speed_test_attempted,
                "consecutive_fails": item.consecutive_fails,
                "checked": item.checked,
                "pinned": item.pinned,
            }
            for item in configs
        ]
        return {"rev": state_rev, "configs": rows}


def api_config_details(body: dict) -> dict:
    """return safe-to-display metadata for a config in any panel list."""
    key = str(body.get("key", ""))
    if not key:
        raise ApiError("config key is required")
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            config = next(
                (item for item in blocked_configs if item.key == key), None
            )
        if config is None:
            config = next(
                (item for item in deprived_configs if item.key == key), None
            )
        if config is None:
            link = next(
                (
                    item["share_link"] for item in local_entries()
                    if item["key"] == key
                ),
                "",
            )
            if not link:
                raise ApiError("config not found", 404)
            config = make_config(link)
        if config is None:
            raise ApiError("config not found", 404)
        snapshot = {
            "share_link": config.share_link,
            "name": config.name,
            "checked": config.checked,
            "ping": config.ping,
            "speed": config.speed,
            "speed_test_passed": config.speed_test_passed,
            "speed_test_attempted": config.speed_test_attempted,
            "recent_credibility_windows": list(
                config.recent_credibility_windows
            ),
            "n_credibility_windows": settings.n_credibility_windows,
            "score": config.score(),
        }

    try:
        parsed = parse_share_link(snapshot["share_link"])
    except ShareLinkError as error:
        raise ApiError(f"cannot parse config details: {error}", 400) from error
    stream = parsed.outbound.get("streamSettings", {})
    ping = snapshot["ping"]
    if not snapshot["checked"]:
        ping_text = "N/A"
    elif ping >= 999.0:
        ping_text = "failed"
    else:
        ping_text = f"{ping * 1000:.0f} ms"
    if not snapshot["speed_test_attempted"]:
        speed_text = "N/A"
    elif not snapshot["speed_test_passed"]:
        speed_text = "failed"
    else:
        speed_text = format_speed(snapshot["speed"])
    total = snapshot["n_credibility_windows"]
    if total > 0:
        passed = sum(snapshot["recent_credibility_windows"][-total:])
        credibility = f"{round(passed / total * 100)}% ({passed}/{total})"
    else:
        credibility = "N/A"
    return {
        "name": snapshot["name"],
        "share_link": snapshot["share_link"],
        "address": parsed.address,
        "protocol": parsed.protocol.upper(),
        "transport": str(stream.get("network", "raw")).lower(),
        "tls": str(stream.get("security", "none")).lower(),
        "score": f'{snapshot["score"]:.2f}',
        "ping": ping_text,
        "speed_result": speed_text,
        "credibility": credibility,
    }


def api_log_level(body: dict) -> dict:
    """change Python and Xray log verbosity without restarting Python."""
    global LOG_LEVEL
    level = str(body.get("level", "")).strip().lower()
    if level == "warn":
        level = "warning"
    if level not in ("error", "warning", "info", "debug"):
        raise ApiError("log level must be error, warning, info or debug")
    if level == LOG_LEVEL:
        return {"ok": True, "level": level}
    LOG_LEVEL = level
    LOG.setLevel(LOG_LEVELS[level])
    with STATE_LOCK:
        has_active = bool(active_link)
    if has_active and not restart_main_xray():
        return {
            "ok": True,
            "level": level,
            "note": "log level changed, but Xray could not be restarted",
        }
    return {"ok": True, "level": level}



def api_logs(query: dict) -> dict:
    try:
        after = int(query.get("after", "0"))
    except ValueError:
        after = 0
    lines, last = RING.since(after)
    return {"lines": lines, "last": last}


def api_activate(body: dict) -> dict:
    try:
        started = activate_config(str(body.get("key", "")))
    except KeyError:
        raise ApiError("config not found", 404) from None
    return {"ok": started}


def api_pin(body: dict) -> dict:
    with STATE_LOCK:
        keys = set(keys_from_body(body))
        found = [
            config for config in configs if config.key in keys
        ]
        if not found:
            raise ApiError("config not found", 404)
        pinned = body.get("pinned")
        for config in found:
            config.pinned = (
                bool(pinned) if pinned is not None
                else not config.pinned
            )
        bump_rev()
        return {
            "ok": True,
            "count": len(found),
            "pinned": found[0].pinned,
        }


def api_remove(body: dict) -> dict:
    keys = keys_from_body(body)
    removed = sum(remove_config(key, block=False) for key in keys)
    if not removed:
        raise ApiError("config not found", 404)
    return {"ok": True, "count": removed}


def api_block(body: dict) -> dict:
    keys = keys_from_body(body)
    removed = sum(remove_config(key, block=True) for key in keys)
    if not removed:
        raise ApiError("config not found", 404)
    return {"ok": True, "count": removed}


def api_refresh(_body: dict) -> dict:
    return {"ok": request_refresh(clear=False)}


def api_clear_refresh(_body: dict) -> dict:
    return {"ok": request_refresh(clear=True)}


def api_cancel_refresh(_body: dict) -> dict:
    return {"ok": cancel_refresh()}


def api_cancel_task(body: dict) -> dict:
    try:
        task_id = int(body.get("id", 0))
    except (TypeError, ValueError):
        raise ApiError("task id must be a number") from None
    return {"ok": cancel_task(task_id)}


def api_clear_failing(_body: dict) -> dict:
    return {"ok": True, "removed": clear_failing_configs()}


def api_auto_select(body: dict) -> dict:
    global auto_select
    with STATE_LOCK:
        auto_select = bool(body.get("value"))
        bump_rev()
    return {"ok": True}


def api_quit(_body: dict) -> dict:
    LOG.info("quit requested from the control panel")
    threading.Timer(0.3, request_stop).start()
    return {"ok": True}


def api_unblock(body: dict) -> dict:
    with STATE_LOCK:
        if body.get("all"):
            count = len(blocked_configs)
            blocked_configs.clear()
        else:
            keys = set(keys_from_body(body))
            before = len(blocked_configs)
            blocked_configs[:] = [
                item for item in blocked_configs if item.key not in keys
            ]
            count = before - len(blocked_configs)
        if count:
            bump_rev()
    return {"ok": True, "count": count}


def api_undeprive(body: dict) -> dict:
    with STATE_LOCK:
        if body.get("all"):
            count = len(deprived_configs)
            deprived_configs.clear()
        else:
            keys = set(keys_from_body(body))
            before = len(deprived_configs)
            deprived_configs[:] = [
                item for item in deprived_configs if item.key not in keys
            ]
            count = before - len(deprived_configs)
        if count:
            bump_rev()
    return {"ok": True, "count": count}


def api_check(body: dict) -> dict:
    """check and/or speed test selected configs in the background."""
    wanted = set(keys_from_body(body))
    with STATE_LOCK:
        found = [
            config.key for config in configs if config.key in wanted
        ]
        if not found:
            raise ApiError("config not found", 404)
    with_speed = bool(body.get("speed"))
    with_check = bool(body.get("check", True))
    if not with_speed and not with_check:
        raise ApiError("nothing to do")
    if with_check and with_speed:
        name = "check + speed test"
    elif with_speed:
        name = "speed test"
    else:
        name = "check"
    task = create_task(name, "check")
    with STATE_LOCK:
        task.stage = "checking" if with_check else "speed testing"
        task.total = len(found)
    threading.Thread(
        target=run_manual_check_task,
        args=(task, found, with_speed, with_check),
        daemon=True,
    ).start()
    return {"ok": True, "count": len(found), "task": task.id}


def api_speed_test_top(body: dict) -> dict:
    """speed test the best scoring working configs in the background."""
    try:
        wanted = int(body.get("count", 0))
    except (TypeError, ValueError):
        raise ApiError("count must be a number") from None
    activate_fastest = bool(body.get("activate", True))
    with STATE_LOCK:
        working = sum(
            1 for item in configs
            if item.checked and item.ping < 999.0
        )
    count = max(0, min(wanted, working))
    task = None
    if count > 0:
        task = create_task(
            "speed test top " + count_noun(count, "config"), "check"
        )
        with STATE_LOCK:
            task.stage = "speed testing"
            task.total = count
        threading.Thread(
            target=run_speed_test_top_task,
            args=(task, count, activate_fastest),
            daemon=True,
        ).start()
    return {
        "ok": True,
        "count": count,
        "working": working,
        "task": task.id if task is not None else None,
    }


def api_search(body: dict) -> dict:
    """regex search for the panel, using the same engine as the filters.

    matches the pattern anywhere in the name or the share link and returns
    the keys of the matching configs (scope "configs"), local configs
    (scope "local"), blocked configs (scope "blocked") or deprived configs
    (scope "deprived").
    """
    try:
        pattern = compile_regex(str(body.get("pattern", "")))
    except re.error as error:
        return {"ok": False, "error": f"invalid regular expression: {error}"}
    scope = body.get("scope")
    if scope is None:
        scope = "configs"
    elif not isinstance(scope, str):
        raise ApiError("scope must be a string")
    if scope == "local":
        items = [
            (row["key"], row["name"], row["share_link"])
            for row in local_entries()
        ]
    else:
        # the three state lists all hold objects with a key, name and link
        with STATE_LOCK:
            source_list = {
                "blocked": blocked_configs,
                "deprived": deprived_configs,
            }.get(scope, configs)
            items = [
                (item.key, item.name, item.share_link)
                for item in source_list
            ]
    # matched outside the lock, a slow pattern must not block the state
    keys = [
        key
        for key, name, link in items
        if pattern.search(name) or pattern.search(link)
    ]
    return {"ok": True, "keys": keys}


def api_local_list(_query: dict) -> dict:
    return {"configs": local_entries()}


def api_local_add(body: dict) -> dict:
    links = extract_share_links(str(body.get("text", "")))
    if not links:
        raise ApiError("no valid share links found")
    try:
        added = local_add(links)
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    _, _, filtered = add_links(links)
    return {
        "ok": True,
        "found": len(links),
        "added": added,
        "filtered": filtered,
    }


def api_local_remove(body: dict) -> dict:
    try:
        removed = local_remove(set(keys_from_body(body)))
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    if not removed:
        raise ApiError("config not found in local-configs.txt", 404)
    return {"ok": True, "count": removed}


def api_local_check(body: dict) -> dict:
    """check or speed test selected local configs, like api_check.

    like activate_local, a local config that is missing from the config
    list joins it first, so that it can be checked or speed tested.
    """
    wanted = set(keys_from_body(body))
    rows = [row for row in local_entries() if row["key"] in wanted]
    if not rows:
        raise ApiError("config not found in local-configs.txt", 404)
    with STATE_LOCK:
        added = False
        for row in rows:
            config = make_config(row["share_link"])
            if config is not None and find_config(config.key) is None:
                configs.append(config)
                added = True
        if added:
            bump_rev()
    return api_check(body)


def api_local_activate(body: dict) -> dict:
    try:
        return {"ok": activate_local(str(body.get("key", "")))}
    except KeyError:
        raise ApiError("config not found", 404) from None


def api_local_from_configs(body: dict) -> dict:
    """copy working (or all) configs into local-configs.txt."""
    everything = body.get("mode") == "all"
    with STATE_LOCK:
        links = [
            item.share_link
            for item in configs
            if everything or (item.checked and item.ping < 999.0)
        ]
    try:
        added = local_add(links)
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    return {"ok": True, "added": added, "total": len(links)}


def api_readme(_query: dict) -> dict:
    """the text of README.md next to the script, for the readme page."""
    try:
        with open(README_PATH, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        raise ApiError("README.md not found", 404) from None
    return {"name": os.path.basename(README_PATH), "text": text}


def api_settings_get(_query: dict) -> dict:
    try:
        with open(SETTINGS_PATH, encoding="utf-8") as handle:
            settings_text = handle.read()
    except OSError:
        settings_text = DEFAULT_SETTINGS_TEXT
    with STATE_LOCK:
        if expire_deprived_locked():
            bump_rev()
        now_ts = time.time()
        return {
            "settings_toml": settings_text,
            "settings_name": os.path.basename(SETTINGS_PATH),
            "version": VERSION,
            "log_level": LOG_LEVEL,
            "blocked": [
                {
                    "key": b.key,
                    "name": b.name,
                    "share_link": b.share_link,
                }
                for b in blocked_configs
            ],
            "deprived": [
                {
                    "key": item.key,
                    "name": item.name,
                    "share_link": item.share_link,
                    "expires_at": item.expires_at,
                    "remaining_s": max(0, item.expires_at - now_ts),
                }
                for item in deprived_configs
            ],
        }


def make_panel_server(cfg: Settings) -> http.server.ThreadingHTTPServer:
    """create (and bind) the control panel server."""

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        # on Windows SO_REUSEADDR would let a second instance bind the
        # same port instead of failing, so it stays off there
        allow_reuse_address = not IS_WINDOWS
        address_family = (
            socket.AF_INET6 if ":" in cfg.panel_host else socket.AF_INET
        )

    return Server((cfg.panel_host, cfg.panel_port), PanelHandler)


def close_panel_server(server: Any) -> None:
    """stop a panel server and release its listening socket."""
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        except OSError:
            pass


def apply_settings(new: Settings, new_server: Any, current_token: str) -> str:
    """switch to new settings, restarting what needs restarting."""
    global settings, panel_server
    with STATE_LOCK:
        old = settings
        advance_all_credibility_windows(old)
        settings = new
        crises_ended = (
            new.crisis_timeout_min <= 0
            and end_crisis_and_outage_freeze_locked()
        )
        for config in configs:
            if new.n_credibility_windows:
                del config.recent_credibility_windows[
                    :-new.n_credibility_windows
                ]
            else:
                config.recent_credibility_windows.clear()
        bump_rev()
    notes: list = []
    if crises_ended:
        LOG.info("crises are disabled; crisis mode and outage freeze ended")

    # new password: everybody except the saving browser must log in again
    if new.panel_password != old.panel_password:
        with SESSIONS_LOCK:
            sessions.clear()
            if current_token and new.panel_password:
                sessions[current_token] = time.monotonic()

    # proxy settings changed: restart Xray
    proxy_changed = (
        new.socks_host, new.socks_port, new.socks_username,
        new.socks_password, new.direct_domains, new.direct_ips,
        new.direct_geosites, new.blocked_domains, new.blocked_ips,
        new.blocked_geosites, new.xray,
    ) != (
        old.socks_host, old.socks_port, old.socks_username,
        old.socks_password, old.direct_domains, old.direct_ips,
        old.direct_geosites, old.blocked_domains, old.blocked_ips,
        old.blocked_geosites, old.xray,
    )
    if proxy_changed and not restart_main_xray():
        notes.append("xray could not restart, check the logs")

    # new listen address: serve there and retire the old server
    if new_server is not None:
        retired = panel_server
        panel_server = new_server
        threading.Thread(target=new_server.serve_forever, daemon=True).start()
        if retired is not None:
            threading.Timer(
                1.0, close_panel_server, args=(retired,)
            ).start()
        notes.append(
            f"control panel moved to "
            f"{format_host_port(new.panel_host, new.panel_port)}"
        )
    WAKE.set()  # let the scheduler re-read the refresh interval
    return "; ".join(notes)


def api_settings_save(body: dict, token: str) -> dict:
    """validate and apply a new settings.toml text."""
    text = str(body.get("text", ""))
    try:
        new = parse_settings_text(text, os.path.dirname(SETTINGS_PATH))
    except SettingsError as error:
        raise ApiError(str(error)) from error
    new_server = None
    old = settings
    if (new.panel_host, new.panel_port) != (old.panel_host, old.panel_port):
        try:
            new_server = make_panel_server(new)
        except OSError as error:
            raise ApiError(
                f"cannot listen on the new panel address: {error}"
            ) from error
    try:
        write_text_atomic(SETTINGS_PATH, text)
    except OSError as error:
        if new_server is not None:
            try:
                new_server.server_close()
            except OSError:
                pass
        raise ApiError(f"cannot write settings.toml: {error}") from error
    note = apply_settings(new, new_server, token)
    return {"ok": True, "note": note}


GET_ROUTES: dict = {
    "/api/status": api_status,
    "/api/configs": api_configs,
    "/api/logs": api_logs,
    "/api/settings": api_settings_get,
    "/api/local": api_local_list,
    "/api/readme": api_readme,
}
POST_ROUTES: dict = {
    "/api/activate": api_activate,
    "/api/details": api_config_details,
    "/api/log_level": api_log_level,
    "/api/pin": api_pin,
    "/api/remove": api_remove,
    "/api/block": api_block,
    "/api/refresh": api_refresh,
    "/api/clear_refresh": api_clear_refresh,
    "/api/cancel_refresh": api_cancel_refresh,
    "/api/cancel_task": api_cancel_task,
    "/api/clear_failing": api_clear_failing,
    "/api/auto_select": api_auto_select,
    "/api/quit": api_quit,
    "/api/unblock": api_unblock,
    "/api/undeprive": api_undeprive,
    "/api/check": api_check,
    "/api/speed_test_top": api_speed_test_top,
    "/api/search": api_search,
    "/api/local/add": api_local_add,
    "/api/local/remove": api_local_remove,
    "/api/local/check": api_local_check,
    "/api/local/activate": api_local_activate,
    "/api/local/from_configs": api_local_from_configs,
}


class PanelHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        LOG.debug("panel: " + format, *args)

    # helpers
    def send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        cookie: str = "",
        cache: str = "no-store",
        locked_down: bool = False,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if locked_down:
                # a file opened on its own (e.g. an svg) must not run code
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                )
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            # client disconnected, stopped reading, or timed out
            self.close_connection = True
            return

    def send_json(self, status: int, data: dict, cookie: str = "") -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_bytes(status, body, "application/json", cookie)

    def send_font(self, relative: str) -> None:
        """serve one of the known font files (whitelist, no traversal)."""
        if relative not in FONT_FILES or not relative.endswith(".ttf"):
            self.send_json(404, {"error": "not found"})
            return
        try:
            path = os.path.join(FONTS_DIR, *relative.split("/"))
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            self.send_json(404, {"error": "font not available"})
            return
        self.send_bytes(
            200, body, "font/ttf", cache="public, max-age=86400"
        )

    def send_readme_file(self, relative: str) -> None:
        """serve an image of the readme page (whitelist, no traversal)."""
        name = urllib.parse.unquote(relative)
        kind = README_IMAGE_TYPES.get(os.path.splitext(name)[1].lower())
        try:
            root = os.path.realpath(SCRIPT_DIR)
            path = os.path.realpath(os.path.join(root, *name.split("/")))
            inside = os.path.commonpath([root, path]) == root
            if kind is None or not inside:
                raise OSError("not an image of the script directory")
            with open(path, "rb") as handle:
                body = handle.read()
        except (OSError, ValueError):
            self.send_json(404, {"error": "not found"})
            return
        self.send_bytes(200, body, kind, locked_down=True)

    def session_token(self) -> str:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return value
        return ""

    def is_authorized(self) -> bool:
        if not settings.panel_password:
            return True
        token = self.session_token()
        with SESSIONS_LOCK:
            return bool(token) and token in sessions

    # request handling
    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path in ("/", "/index.html"):
            try:
                with open(INDEX_PATH, "rb") as handle:
                    body = handle.read()
            except OSError as error:
                LOG.error("could not read index.html: %s", error)
                self.send_bytes(
                    500, b"index.html is not available",
                    "text/plain; charset=utf-8"
                )
                return
            self.send_bytes(200, body, "text/html; charset=utf-8")
            return
        if parsed.path == "/favicon.svg":
            self.send_bytes(
                200,
                FAVICON_SVG.encode("utf-8"),
                "image/svg+xml",
                cache="public, max-age=86400",
            )
            return
        if parsed.path.startswith("/fonts/"):
            self.send_font(parsed.path[len("/fonts/"):])
            return
        if parsed.path.startswith(README_FILES_PREFIX):
            if not self.is_authorized():
                self.send_json(401, {"error": "login required"})
                return
            self.send_readme_file(parsed.path[len(README_FILES_PREFIX):])
            return
        handler = GET_ROUTES.get(parsed.path)
        if handler is None:
            self.send_json(404, {"error": "not found"})
            return
        if not self.is_authorized():
            self.send_json(401, {"error": "login required"})
            return
        query = dict(urllib.parse.parse_qsl(parsed.query))
        try:
            self.send_json(200, handler(query))
        except ApiError as error:
            self.send_json(error.status, {"error": str(error)})
        except Exception:
            LOG.exception("api error on %s", parsed.path)
            self.send_json(500, {"error": "internal error"})

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > 4 * 1024 * 1024:
            # the unread body would corrupt the next keep-alive request
            self.close_connection = True
            status = 400 if length < 0 else 413
            self.send_json(status, {"error": "bad or oversized request"})
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
        except ValueError:
            self.send_json(400, {"error": "bad json"})
            return

        # login is the only unauthenticated endpoint
        if path == "/api/login":
            self.handle_login(body)
            return
        if not self.is_authorized():
            self.send_json(401, {"error": "login required"})
            return
        try:
            if path == "/api/settings":
                result = api_settings_save(body, self.session_token())
            elif path in POST_ROUTES:
                result = POST_ROUTES[path](body)
            else:
                self.send_json(404, {"error": "not found"})
                return
            self.send_json(200, result)
        except ApiError as error:
            self.send_json(error.status, {"error": str(error)})
        except Exception:
            LOG.exception("api error on %s", path)
            self.send_json(500, {"error": "internal error"})

    def handle_login(self, body: dict) -> None:
        expected = settings.panel_password
        given = str(body.get("password", ""))
        if expected:
            try:
                matches = hmac.compare_digest(
                    given.encode("utf-8"), expected.encode("utf-8")
                )
            except UnicodeError:
                matches = False
            if not matches:
                time.sleep(0.7)  # slows down password guessing
                self.send_json(401, {"error": "wrong password"})
                return
        token = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            sessions[token] = time.monotonic()
            while len(sessions) > MAX_SESSIONS:  # drop the oldest login
                del sessions[next(iter(sessions))]
        cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"
        self.send_json(200, {"ok": True}, cookie)


# startup and shutdown

def request_stop() -> None:
    """ask every loop to finish (signal handlers and the quit button)."""
    STOP.set()
    CANCEL_REFRESH.set()
    WAKE.set()
    with STATE_LOCK:
        tasks = list(TASKS.values())
        if recheck_task is not None and not any(
            task is recheck_task for task in tasks
        ):
            tasks.append(recheck_task)
    for task in tasks:
        task.cancel_event.set()
    for task in tasks:
        cancel_fetch_sockets(task.cancel_event)
    kill_temporary_processes()


def handle_signal(_signum: int, _frame: Any) -> None:
    if STOP.is_set():
        # second interrupt: leave immediately
        kill_all_processes()
        os._exit(130)
    LOG.info("shutting down (press ctrl+c again to force)")
    # run in a thread: signal handlers must not take locks themselves
    threading.Thread(target=request_stop, daemon=True).start()


def warn_about_exposure(cfg: Settings) -> None:
    """warn when the panel is reachable by others with a weak password."""
    exposed = cfg.panel_host not in ("127.0.0.1", "::1", "localhost")
    if exposed and cfg.panel_password in ("", "admin"):
        LOG.warning(
            "the control panel listens on %s with a default or empty "
            "password, change it in settings.toml",
            cfg.panel_host,
        )
    exposed = cfg.socks_host not in ("127.0.0.1", "::1", "localhost")
    if exposed and not cfg.socks_username:
        LOG.warning(
            "the socks proxy listens on %s without authentication",
            cfg.socks_host,
        )


def positive_int(text: str) -> int:
    """argparse type for integers of at least 1."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {text}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def build_argument_parser() -> argparse.ArgumentParser:
    """build the command-line parser, including the generated help page."""
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            f"keep a SOCKS proxy running through the best working V2Ray "
            f"config. {APP_NAME} gathers share links from files and URLs, "
            f"checks and scores them, switches configs when needed, and "
            f"provides a web control panel."
        ),
        epilog=(
            f"IMPORTANT NOTICE: if you want to route this device's traffic "
            f"through {APP_NAME}, make sure it is excluded and not routed "
            f"through itself! for example, use direct connections for "
            f"the python, python3, py and xray processes (with .exe on "
            f"Windows). on Android, tell your VPN to bypass the Termux app."
        ),
    )
    parser.add_argument(
        "-s",
        "--settings",
        metavar="FILE",
        default=SETTINGS_PATH,
        help=(
            "use FILE instead of the default var/settings.toml "
            "(relative to the current directory)"
        ),
    )
    parser.add_argument(
        "-l",
        "--log-level",
        metavar="LEVEL",
        choices=list(LOG_LEVELS),
        default="info",
        help="log verbosity: one of error, warn, info, debug (default: info)",
    )
    parser.add_argument(
        "-L",
        "--log-file",
        metavar="FILE",
        default=LOG_PATH,
        help=(
            "write logs to FILE, or use none to disable file logging "
            "(default: var/log.txt next to the script)"
        ),
    )
    parser.add_argument(
        "-m",
        "--log-lines",
        metavar="N",
        type=positive_int,
        default=2048,
        help="keep at most N lines in the log file (default: 2048)",
    )
    parser.add_argument(
        "--update-xray",
        action="store_true",
        help=("force download and install the latest Xray release "
              "before starting"),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    global settings, panel_server, SETTINGS_PATH
    args = build_argument_parser().parse_args(argv)
    SETTINGS_PATH = os.path.abspath(os.path.expanduser(args.settings))
    log_file = (
        None if args.log_file.lower() == "none"
        else os.path.abspath(os.path.expanduser(args.log_file))
    )
    check_environment()
    settings = load_settings_file(SETTINGS_PATH)
    setup_logging(args.log_level, log_file, args.log_lines)
    ensure_xray(force=args.update_xray, user_agent=settings.user_agent)
    if ensure_ca_bundle(
        settings.verify_tls, settings.user_agent
    ):
        clear_tls_contexts()
    ensure_fonts(settings.user_agent)
    load_state()
    warn_about_exposure(settings)

    # control panel
    try:
        panel_server = make_panel_server(settings)
    except OSError as error:
        print(f"{APP_NAME}: cannot start the control panel: {error}")
        return 1
    threading.Thread(target=panel_server.serve_forever, daemon=True).start()
    LOG.info(
        "control panel: http://%s/",
        format_host_port(settings.panel_host, settings.panel_port),
    )

    # background threads, signals, and the Xray process of the saved config
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    if hasattr(signal, "SIGBREAK"):  # ctrl+break on Windows
        signal.signal(signal.SIGBREAK, handle_signal)
    threading.Thread(target=saver_loop, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=recheck_loop, daemon=True).start()
    restart_main_xray()

    # run until stopped
    try:
        scheduler_loop()
    except KeyboardInterrupt:
        request_stop()

    # clean shutdown
    LOG.info("stopping")
    stop_main_xray()
    kill_all_processes()
    flush_state(force=True)
    if panel_server is not None:
        close_panel_server(panel_server)
    return 0


# control panel favicon

FAVICON_SVG: str = """<?xml version="1.0" encoding="UTF-8"?>
<svg
  xmlns="http://www.w3.org/2000/svg"
  xmlns:xlink="http://www.w3.org/1999/xlink"
  width="64" height="64" viewBox="0 0 64 64">
  <g id="Layer_1" data-name="Layer 1">
    <rect x="0" y="0" width="64" height="64" fill="#000000"/>
    <circle cx="32" cy="32" r="32" fill="#ffffff"/>
    <circle cx="18" cy="21" r="6" fill="#000000"/>
    <circle cx="46" cy="21" r="6" fill="#000000"/>
    <circle cx="32" cy="49" r="6" fill="#000000"/>
    <polygon
      points="18,21 46,21 32,49"
      fill="none" stroke="#000000" stroke-width="3"
      stroke-miterlimit="10"/>
  </g>
</svg>"""



if __name__ == "__main__":
    sys.exit(main())
