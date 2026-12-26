"""Watchdog-based project file monitoring with debouncing."""

import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from projectdna.indexer.exclusions import (
    is_indexable_source_file,
    resolve_within_root,
)

DEBOUNCE_DELAY_SECONDS = 0.5


class DebouncedChangeHandler(FileSystemEventHandler):
    """
    Filesystem event handler that filters excluded files and debounces burst events.
    """

    def __init__(
        self,
        project_id: int,
        root_path: Path,
        change_callback: Callable[[int, Path, Path], None],
        debounce_delay: float = DEBOUNCE_DELAY_SECONDS,
    ):
        super().__init__()
        self.project_id = project_id
        self.root_path = root_path.resolve()
        self.change_callback = change_callback
        self.debounce_delay = debounce_delay

        self._lock = threading.Lock()
        self._active_condition = threading.Condition()
        self._active_count = 0
        self._cancelled = False
        self._timers: Dict[str, threading.Timer] = {}

    def _should_handle(self, path_str: str) -> bool:
        try:
            resolved_p, _ = resolve_within_root(path_str, self.root_path)
            if not is_indexable_source_file(path_str, root_path=self.root_path):
                return False
            if not is_indexable_source_file(resolved_p, root_path=self.root_path):
                return False
            return True
        except (OSError, RuntimeError, ValueError):
            return False

    def _enqueue_change(self, file_path_str: str) -> None:
        if self._cancelled:
            return
        if not self._should_handle(file_path_str):
            return

        norm_path = Path(file_path_str).resolve()

        with self._lock:
            if self._cancelled:
                return
            key = norm_path.as_posix()
            if key in self._timers:
                self._timers[key].cancel()

            timer = threading.Timer(
                self.debounce_delay,
                self._fire_change,
                args=(norm_path,),
            )
            self._timers[key] = timer
            timer.start()

    def _fire_change(self, file_path: Path) -> None:
        with self._lock:
            self._timers.pop(file_path.as_posix(), None)

        with self._active_condition:
            if self._cancelled:
                return
            self._active_count += 1
        try:
            self.change_callback(self.project_id, self.root_path, file_path)
        except Exception:
            pass
        finally:
            with self._active_condition:
                self._active_count -= 1
                self._active_condition.notify_all()

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue_change(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue_change(event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue_change(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue_change(event.src_path)
            if hasattr(event, "dest_path"):
                self._enqueue_change(event.dest_path)

    def cancel_all(self, wait: bool = False, timeout: float = 2.0) -> bool:
        """
        Cancel pending debounce timers. When ``wait`` is True, wait (bounded)
        for already-running callbacks to complete and report whether they did.
        """
        with self._lock:
            self._cancelled = True
            timers = list(self._timers.values())
            self._timers.clear()
        for timer in timers:
            timer.cancel()

        if not wait:
            return True

        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._active_condition:
            while self._active_count > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._active_condition.wait(remaining)
            return True

    @property
    def active_callback_count(self) -> int:
        with self._active_condition:
            return self._active_count


class ProjectWatcherManager:
    """Manages active watchdog observers across all registered projects."""

    def __init__(self, change_callback: Callable[[int, Path, Path], None]):
        self.change_callback = change_callback
        self._observer: Optional[Observer] = None
        self._watches: Dict[int, Any] = {}  # project_id -> watchdog watch object
        self._handlers: Dict[int, DebouncedChangeHandler] = {}
        # Reentrant so watch_project can safely refresh an existing watch via
        # unwatch_project/start while holding the manager lock.
        self._lock = threading.RLock()

    def start(self) -> None:
        with self._lock:
            if self._observer is None:
                self._observer = Observer()
                self._observer.daemon = True
                self._observer.start()

    def stop(self, timeout: float = 2.0) -> bool:
        """Stop observer and debounce timers; return False if a callback remains active."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        handlers_stopped = True
        with self._lock:
            handlers = list(self._handlers.values())
            self._handlers.clear()

            if self._observer:
                try:
                    self._observer.stop()
                    remaining = max(0.0, deadline - time.monotonic())
                    self._observer.join(timeout=remaining)
                except Exception:
                    pass
                self._observer = None
                self._watches.clear()

        for handler in handlers:
            remaining = max(0.0, deadline - time.monotonic())
            if not handler.cancel_all(wait=True, timeout=remaining):
                handlers_stopped = False
        return handlers_stopped

    def watch_project(self, project_id: int, root_path: str) -> bool:
        p = Path(root_path).resolve()
        if not p.exists() or not p.is_dir():
            return False

        with self._lock:
            if self._observer is None:
                self.start()

            # If already watching this project, unwatch first to refresh
            if project_id in self._watches:
                self.unwatch_project(project_id)

            handler = DebouncedChangeHandler(
                project_id=project_id,
                root_path=p,
                change_callback=self.change_callback,
            )
            try:
                watch = self._observer.schedule(handler, str(p), recursive=True)
                self._watches[project_id] = watch
                self._handlers[project_id] = handler
                return True
            except Exception:
                return False

    def unwatch_project(self, project_id: int) -> None:
        with self._lock:
            handler = self._handlers.pop(project_id, None)
            if handler:
                handler.cancel_all()

            watch = self._watches.pop(project_id, None)
            if watch and self._observer:
                try:
                    self._observer.unschedule(watch)
                except Exception:
                    pass
