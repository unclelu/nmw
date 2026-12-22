"""The only file-writing entry point: atomic writes and two-stage batch commit."""

import csv
import io
import os
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

__all__ = [
    "atomic_write",
    "commit_files_atomically",
    "render_csv",
]

_REPLACE_RETRIES = 5
_REPLACE_DELAY_SECONDS = 0.05


def _to_bytes(content: str | bytes) -> bytes:
    if isinstance(content, bytes):
        return content
    return content.encode("utf-8")


def _replace_with_retry(tmp: Path, target: Path) -> None:
    for attempt in range(_REPLACE_RETRIES + 1):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            if attempt >= _REPLACE_RETRIES:
                raise
            time.sleep(_REPLACE_DELAY_SECONDS)


def _stage_temp_file(target: Path, content: str | bytes) -> Path:
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=f".{target.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(_to_bytes(content))
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


def atomic_write(path: Path, content: str | bytes) -> None:
    target = Path(path)
    tmp = _stage_temp_file(target, content)
    try:
        _replace_with_retry(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def commit_files_atomically(files: Mapping[Path, str | bytes]) -> None:
    """Stage every temp file first, then replace targets one by one.

    If staging fails, all staged temp files are removed and no target file
    is modified. If the OS fails mid-commit, already-replaced files keep
    their new content and not-yet-replaced files keep the old content; the
    exception propagates so the process exits nonzero.
    """
    staged: list[tuple[Path, Path]] = []
    try:
        for target, content in files.items():
            staged.append((_stage_temp_file(Path(target), content), Path(target)))
    except BaseException:
        for tmp, _target in staged:
            tmp.unlink(missing_ok=True)
        raise
    for tmp, target in staged:
        try:
            _replace_with_retry(tmp, target)
        except BaseException:
            for remaining, _t in staged:
                remaining.unlink(missing_ok=True)
            raise


def render_csv(rows: Sequence[Sequence[object]]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for row in rows:
        writer.writerow(list(row))
    return output.getvalue()
