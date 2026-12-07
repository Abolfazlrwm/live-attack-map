"""Incremental JSONL reader used by the live dashboard.

The tailer deliberately reads bytes instead of text. Text-mode ``tell()`` is
opaque on several platforms and an incomplete final line would otherwise be
silently skipped when the poll offset advances past it.

The file is opened per poll rather than held open, so an external rotator
(or the honeypot's own rotation) can rename it even on Windows, where an open
handle would block the rename.

Because the file is not held open, records appended between the last poll and
a rename would be stranded in the rotated file. Before following the new file
the tailer therefore finishes the old one, which it finds as ``<name>.1`` (the
honeypot's own scheme and logrotate's default) and recognises by its device
and inode, never by name alone.
"""

from __future__ import annotations

import os
from pathlib import Path

#: Bytes read per backwards step when loading the tail of a large log.
TAIL_CHUNK_BYTES = 64 * 1024
#: Suffix a rotation gives the file that was being followed.
ROTATED_SUFFIX = ".1"

FileIdentity = tuple[int, int]


def _decode(line: bytes) -> str:
    return line.decode("utf-8", errors="replace")


def _scan_backwards(handle, wanted: int, chunk_size: int) -> tuple[bytes, int]:
    """Read whole chunks from the end until ``wanted + 1`` newlines are buffered.

    Returns the buffered bytes and the file offset they start at. One extra
    newline guarantees the first kept line is complete even when the scan
    stops in the middle of a record; with ``wanted == 0`` the scan still finds
    the last newline, so a resume offset never lands inside a partial record.
    """
    position = handle.seek(0, os.SEEK_END)
    chunks: list[bytes] = []
    newlines = 0
    while position > 0 and newlines <= wanted:
        step = min(chunk_size, position)
        position -= step
        handle.seek(position)
        chunk = handle.read(step)
        chunks.append(chunk)
        newlines += chunk.count(b"\n")
    return b"".join(reversed(chunks)), position


def read_tail(
    path: Path, max_lines: int, *, chunk_size: int = TAIL_CHUNK_BYTES
) -> tuple[list[str], int, FileIdentity | None]:
    """Return the last ``max_lines`` complete lines of ``path`` without scanning it all.

    The file is read backwards in ``chunk_size`` blocks, so the cost depends
    on how much history is requested rather than on the size of the log.

    Returns ``(lines, resume_offset, identity)``:

    * ``lines`` are oldest-first and exclude blank lines;
    * ``resume_offset`` is the byte offset just past the last complete line, so a
      partially written final record is left for the live tailer to finish;
    * ``identity`` is the ``(st_dev, st_ino)`` of the file actually read, or
      ``None`` when the file does not exist.
    """
    wanted = max(0, max_lines)
    try:
        with Path(path).open("rb") as handle:
            stat = os.fstat(handle.fileno())
            identity = (stat.st_dev, stat.st_ino)
            data, position = _scan_backwards(handle, wanted, chunk_size)
    except FileNotFoundError:
        return [], 0, None

    last_newline = data.rfind(b"\n")
    if last_newline == -1:
        # Empty, or not a single complete line yet: the tailer picks it up later.
        return [], position, identity

    resume_offset = position + last_newline + 1
    if wanted == 0:
        return [], resume_offset, identity
    segments = data[:last_newline].split(b"\n")
    if position > 0:
        segments = segments[1:]  # may start mid-record
    lines = [_decode(segment) for segment in segments if segment.strip()]
    return lines[-wanted:], resume_offset, identity


class LogTailer:
    """Read complete, newly appended lines from a log file.

    Args:
        path: File to follow.
        start_at_end: Skip existing content on the first poll **when the file
            already exists**. This is the normal live-tail behaviour; tests can
            disable it to read fixtures. A log that only appears after the
            tailer started (fresh deploys where the honeypot and dashboard
            boot together) is read from its beginning so early attacks are
            never dropped.
    """

    def __init__(self, path: Path, *, start_at_end: bool = True) -> None:
        self.path = Path(path)
        self.start_at_end = start_at_end
        # Content that lands between "tailer started" and "file first seen"
        # is new data for us, not history to skip.
        self._skip_existing = bool(start_at_end and self.path.exists())
        self._offset = 0
        self._buffer = b""
        self._identity: FileIdentity | None = None
        self._initialized = False

    def _file_identity(self) -> FileIdentity | None:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return None
        return stat.st_dev, stat.st_ino

    def _reset(self, *, at_end: bool) -> None:
        self._buffer = b""
        try:
            self._offset = self.path.stat().st_size if at_end else 0
        except FileNotFoundError:
            self._offset = 0
        self._identity = self._file_identity()
        self._initialized = True

    def _finish_rotated_file(self) -> list[str]:
        """Lines still unread in the file that a rotation just renamed away.

        Only a file whose ``(st_dev, st_ino)`` matches the one being followed
        is read, so an unrelated ``.1`` file is never replayed. The rotated
        file receives no further writes, so a final line without a newline is
        complete as it stands.
        """
        pending = self._buffer
        self._buffer = b""
        if self._identity is not None:
            candidate = self.path.with_name(self.path.name + ROTATED_SUFFIX)
            try:
                with candidate.open("rb") as handle:
                    stat = os.fstat(handle.fileno())
                    if (stat.st_dev, stat.st_ino) == self._identity:
                        handle.seek(self._offset)
                        pending += handle.read()
            except OSError:
                pass  # not rotated by rename (deleted, copytruncate): nothing to recover
        return [_decode(line) for line in pending.split(b"\n") if line.strip()]

    def prime(self, max_lines: int) -> list[str]:
        """Load up to ``max_lines`` of history and continue exactly where it ends.

        History and live tailing share one byte offset, so a record appended
        while the dashboard boots is delivered exactly once: either in the
        returned history or by the next :meth:`read_new_lines` call, never
        both and never neither. A missing file is left for
        :meth:`read_new_lines`, which reads it from the start once it appears.
        """
        lines, offset, identity = read_tail(self.path, max_lines)
        if identity is None:
            self._skip_existing = False
            return []
        self._buffer = b""
        self._offset = offset
        self._identity = identity
        self._initialized = True
        return lines

    def read_new_lines(self) -> list[str]:
        """Return complete lines appended since the previous call.

        A trailing line without a newline is kept in an internal buffer until
        it is completed. Rotation (rename/replace) and truncation reset the
        stream so the new file is read from its beginning; after a rename the
        unread end of the rotated file is returned first.
        """
        if not self.path.exists():
            carried = self._finish_rotated_file() if self._initialized else []
            self._identity = None
            self._buffer = b""
            self._offset = 0
            self._initialized = False
            # Whatever appears at this path from now on is new data.
            self._skip_existing = False
            return carried

        identity = self._file_identity()
        size = self.path.stat().st_size

        carried: list[str] = []
        if not self._initialized:
            self._reset(at_end=self._skip_existing)
            identity = self._identity
            size = self.path.stat().st_size
        if identity != self._identity or size < self._offset:
            if identity != self._identity:
                carried = self._finish_rotated_file()
            self._reset(at_end=False)
            size = self.path.stat().st_size
            if size == 0:
                return carried

        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            chunk = handle.read()

        self._offset += len(chunk)
        self._buffer += chunk

        *complete, remainder = self._buffer.split(b"\n")
        self._buffer = remainder
        return carried + [_decode(line) for line in complete if line.strip()]
