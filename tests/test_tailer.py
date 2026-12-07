from __future__ import annotations

import json
import random

import pytest

from dashboard.tailer import LogTailer, read_tail


def test_tailer_waits_for_complete_line(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 1}', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=False)

    assert tailer.read_new_lines() == []

    with path.open("a", encoding="utf-8") as handle:
        handle.write('\n{"n": 2}\n{"n": 3}')
    lines = tailer.read_new_lines()
    assert [json.loads(line)["n"] for line in lines] == [1, 2]
    assert tailer.read_new_lines() == []

    with path.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    assert [json.loads(line)["n"] for line in tailer.read_new_lines()] == [3]


def test_tailer_resets_after_rotation(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"old": true}\n', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=False)
    assert len(tailer.read_new_lines()) == 1

    rotated = tmp_path / "attacks.jsonl.1"
    path.replace(rotated)
    path.write_text('{"new": true}\n', encoding="utf-8")

    lines = tailer.read_new_lines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"new": True}


def _numbers(lines):
    return [json.loads(line)["n"] for line in lines]


def test_records_written_just_before_rotation_are_not_lost(tmp_path):
    # Regression: a record appended after the last poll and then rotated away
    # (rename to .1, new file created) was never delivered.
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 0}\n', encoding="utf-8")
    tailer = LogTailer(path)
    tailer.prime(10)
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"n": 1}\n{"n": 2}\n')
    path.replace(tmp_path / "attacks.jsonl.1")
    path.write_text('{"n": 3}\n', encoding="utf-8")

    assert _numbers(tailer.read_new_lines()) == [1, 2, 3]
    assert tailer.read_new_lines() == []


def test_partial_record_is_completed_from_the_rotated_file(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 1}\n{"n": ', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=False)
    assert _numbers(tailer.read_new_lines()) == [1]
    with path.open("a", encoding="utf-8") as handle:
        handle.write("2}\n")
    path.replace(tmp_path / "attacks.jsonl.1")
    path.write_text('{"n": 3}\n', encoding="utf-8")

    assert _numbers(tailer.read_new_lines()) == [2, 3]


def test_rotated_file_is_finished_while_the_new_one_does_not_exist_yet(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 0}\n', encoding="utf-8")
    tailer = LogTailer(path)
    tailer.prime(10)
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"n": 1}\n')
    path.replace(tmp_path / "attacks.jsonl.1")

    assert _numbers(tailer.read_new_lines()) == [1]
    path.write_text('{"n": 2}\n', encoding="utf-8")
    assert _numbers(tailer.read_new_lines()) == [2]


def test_an_unrelated_backup_file_is_never_replayed(tmp_path):
    # Only the file that was actually followed (same device and inode) counts.
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 0}\n', encoding="utf-8")
    tailer = LogTailer(path)
    tailer.prime(10)
    path.unlink()
    (tmp_path / "attacks.jsonl.1").write_text('{"n": 99}\n', encoding="utf-8")
    path.write_text('{"n": 1}\n', encoding="utf-8")

    assert _numbers(tailer.read_new_lines()) == [1]


def test_tailer_resets_after_truncation(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"old": true}\n', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=False)
    tailer.read_new_lines()

    path.write_text('{"n": 1}\n', encoding="utf-8")
    lines = tailer.read_new_lines()
    assert [json.loads(line) for line in lines] == [{"n": 1}]


def test_tailer_start_at_end_skips_existing(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"old": true}\n', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=True)
    assert tailer.read_new_lines() == []
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"new": true}\n')
    assert [json.loads(line) for line in tailer.read_new_lines()] == [{"new": True}]


def test_tailer_reads_file_that_appears_after_start(tmp_path):
    # Fresh deploys start the honeypot and dashboard together: when the log
    # shows up afterwards, its first records are new events, not history.
    path = tmp_path / "attacks.jsonl"
    tailer = LogTailer(path, start_at_end=True)
    assert tailer.read_new_lines() == []
    path.write_text('{"n": 1}\n{"n": 2}\n', encoding="utf-8")
    assert [json.loads(line)["n"] for line in tailer.read_new_lines()] == [1, 2]


def test_tailer_reads_recreated_file_from_its_beginning(tmp_path):
    # The log existed at start-up, then disappeared (rotation by delete and
    # re-create): whatever lands in the new file is new data, not history.
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"old": true}\n', encoding="utf-8")
    tailer = LogTailer(path, start_at_end=True)
    assert tailer.read_new_lines() == []
    path.unlink()
    assert tailer.read_new_lines() == []
    path.write_text('{"n": 1}\n', encoding="utf-8")
    assert [json.loads(line) for line in tailer.read_new_lines()] == [{"n": 1}]


def _naive_tail(data: bytes, max_lines: int) -> list[str]:
    """Reference implementation: decode everything, keep complete non-blank lines."""
    complete = data[: data.rfind(b"\n") + 1] if b"\n" in data else b""
    lines = [line.decode() for line in complete.split(b"\n") if line.strip()]
    return lines[-max_lines:] if max_lines > 0 else []


@pytest.mark.parametrize("chunk_size", [1, 3, 7, 64, 4096])
def test_read_tail_matches_a_full_scan(tmp_path, chunk_size):
    rng = random.Random(chunk_size)
    path = tmp_path / "attacks.jsonl"
    for trial in range(40):
        records = [json.dumps({"n": i, "pad": "x" * rng.randint(0, 30)}) for i in range(trial)]
        data = "".join(line + "\n" for line in records).encode()
        if rng.random() < 0.3:
            data += b'{"partial": tr'  # a record still being written
        path.write_bytes(data)
        for max_lines in (0, 1, 2, 5, 50):
            lines, offset, identity = read_tail(path, max_lines, chunk_size=chunk_size)
            assert lines == _naive_tail(data, max_lines)
            assert offset == data.rfind(b"\n") + 1
            assert identity is not None


def test_read_tail_handles_missing_and_empty_files(tmp_path):
    path = tmp_path / "attacks.jsonl"
    assert read_tail(path, 10) == ([], 0, None)
    path.write_bytes(b"")
    lines, offset, identity = read_tail(path, 10)
    assert (lines, offset) == ([], 0)
    assert identity is not None


def test_prime_hands_over_to_live_tailing_exactly_once(tmp_path):
    path = tmp_path / "attacks.jsonl"
    path.write_text('{"n": 1}\n{"n": 2}\n{"n": 3}\n{"n": 4', encoding="utf-8")
    tailer = LogTailer(path)

    history = [json.loads(line)["n"] for line in tailer.prime(2)]
    assert history == [2, 3]  # newest two complete records, oldest first

    with path.open("a", encoding="utf-8") as handle:
        handle.write('}\n{"n": 5}\n')  # completes record 4, appends record 5
    assert [json.loads(line)["n"] for line in tailer.read_new_lines()] == [4, 5]
    assert tailer.read_new_lines() == []


def test_prime_on_missing_file_reads_it_from_the_start_later(tmp_path):
    path = tmp_path / "attacks.jsonl"
    tailer = LogTailer(path)
    assert tailer.prime(10) == []
    path.write_text('{"n": 1}\n', encoding="utf-8")
    assert [json.loads(line)["n"] for line in tailer.read_new_lines()] == [1]
