"""Framed requests to the local checked worker."""

from array import array
from contextlib import contextmanager
from pathlib import Path
import struct
import subprocess
import sys

from .model import MAX_FRAME

WORKER = Path(__file__).resolve().parent.parent / ".cache" / "judge"
END = 0xFFFFFFFF
WORD = struct.Struct("<I")


@contextmanager
def worker(programs, accepted=None, refused=()):
    if sys.byteorder != "little" or array("I").itemsize != 4:
        raise OSError("the worker needs little-endian 32-bit unsigned words")
    with subprocess.Popen([WORKER], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            if accepted is None:
                accepted = range(len(programs))
            verify_positions(process, accepted, refused)
            for program in programs:
                send(process, program)
            if number(process) != len(programs):
                raise OSError("worker admission count differs")
            yield process
            send(process, array("I", [0]))
            if number(process) != 0 or process.stdout.read(1) or process.wait():
                raise OSError("worker did not finish cleanly")
        finally:
            if process.poll() is None:
                process.terminate()


def verify_positions(process, accepted, refused):
    count = len(accepted) + len(refused)
    flags = array("I", [0]) * (count + 1)
    flags[0] = count
    for index in accepted:
        if not 0 <= index < count:
            raise OSError("invalid acceptance position")
        flags[index + 1] = 1
    send(process, flags)
    for expected in (accepted, refused):
        if number(process) != len(expected):
            raise OSError("rule partition length differs")
        raw = process.stdout.read(len(expected) * 4)
        if raw != array("I", expected).tobytes():
            raise OSError("rule partition order differs")


def send(process, words):
    size = len(words) * 4
    if size > MAX_FRAME:
        raise OSError("frame too large")
    process.stdin.write(WORD.pack(size))
    process.stdin.write(words)


def number(process):
    process.stdin.flush()
    raw = process.stdout.read(4)
    if len(raw) != 4:
        raise OSError("missing worker reply")
    return WORD.unpack(raw)[0]


def judge(process, count, packet):
    send(process, packet)
    size = number(process)
    if size % 4 or size > (count + 2) * packet[0] * 4:
        raise OSError("invalid worker response length")
    raw = process.stdout.read(size)
    if len(raw) != size:
        raise OSError("truncated worker response")
    items = iter(memoryview(raw).cast("I"))
    rows = []
    for _ in range(packet[0]):
        if next(items, None) != count:
            raise OSError("incomplete rule evaluation")
        hits = []
        for index in items:
            if index == END:
                break
            if index >= count or (hits and index <= hits[-1]):
                raise OSError("invalid hit order")
            hits.append(index)
        else:
            raise OSError("missing record terminator")
        rows.append(hits)
    if next(items, None) is not None:
        raise OSError("extra worker response")
    return rows
