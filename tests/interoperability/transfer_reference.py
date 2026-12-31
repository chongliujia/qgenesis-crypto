"""Encode or compare five public frames. This process does not verify signatures."""

import binascii
import struct
import sys


ROWS = (
    (b"first", 1250, 7),
    (b"second", 250, 8),
    (b"third", 500, 9),
    (b"conflict", 1251, 7),
    (b"overdraft", 751, 8),
    (b"zero", 0, 8),
    (b"route", 250, 8),
)
ORDER = (0, 1, 0, 2, 1)
FILE_BYTES = 51_934


def decode(field: bytes, size: int) -> bytes:
    if len(field) != 2 * size or field.lower() != field:
        raise ValueError("unexpected hex field")
    return binascii.unhexlify(field)


def samples():
    with open("tests/vectors/transfer-history.txt", "rb") as source:
        raw = source.read(FILE_BYTES + 1)
    if len(raw) != FILE_BYTES or not raw.endswith(b"\n"):
        raise ValueError("unexpected fixture size or ending")
    key, *lines = raw[:-1].split(b"\n")
    decode(key, 1974)
    if len(lines) != len(ROWS):
        raise ValueError("unexpected row count")

    records = []
    prefix = b"\x01\x00" + b"\x11" * 32 + b"\x22" * 32
    for line, (label, amount, sequence) in zip(lines, ROWS):
        name, body_hex, sig_hex = line.split(b" ")
        recipient = (b"\x44" if label == b"route" else b"\x33") + b"\x33" * 31
        body = prefix + recipient + struct.pack("<QQ", amount, sequence)
        if name != label or decode(body_hex, 114) != body:
            raise ValueError("unexpected public transfer")
        signature = decode(sig_hex, 3309)
        if len(records) < 3:
            records.append(body + signature)
    return records


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("emit", "check"):
        return 1
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    emit = sys.argv[1] == "emit"
    if emit and sink.isatty():
        return 1
    records = samples()
    for index in ORDER:
        payload = records[index]
        header = struct.pack(">I", len(payload))
        if emit:
            frame = header + payload
            if sink.write(frame) != len(frame):
                return 1
        # Blocking buffered reads collect short fragments until the limit or EOF.
        elif source.read(4) != header or source.read(len(payload)) != payload:
            return 2
    if not emit:
        if source.read(1) != b"":
            return 2
        report = b"frames=5 bytes=17135\n"
        if sink.write(report) != len(report):
            return 1
    sink.flush()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, binascii.Error):
        sys.exit(1)
