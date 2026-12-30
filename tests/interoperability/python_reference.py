"""SHA3-256 reference process for public, length-prefixed test messages."""

import hashlib
import sys


def sha3_256(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("expected bytes")
    return hashlib.sha3_256(data).digest()


def main() -> int:
    source = sys.stdin.buffer
    sink = sys.stdout.buffer
    count = 0
    # Blocking buffered reads on the input pipe stop early only at EOF.
    while header := source.read(4):
        if len(header) != 4 or count == 241:
            return 2
        size = int.from_bytes(header, "big")
        if size > 13_836:
            return 2
        message = source.read(size)
        if len(message) != size:
            return 2
        digest = sha3_256(message)
        if sink.write(digest) != len(digest):
            return 1
        sink.flush()
        count += 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
