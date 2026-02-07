import socket
import secrets
import random
from typing import Iterable


HOST = "94.19.79.169"
PORT = 20008


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def gen_sbox() -> list[bytes]:
    rng = random.Random(1234)
    cols = [list(range(256)) for _ in range(8)]
    for col in cols:
        rng.shuffle(col)
    sbox = [bytes(cols[j][i] for j in range(8)) for i in range(256)]
    return sbox


SBOX = gen_sbox()
SBOX0 = SBOX[0]
VALID_SET = set(SBOX)


class Connection:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = b""

    def recv_until(self, marker: bytes) -> bytes:
        while marker not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("Connection closed")
            self.buf += chunk
        idx = self.buf.index(marker) + len(marker)
        data = self.buf[:idx]
        self.buf = self.buf[idx:]
        return data

    def send_lines(self, payloads: Iterable[bytes]) -> None:
        data = b"".join(p.hex().encode() + b"\n" for p in payloads)
        self.sock.sendall(data)

    def recv_dec_lines(self, count: int) -> list[bytes]:
        outputs: list[bytes] = []
        while len(outputs) < count:
            if b"\n" not in self.buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise EOFError("Connection closed")
                self.buf += chunk
                continue
            line, self.buf = self.buf.split(b"\n", 1)
            line = line.strip()
            if b"dec: " in line:
                idx = line.index(b"dec: ") + 5
                hexstr = line[idx:].strip()
                outputs.append(bytes.fromhex(hexstr.decode()))
        return outputs


def connect() -> Connection:
    sock = socket.create_connection((HOST, PORT))
    sock.settimeout(30.0)
    conn = Connection(sock)
    conn.recv_until(b"> ")
    return conn


def recover_key_byte(
    idx: int,
    known_key: list[int],
    conn: Connection,
    max_ciphertexts: int = 3,
) -> int:
    # For even idx, the affected half is right; for odd idx, left.
    use_right = (idx % 2 == 0)

    candidates: set[int] | None = None
    for _ in range(max_ciphertexts):
        block = secrets.token_bytes(16)
        base_iv = bytearray(16)
        for j in range(idx):
            base_iv[j] = known_key[j]

        payloads = []
        for v in range(256):
            iv = bytearray(base_iv)
            iv[idx] = v
            payloads.append(bytes(iv) + block)
        conn.send_lines(payloads)
        outs = conn.recv_dec_lines(256)
        outs = [pt[8:] if use_right else pt[:8] for pt in outs]

        current: set[int] = set()
        for k_guess in range(256):
            mask = xor_bytes(outs[k_guess], SBOX0)
            ok = True
            for v in range(256):
                if xor_bytes(outs[v], mask) not in VALID_SET:
                    ok = False
                    break
            if ok:
                current.add(k_guess)

        candidates = current if candidates is None else (candidates & current)
        if candidates and len(candidates) == 1:
            break

    if not candidates or len(candidates) != 1:
        raise ValueError(f"Ambiguous candidates for byte {idx}: {candidates}")
    return next(iter(candidates))


def recover_key(conn: Connection) -> bytes:
    known = [0] * 16
    for idx in range(16):
        val = recover_key_byte(idx, known, conn)
        known[idx] = val
        print(f"[+] k[{idx:02d}] = {val:02x}")
    return bytes(known)


def main() -> None:
    conn = connect()
    try:
        key = recover_key(conn)
        print(f"[+] key = {key.hex()}")

        # Exit decrypt loop.
        conn.sock.sendall(b"\n")
        conn.recv_until(b"Enter key (hex): ")
        conn.sock.sendall(key.hex().encode() + b"\n")

        # Read remaining output (flag).
        try:
            data = conn.sock.recv(4096)
            while data:
                print(data.decode(errors="replace"), end="")
                data = conn.sock.recv(4096)
        except socket.timeout:
            pass
    finally:
        conn.sock.close()


if __name__ == "__main__":
    main()
