#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Pashamin
"""CEP-2 — Crystal Encryption Protocol: гексагональный кристалл (учебная версия).

Блок данных — гексагональный кристалл радиуса 2: 19 ячеек-байт (152 бита).
Ячейки растут кольцами от центральной затравки: каждая ячейка «осаждает»
функцию от соседей (обратимый последовательный клеточный автомат).
Эпоха кристаллизации: рост -> симметрия D6 -> примеси. Расшифрование —
обратный рост («растворение кристалла»).

Режим текста: CTR + HMAC-SHA256 (encrypt-then-MAC).

ВНИМАНИЕ: это учебный/экспериментальный шифр, не проходивший
криптоанализ. Не используйте его для защиты реальных секретов.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import secrets
import struct
import sys

MASK8 = 0xFF
MASK32 = 0xFFFFFFFF

HEX_RADIUS = 2
BLOCK_SIZE = 19            # 1 + 6 + 12 ячеек гексагонального кристалла
KEY_SIZE = 32
EPOCHS = 12
SALT_SIZE = 16
NONCE_SIZE = 8
TAG_SIZE = 32
HEADER_SIZE = 4 + SALT_SIZE + NONCE_SIZE + 4
MAGIC = b"CEP2"
TOKEN_PREFIX = "CEP2:"

# Публичные «фундаментальные константы решётки» — первые 16 32-битных слов
# дробной части числа пи в hex (nothing-up-my-sleeve, не секрет).
PI32 = (
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
)

# Шесть направлений гексагональной решётки (осевые координаты, по кругу).
DIRS = ((1, 0), (1, -1), (0, -1), (-1, 0), (-1, 1), (0, 1))


# --------------------------------------------------------------------------
# Геометрия кристалла
# --------------------------------------------------------------------------

def _hex_distance(q: int, r: int) -> int:
    return max(abs(q), abs(r), abs(q + r))


def _build_coords() -> tuple[tuple[int, int], ...]:
    """Ячейки кольцами от центра: затравка (0,0), затем кольца 1 и 2."""
    coords: list[tuple[int, int]] = [(0, 0)]
    for ring in range(1, HEX_RADIUS + 1):
        q, r = -ring, ring
        for dq, dr in DIRS:
            for _ in range(ring):
                coords.append((q, r))
                q += dq
                r += dr
    return tuple(coords)


COORDS = _build_coords()
N = len(COORDS)  # 19
INDEX = {coord: i for i, coord in enumerate(COORDS)}

# Соседи каждой ячейки в порядке направлений; -1 означает «вакуум» за гранью.
NBRS = tuple(
    tuple(INDEX.get((q + dq, r + dr), -1) for dq, dr in DIRS)
    for (q, r) in COORDS
)


def _sym_coord(q: int, r: int, sym: int) -> tuple[int, int]:
    """Элемент группы симметрий D6: sym = 0..5 — поворот, 6..11 — отражение+поворот."""
    if sym >= 6:
        q, r = q + r, -r          # отражение S(q, r) = (q + r, -r)
    for _ in range(sym % 6):
        q, r = -r, q + r          # поворот R(q, r) = (-r, q + r), 60 градусов
    return q, r


def _inverse_sym(sym: int) -> int:
    return sym if sym >= 6 else (-sym) % 6


SYM_PERM = tuple(
    tuple(INDEX[_sym_coord(q, r, sym)] for (q, r) in COORDS)
    for sym in range(12)
)


def _apply_sym(cells: list[int], sym: int) -> list[int]:
    """Переносит атом из ячейки p в ячейку sym(p)."""
    out = [0] * N
    for i, j in enumerate(SYM_PERM[sym]):
        out[j] = cells[i]
    return out


# --------------------------------------------------------------------------
# Кристаллизация: рост, симметрия, примеси
# --------------------------------------------------------------------------

def rotl8(x: int, n: int) -> int:
    n &= 7
    x &= MASK8
    if n == 0:
        return x
    return ((x << n) | (x >> (8 - n))) & MASK8


def rotl32(x: int, n: int) -> int:
    n &= 31
    x &= MASK32
    if n == 0:
        return x
    return ((x << n) | (x >> (32 - n))) & MASK32


def _deposit(neigh: list[int], cell_index: int, g0: int, g1: int) -> int:
    """Функция осаждения: вклад соседей в рост ячейки.

    Не зависит от значения самой растущей ячейки — это ключ к обратимости:
    рост всегда можно вычесть, зная соседей на тот же момент.
    """
    v0, v1, v2, v3, v4, v5 = neigh

    a = (v0 + rotl8(v1, 1)) & MASK8
    b = (v2 ^ rotl8(v3, 2)) & MASK8
    c = (v4 + rotl8(v5, 3)) & MASK8

    t = (a + (b ^ c) + g0 + cell_index) & MASK8
    u = (v0 * v3 + v1 * v4 + v2 * v5 + g1) & MASK8
    return rotl8(t ^ rotl8(u, 5), 1)


def _grow(cells: list[int], g0: int, g1: int, inverse: bool = False) -> list[int]:
    """Один проход роста (или растворения): кольца от центра наружу."""
    out = list(cells)
    order = range(N - 1, -1, -1) if inverse else range(N)

    for i in order:
        neigh = [0 if j < 0 else out[j] for j in NBRS[i]]
        delta = _deposit(neigh, i, g0, g1)
        if inverse:
            out[i] = (out[i] - delta) & MASK8
        else:
            out[i] = (out[i] + delta) & MASK8

    return out


def _key_mix(words: list[int], epoch: int, step: int) -> None:
    c = PI32[(epoch * 3 + step) % 16]
    for i in range(8):
        a = words[i]
        b = words[(i + 1) % 8]
        d = words[(i + 3) % 8]
        e = words[(i + 5) % 8]

        t = (a + rotl32(b ^ c, ((i + step) % 31) + 1)) & MASK32
        t ^= rotl32(
            (d + PI32[(i + epoch + step) % 16]) & MASK32,
            ((i * 3 + step + 1) % 31) + 1,
        )
        t = (t + rotl32(e, 13)) & MASK32
        t = (t * (PI32[(i + epoch + step * 2) % 16] | 1)) & MASK32
        words[i] = t


def expand_key(key: bytes) -> list[tuple[bytes, int, int, int]]:
    """Затравка: 32-байтный ключ -> материалы 12 эпох кристаллизации.

    Каждая эпоха: (imp[19], g0, g1, sym).
    """
    if len(key) != KEY_SIZE:
        raise ValueError("ключ CEP-2 должен быть длиной 32 байта")

    words = list(struct.unpack("<8I", key))
    epochs: list[tuple[bytes, int, int, int]] = []

    for epoch in range(EPOCHS):
        for step in range(3):
            _key_mix(words, epoch, step)

        raw = struct.pack("<8I", *words)
        imp = raw[:N]                 # примеси: по байту на ячейку
        g0, g1 = raw[N], raw[N + 1]   # параметры роста
        sym = raw[N + 2] % 12         # элемент D6
        epochs.append((imp, g0, g1, sym))

    return epochs


def encrypt_block(block: bytes, epochs: list[tuple[bytes, int, int, int]]) -> bytes:
    """Кристаллизация блока: 19 байт -> 19 байт."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("блок CEP-2 должен быть длиной 19 байт")

    cells = list(block)
    for imp, g0, g1, sym in epochs:
        cells = _grow(cells, g0, g1)
        cells = _apply_sym(cells, sym)
        cells = [(cells[i] + imp[i]) & MASK8 for i in range(N)]

    return bytes(cells)


def decrypt_block(block: bytes, epochs: list[tuple[bytes, int, int, int]]) -> bytes:
    """Растворение блока: обратный рост -> обратная симметрия -> вычесть примеси."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("блок CEP-2 должен быть длиной 19 байт")

    cells = list(block)
    for imp, g0, g1, sym in reversed(epochs):
        cells = [(cells[i] - imp[i]) & MASK8 for i in range(N)]
        cells = _apply_sym(cells, _inverse_sym(sym))
        cells = _grow(cells, g0, g1, inverse=True)

    return bytes(cells)


# --------------------------------------------------------------------------
# Ключи из пароля, режим CTR, конверт
# --------------------------------------------------------------------------

def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    if len(salt) != SALT_SIZE:
        raise ValueError("соль должна быть длиной 16 байт")

    material = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=1 << 14,
        r=8,
        p=1,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )
    enc_key = hmac.new(material, b"CEP-2/enc", hashlib.sha256).digest()
    mac_key = hmac.new(material, b"CEP-2/mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream_block(epochs: list[tuple[bytes, int, int, int]], nonce: bytes, counter: int) -> bytes:
    # Входной блок 19 байт: nonce (8) || counter (8, LE) || b"CEP" (3)
    input_block = nonce + struct.pack("<Q", counter) + b"CEP"
    return encrypt_block(input_block, epochs)


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    epochs = expand_key(enc_key)
    out = bytearray(len(data))

    for offset in range(0, len(data), BLOCK_SIZE):
        counter = offset // BLOCK_SIZE
        keystream = _keystream_block(epochs, nonce, counter)
        chunk = data[offset:offset + BLOCK_SIZE]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ keystream[i]

    return bytes(out)


def encrypt_bytes(
    data: bytes,
    password: str,
    *,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> str:
    if salt is None:
        salt = secrets.token_bytes(SALT_SIZE)
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_SIZE)
    if len(salt) != SALT_SIZE:
        raise ValueError("соль должна быть длиной 16 байт")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("nonce должен быть длиной 8 байт")

    enc_key, mac_key = derive_keys(password, salt)
    ciphertext = _xor_keystream(data, enc_key, nonce)

    header = MAGIC + salt + nonce + struct.pack("<I", len(ciphertext))
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    blob = header + ciphertext + tag

    encoded = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    return TOKEN_PREFIX + encoded


def decrypt_bytes(token: str, password: str) -> bytes:
    if not token.startswith(TOKEN_PREFIX):
        raise ValueError("токен не начинается с CEP2:")

    body = token[len(TOKEN_PREFIX):]
    try:
        blob = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except Exception as exc:
        raise ValueError("некорректная base64-кодировка токена") from exc

    if len(blob) < HEADER_SIZE + TAG_SIZE:
        raise ValueError("токен слишком короткий")
    if blob[:4] != MAGIC:
        raise ValueError("неверный магический заголовок")

    salt = blob[4:4 + SALT_SIZE]
    nonce = blob[4 + SALT_SIZE:4 + SALT_SIZE + NONCE_SIZE]
    (declared_length,) = struct.unpack("<I", blob[4 + SALT_SIZE + NONCE_SIZE:HEADER_SIZE])

    ciphertext = blob[HEADER_SIZE:len(blob) - TAG_SIZE]
    tag = blob[-TAG_SIZE:]
    if len(ciphertext) != declared_length:
        raise ValueError("длина шифртекста не совпадает с заголовком")

    enc_key, mac_key = derive_keys(password, salt)
    expected_tag = hmac.new(mac_key, blob[:HEADER_SIZE] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("неверный пароль или повреждённые данные")

    return _xor_keystream(ciphertext, enc_key, nonce)


def encrypt_text(
    text: str,
    password: str,
    *,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> str:
    return encrypt_bytes(text.encode("utf-8"), password, salt=salt, nonce=nonce)


def decrypt_text(token: str, password: str) -> str:
    data = decrypt_bytes(token, password)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("расшифрованные данные не являются корректным UTF-8") from exc


# --------------------------------------------------------------------------
# Самопроверка
# --------------------------------------------------------------------------

def _avalanche_block() -> tuple[float, float]:
    key = bytes(range(KEY_SIZE))
    plaintext = bytes(range(BLOCK_SIZE))
    epochs = expand_key(key)
    base = encrypt_block(plaintext, epochs)
    bits = BLOCK_SIZE * 8

    total = 0
    for bit in range(bits):
        changed = bytearray(plaintext)
        changed[bit // 8] ^= 1 << (bit % 8)
        out = encrypt_block(bytes(changed), epochs)
        total += sum((a ^ b).bit_count() for a, b in zip(base, out))
    plaintext_avg = total / bits

    total = 0
    for bit in range(KEY_SIZE * 8):
        changed_key = bytearray(key)
        changed_key[bit // 8] ^= 1 << (bit % 8)
        out = encrypt_block(plaintext, expand_key(bytes(changed_key)))
        total += sum((a ^ b).bit_count() for a, b in zip(base, out))
    key_avg = total / (KEY_SIZE * 8)

    return plaintext_avg, key_avg


def selftest() -> bool:
    ok = True

    # 1. Геометрия: 19 ячеек, у всех есть соседи.
    geom_ok = N == BLOCK_SIZE and all(any(j >= 0 for j in nb) for nb in NBRS)
    ok = ok and geom_ok
    print(f"[{'OK' if geom_ok else 'FAIL'}] решётка: {N} ячеек, соседи на месте")

    # 2. Симметрии D6: 12 перестановок, у каждой есть обратная.
    sym_ok = True
    sample = list(range(N))
    for sym in range(12):
        perm = SYM_PERM[sym]
        if sorted(perm) != list(range(N)):
            sym_ok = False
        if _apply_sym(_apply_sym(sample, sym), _inverse_sym(sym)) != sample:
            sym_ok = False
    ok = ok and sym_ok
    print(f"[{'OK' if sym_ok else 'FAIL'}] симметрии D6: 12 обратимых перестановок")

    # 3. Рост обратим.
    grow_ok = True
    for _ in range(16):
        cells = [secrets.randbelow(256) for _ in range(N)]
        g0, g1 = secrets.randbelow(256), secrets.randbelow(256)
        restored = _grow(_grow(cells, g0, g1), g0, g1, inverse=True)
        if restored != cells:
            grow_ok = False
    ok = ok and grow_ok
    print(f"[{'OK' if grow_ok else 'FAIL'}] рост/растворение обратимы")

    # 4. Блочный шифр обратим.
    block_ok = True
    for _ in range(32):
        key = secrets.token_bytes(KEY_SIZE)
        block = secrets.token_bytes(BLOCK_SIZE)
        epochs = expand_key(key)
        if decrypt_block(encrypt_block(block, epochs), epochs) != block:
            block_ok = False
            break
    ok = ok and block_ok
    print(f"[{'OK' if block_ok else 'FAIL'}] блочный шифр: encrypt/decrypt round-trip")

    # 5. Текстовый round-trip.
    samples = [
        "Привет, CEP-2!",
        "The quick brown fox jumps over the lazy dog.",
        "Кристалл растёт кольцами: 1 + 6 + 12 = 19 🧊",
        "x" * 1000,
    ]
    text_ok = True
    for sample in samples:
        token = encrypt_text(sample, "тестовый-пароль")
        if decrypt_text(token, "тестовый-пароль") != sample:
            text_ok = False
    ok = ok and text_ok
    print(f"[{'OK' if text_ok else 'FAIL'}] текст: round-trip на {len(samples)} примерах")

    # 6. HMAC: неверный пароль и подмена.
    token = encrypt_text("секрет", "верный-пароль")
    tamper_ok = True
    try:
        decrypt_text(token, "неверный-пароль")
        tamper_ok = False
    except ValueError:
        pass
    try:
        body = token[len(TOKEN_PREFIX):]
        blob = bytearray(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        blob[-1] ^= 1
        bad_token = TOKEN_PREFIX + base64.urlsafe_b64encode(bytes(blob)).decode().rstrip("=")
        decrypt_text(bad_token, "верный-пароль")
        tamper_ok = False
    except ValueError:
        pass
    ok = ok and tamper_ok
    print(f"[{'OK' if tamper_ok else 'FAIL'}] HMAC: неверный пароль и подмена отклоняются")

    # 7. Лавинный эффект.
    pt_avg, key_avg = _avalanche_block()
    ideal = BLOCK_SIZE * 8 / 2
    print(f"[i] лавина (текст): {pt_avg:.2f} из {BLOCK_SIZE * 8} бит (идеал {ideal:.1f})")
    print(f"[i] лавина (ключ):  {key_avg:.2f} из {BLOCK_SIZE * 8} бит (идеал {ideal:.1f})")

    print("CEP-2: самопроверка пройдена" if ok else "CEP-2: самопроверка НЕ пройдена")
    return ok


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _read_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    return getpass.getpass("Пароль: ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cep2",
        description="CEP-2 — гексагональный учебный шифр (не для реальных секретов!).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enc = subparsers.add_parser("encrypt", help="зашифровать текст")
    enc.add_argument("text", nargs="?", help="текст; '-' или отсутствие — читать stdin")
    enc.add_argument("-p", "--password", help="пароль (иначе будет запрошен)")

    dec = subparsers.add_parser("decrypt", help="расшифровать токен")
    dec.add_argument("token", help="токен вида CEP2:...")
    dec.add_argument("-p", "--password", help="пароль (иначе будет запрошен)")

    subparsers.add_parser("selftest", help="запустить самопроверку")

    args = parser.parse_args(argv)

    if args.command == "selftest":
        return 0 if selftest() else 1

    if args.command == "encrypt":
        text = args.text
        if text is None or text == "-":
            text = sys.stdin.read()
        password = _read_password(args)
        print(encrypt_text(text, password))
        return 0

    if args.command == "decrypt":
        password = _read_password(args)
        try:
            print(decrypt_text(args.token.strip(), password))
        except ValueError as exc:
            print(f"Ошибка: {exc}", file=sys.stderr)
            return 1
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
