#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Pashamin
"""CEP-1 — Crystal Encryption Protocol (учебная версия).

Шифрование текста: собственный 128-битный блочный шифр (сеть Фейстеля
с ARX-функцией и публичными раундовыми константами из числа пи)
в режиме CTR + аутентификация HMAC-SHA256 (encrypt-then-MAC).

ВНИМАНИЕ: это учебный/экспериментальный проект. Шифр не проходил
криптоанализ — не используйте его для защиты реальных секретов.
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

MASK32 = 0xFFFFFFFF
ROUNDS = 16
KEY_SIZE = 32
BLOCK_SIZE = 16
SALT_SIZE = 16
NONCE_SIZE = 8
TAG_SIZE = 32
HEADER_SIZE = 4 + SALT_SIZE + NONCE_SIZE + 4
MAGIC = b"CEP1"
TOKEN_PREFIX = "CEP1:"

# Первые 16 32-битных слов дробной части числа пи в hex.
# Это публичные константы «ниоткуда» (nothing-up-my-sleeve),
# а не секрет: любой может их пересчитать.
PI_CONST = (
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
)


# --------------------------------------------------------------------------
# CEP-B: блочный шифр (128-битный блок, 256-битный ключ, 16 раундов)
# --------------------------------------------------------------------------

def rotl32(x: int, n: int) -> int:
    """Циклический сдвиг 32-битного слова влево."""
    n &= 31
    x &= MASK32
    if n == 0:
        return x
    return ((x << n) | (x >> (32 - n))) & MASK32


def expand_key(key: bytes) -> list[tuple[int, int]]:
    """Разворачивает 32-байтный ключ в 16 пар 32-битных раундовых ключей."""
    if len(key) != KEY_SIZE:
        raise ValueError("ключ CEP-1 должен быть длиной 32 байта")

    s = list(struct.unpack("<8I", key))
    rounds: list[tuple[int, int]] = []

    for r in range(ROUNDS):
        i = (r * 2) % 8
        a = (s[i] + PI_CONST[r]) & MASK32
        b = (s[(i + 1) % 8] ^ rotl32(s[(i + 3) % 8], (r % 7) + 1)) & MASK32
        b = (b + rotl32(a, 5)) & MASK32

        # Обратная связь: распространяем влияние ключа на следующие раунды.
        s[i] = rotl32(s[i] ^ b, 3)
        s[(i + 1) % 8] = (s[(i + 1) % 8] + a) & MASK32
        s[(i + 3) % 8] ^= rotl32(a, 7)

        rounds.append((a, b))

    return rounds


def _f(x: int, k0: int, k1: int) -> int:
    """Раундовая ARX-функция CEP-B: 64 бита -> 64 бита."""
    lo = x & MASK32
    hi = (x >> 32) & MASK32

    lo = (lo + k0) & MASK32
    hi = rotl32(hi ^ lo, 9)
    lo ^= rotl32(hi, 13)
    lo = (lo + k1) & MASK32
    hi = rotl32((hi + lo) & MASK32, 7)
    lo ^= rotl32(hi, 17)

    return (hi << 32) | lo


def encrypt_block(block: bytes, round_keys: list[tuple[int, int]]) -> bytes:
    """Шифрует один 16-байтный блок."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("блок CEP-1 должен быть длиной 16 байт")

    left, right = struct.unpack("<QQ", block)
    for r in range(ROUNDS):
        k0, k1 = round_keys[r]
        left, right = right, left ^ _f(right, k0, k1)
    return struct.pack("<QQ", left, right)


def decrypt_block(block: bytes, round_keys: list[tuple[int, int]]) -> bytes:
    """Расшифровывает один 16-байтный блок."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("блок CEP-1 должен быть длиной 16 байт")

    left, right = struct.unpack("<QQ", block)
    for r in range(ROUNDS - 1, -1, -1):
        k0, k1 = round_keys[r]
        left, right = right ^ _f(left, k0, k1), left
    return struct.pack("<QQ", left, right)


def block_cipher(key: bytes, block: bytes) -> bytes:
    """Удобная обёртка: зашифровать блок заданным 32-байтным ключом."""
    return encrypt_block(block, expand_key(key))


# --------------------------------------------------------------------------
# Режим CTR + ключи из пароля + конверт
# --------------------------------------------------------------------------

def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """scrypt(пароль, соль) -> (ключ шифрования, ключ MAC)."""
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
    enc_key = hmac.new(material, b"CEP-1/enc", hashlib.sha256).digest()
    mac_key = hmac.new(material, b"CEP-1/mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """Шифр потока: keystream = E_key(nonce || counter_le64)."""
    round_keys = expand_key(enc_key)
    out = bytearray(len(data))

    for offset in range(0, len(data), BLOCK_SIZE):
        counter = offset // BLOCK_SIZE
        input_block = nonce + struct.pack("<Q", counter)
        keystream = encrypt_block(input_block, round_keys)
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
    """Шифрует байты и возвращает токен вида CEP1:<base64url>."""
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
    """Проверяет MAC и расшифровывает токен."""
    if not token.startswith(TOKEN_PREFIX):
        raise ValueError("токен не начинается с CEP1:")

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

    # Сначала проверяем целостность, только потом расшифровываем.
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

def _avalanche() -> tuple[float, float]:
    """Среднее число изменённых бит выхода при изменении 1 бита входа/ключа."""
    key = bytes(range(KEY_SIZE))
    plaintext = bytes(range(BLOCK_SIZE))
    round_keys = expand_key(key)
    base = encrypt_block(plaintext, round_keys)

    total = 0
    for bit in range(BLOCK_SIZE * 8):
        changed = bytearray(plaintext)
        changed[bit // 8] ^= 1 << (bit % 8)
        out = encrypt_block(bytes(changed), round_keys)
        total += sum((a ^ b).bit_count() for a, b in zip(base, out))
    plaintext_avg = total / (BLOCK_SIZE * 8)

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

    # 1. Обратимость блочного шифра.
    for _ in range(64):
        key = secrets.token_bytes(KEY_SIZE)
        block = secrets.token_bytes(BLOCK_SIZE)
        round_keys = expand_key(key)
        if decrypt_block(encrypt_block(block, round_keys), round_keys) != block:
            ok = False
            break
    print(f"[{'OK' if ok else 'FAIL'}] блочный шифр: encrypt/decrypt round-trip")

    # 2. Обратимость текстового шифрования.
    samples = [
        "Привет, мир!",
        "The quick brown fox jumps over the lazy dog.",
        "Кристаллы, пи и немного ARX: 3.1415926535 🧊",
        "x" * 1000,
    ]
    text_ok = True
    for sample in samples:
        token = encrypt_text(sample, "тестовый-пароль")
        if decrypt_text(token, "тестовый-пароль") != sample:
            text_ok = False
    ok = ok and text_ok
    print(f"[{'OK' if text_ok else 'FAIL'}] текст: round-trip на {len(samples)} примерах")

    # 3. Обнаружение подмены и неверного пароля.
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

    # 4. Лавинный эффект.
    pt_avg, key_avg = _avalanche()
    ideal = BLOCK_SIZE * 8 / 2
    print(f"[i] лавина (текст): {pt_avg:.2f} из 128 бит (идеал {ideal:.1f})")
    print(f"[i] лавина (ключ):  {key_avg:.2f} из 128 бит (идеал {ideal:.1f})")

    print("CEP-1: самопроверка пройдена" if ok else "CEP-1: самопроверка НЕ пройдена")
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
        prog="cep",
        description="CEP-1 — учебное шифрование текста (не для реальных секретов!).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enc = subparsers.add_parser("encrypt", help="зашифровать текст")
    enc.add_argument("text", nargs="?", help="текст; '-' или отсутствие — читать stdin")
    enc.add_argument("-p", "--password", help="пароль (иначе будет запрошен)")

    dec = subparsers.add_parser("decrypt", help="расшифровать токен")
    dec.add_argument("token", help="токен вида CEP1:...")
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
