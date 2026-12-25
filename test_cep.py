# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Pashamin
"""Тесты для CEP-1 (запуск: python -m unittest -v test_cep)."""
from __future__ import annotations

import base64
import unittest

import cep


class TestBlockCipher(unittest.TestCase):
    def test_vector(self) -> None:
        key = bytes(range(32))
        plaintext = bytes(range(16))
        expected = bytes.fromhex("3301e3ab541711009f69bb0483059482")

        ciphertext = cep.block_cipher(key, plaintext)
        self.assertEqual(ciphertext, expected)
        self.assertEqual(
            cep.decrypt_block(ciphertext, cep.expand_key(key)),
            plaintext,
        )

    def test_roundtrip_many_blocks(self) -> None:
        for i in range(32):
            key = bytes((i * 7 + j) % 256 for j in range(32))
            block = bytes((i * 11 + j * 3) % 256 for j in range(16))
            round_keys = cep.expand_key(key)
            self.assertEqual(
                cep.decrypt_block(cep.encrypt_block(block, round_keys), round_keys),
                block,
            )


class TestTextEncryption(unittest.TestCase):
    def test_vector(self) -> None:
        token = cep.encrypt_text(
            "Привет, CEP!",
            "пароль",
            salt=bytes(range(16)),
            nonce=bytes(range(8)),
        )
        self.assertEqual(
            token,
            "CEP1:Q0VQMQABAgMEBQYHCAkKCwwNDg8AAQIDBAUGBxIAAACa_FJ7kjFZRtDX6yM7"
            "cEsIhegfHJCtzvzXMX6i3O8RyLpUf8mNuh5aLN0k9Oxt1p_Bvg",
        )
        self.assertEqual(cep.decrypt_text(token, "пароль"), "Привет, CEP!")

    def test_roundtrip(self) -> None:
        samples = [
            "",
            "Привет, мир!",
            "The quick brown fox jumps over the lazy dog.",
            "Кристаллы, π и ARX: 3.1415926535 🧊",
            "строка " * 500,
        ]
        for text in samples:
            with self.subTest(length=len(text)):
                token = cep.encrypt_text(text, "пароль-для-теста")
                self.assertTrue(token.startswith("CEP1:"))
                self.assertEqual(cep.decrypt_text(token, "пароль-для-теста"), text)

    def test_wrong_password(self) -> None:
        token = cep.encrypt_text("секрет", "правильный")
        with self.assertRaises(ValueError):
            cep.decrypt_text(token, "неправильный")

    def test_tampering_is_detected(self) -> None:
        token = cep.encrypt_text("секрет", "пароль")
        body = token[len(cep.TOKEN_PREFIX):]
        blob = bytearray(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

        for index in (0, 4, 20, 28, len(blob) - 2, len(blob) - 1):
            with self.subTest(index=index):
                broken = bytearray(blob)
                broken[index] ^= 0x01
                bad_token = cep.TOKEN_PREFIX + base64.urlsafe_b64encode(
                    bytes(broken)
                ).decode("ascii").rstrip("=")
                with self.assertRaises(ValueError):
                    cep.decrypt_text(bad_token, "пароль")

    def test_malformed_tokens(self) -> None:
        for token in ("", "CEP2:AAAA", "CEP1:", "CEP1:AAAA", "CEP1:!!!!"):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    cep.decrypt_text(token, "пароль")

    def test_randomized_key_and_nonce(self) -> None:
        tokens = {cep.encrypt_text("одинаковый текст", "пароль") for _ in range(8)}
        self.assertEqual(len(tokens), 8)

    def test_selftest(self) -> None:
        self.assertTrue(cep.selftest())


if __name__ == "__main__":
    unittest.main()
