# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Pashamin
"""Тесты для CEP-2 (запуск: python -m unittest -v test_cep2)."""
from __future__ import annotations

import base64
import unittest

import cep2


class TestCrystalGeometry(unittest.TestCase):
    def test_lattice(self) -> None:
        self.assertEqual(cep2.N, 19)
        self.assertEqual(cep2.BLOCK_SIZE, 19)
        self.assertEqual(len(set(cep2.COORDS)), 19)
        ring_counts = [
            sum(1 for q, r in cep2.COORDS if cep2._hex_distance(q, r) == ring)
            for ring in range(3)
        ]
        self.assertEqual(ring_counts, [1, 6, 12])

    def test_every_cell_has_neighbors(self) -> None:
        for i, neighbors in enumerate(cep2.NBRS):
            self.assertEqual(len(neighbors), 6, msg=f"cell {i}")
            self.assertGreaterEqual(sum(1 for j in neighbors if j >= 0), 3, msg=f"cell {i}")
            for j in neighbors:
                if j >= 0:
                    self.assertNotEqual(i, j)

    def test_d6_symmetries_are_invertible(self) -> None:
        sample = list(range(cep2.N))
        for sym in range(12):
            with self.subTest(sym=sym):
                self.assertEqual(sorted(cep2.SYM_PERM[sym]), sample)
                moved = cep2._apply_sym(sample, sym)
                self.assertEqual(cep2._apply_sym(moved, cep2._inverse_sym(sym)), sample)


class TestCrystalCipher(unittest.TestCase):
    def test_growth_is_invertible(self) -> None:
        cells = [((i * 37 + 11) % 256) for i in range(cep2.N)]
        g0, g1 = 0x5A, 0xC3
        grown = cep2._grow(cells, g0, g1)
        self.assertNotEqual(grown, cells)
        self.assertEqual(cep2._grow(grown, g0, g1, inverse=True), cells)

    def test_vector(self) -> None:
        key = bytes(range(32))
        plaintext = bytes(range(19))
        expected = bytes.fromhex("394e29cd496a2630c8776177aa6807944f1cfa")

        epochs = cep2.expand_key(key)
        ciphertext = cep2.encrypt_block(plaintext, epochs)
        self.assertEqual(ciphertext, expected)
        self.assertEqual(cep2.decrypt_block(ciphertext, epochs), plaintext)

    def test_roundtrip_many_blocks(self) -> None:
        for i in range(32):
            key = bytes((i * 7 + j) % 256 for j in range(32))
            block = bytes((i * 11 + j * 3) % 256 for j in range(19))
            epochs = cep2.expand_key(key)
            self.assertEqual(
                cep2.decrypt_block(cep2.encrypt_block(block, epochs), epochs),
                block,
            )


class TestCep2Text(unittest.TestCase):
    def test_vector(self) -> None:
        token = cep2.encrypt_text(
            "Привет, CEP-2!",
            "пароль",
            salt=bytes(range(16)),
            nonce=bytes(range(8)),
        )
        self.assertEqual(
            token,
            "CEP2:Q0VQMgABAgMEBQYHCAkKCwwNDg8AAQIDBAUGBxQAAAA8CAu8N0BIpJ2jAsd0"
            "A2hHtuZd71Kwcfpb4OWvHWgAupOfHr3XmYuwGgJggORURAUA_BMq",
        )
        self.assertEqual(cep2.decrypt_text(token, "пароль"), "Привет, CEP-2!")

    def test_roundtrip(self) -> None:
        samples = [
            "",
            "Привет, мир!",
            "The quick brown fox jumps over the lazy dog.",
            "Кристалл растёт кольцами: 1 + 6 + 12 = 19 🧊",
            "строка " * 500,
        ]
        for text in samples:
            with self.subTest(length=len(text)):
                token = cep2.encrypt_text(text, "пароль-для-теста")
                self.assertTrue(token.startswith("CEP2:"))
                self.assertEqual(cep2.decrypt_text(token, "пароль-для-теста"), text)
                self.assertNotIn("Привет", token)

    def test_wrong_password(self) -> None:
        token = cep2.encrypt_text("секрет", "правильный")
        with self.assertRaises(ValueError):
            cep2.decrypt_text(token, "неправильный")

    def test_tampering_is_detected(self) -> None:
        token = cep2.encrypt_text("секрет", "пароль")
        body = token[len(cep2.TOKEN_PREFIX):]
        blob = bytearray(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

        for index in (0, 4, 20, 28, len(blob) - 2, len(blob) - 1):
            with self.subTest(index=index):
                broken = bytearray(blob)
                broken[index] ^= 0x01
                bad_token = cep2.TOKEN_PREFIX + base64.urlsafe_b64encode(
                    bytes(broken)
                ).decode("ascii").rstrip("=")
                with self.assertRaises(ValueError):
                    cep2.decrypt_text(bad_token, "пароль")

    def test_malformed_tokens(self) -> None:
        for token in ("", "CEP1:AAAA", "CEP2:", "CEP2:AAAA", "CEP2:!!!!"):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    cep2.decrypt_text(token, "пароль")

    def test_randomized_key_and_nonce(self) -> None:
        tokens = {cep2.encrypt_text("одинаковый текст", "пароль") for _ in range(8)}
        self.assertEqual(len(tokens), 8)

    def test_selftest(self) -> None:
        self.assertTrue(cep2.selftest())


if __name__ == "__main__":
    unittest.main()
