// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Pashamin
//
// Паритет JS-реализации CEP-2 с Python-эталоном (SPEC2.md).
// Запуск: node test_ui_crypto.js
'use strict';

const assert = require('assert');
const C = require('./ui/cep2.js');

function seq(n) {
  return Uint8Array.from({ length: n }, (_, i) => i);
}

let passed = 0;
function check(name, fn) {
  fn();
  passed += 1;
  console.log('  ok  ' + name);
}

console.log('CEP-2 JS parity');

// 1. RFC 7914 scrypt: scrypt("", "", 16, 1, 1, 64)
check('scrypt RFC 7914', () => {
  const got = C.bytesToHex(C.scrypt(C.utf8Encode(''), C.utf8Encode(''), 16, 1, 1, 64));
  assert.strictEqual(
    got,
    '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442' +
    'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906'
  );
});

// 2. Ключи из пароля совпадают с Python (cep2.derive_keys).
check('deriveKeys пароль/00..0f', () => {
  const d = C.deriveKeys('пароль', seq(16));
  assert.strictEqual(C.bytesToHex(d.material), '9bb4e60afee785b0285e94953ea2641c3a5fc810c3e9301c660105e01d51fbd7');
  assert.strictEqual(C.bytesToHex(d.encKey), '73289d4969f9b4c91d3aea97364f2db159a19fb4a2afc14a398a82a21b228598');
  assert.strictEqual(C.bytesToHex(d.macKey), 'e9cca2783e16be98d88ada062499fcf9f6a3cc62dcbcee7c245e778e1253caad');
});

// 3. Блочный тест-вектор из SPEC2.md.
check('блок: key=00..1f, block=00..12', () => {
  const epochs = C.expandKey(seq(32));
  const out = C.encryptBlock(seq(19), epochs);
  assert.strictEqual(C.bytesToHex(out), '394e29cd496a2630c8776177aa6807944f1cfa');
  assert.strictEqual(C.bytesToHex(C.decryptBlock(out, epochs)), C.bytesToHex(seq(19)));
});

// 4. Токен совпадает с Python-вектором.
check('токен: «Привет, CEP-2!»', () => {
  const token = C.encryptText('Привет, CEP-2!', 'пароль', { salt: seq(16), nonce: seq(8) });
  assert.strictEqual(
    token,
    'CEP2:Q0VQMgABAgMEBQYHCAkKCwwNDg8AAQIDBAUGBxQAAAA8CAu8N0BIpJ2jAsd0' +
    'A2hHtuZd71Kwcfpb4OWvHWgAupOfHr3XmYuwGgJggORURAUA_BMq'
  );
  assert.strictEqual(C.decryptText(token, 'пароль').text, 'Привет, CEP-2!');
});

// 5. Трасса для 3D: 12 эпох × 19 шагов роста + симметрия + примеси.
check('traceEncryption: 12 эпох, финал = блок', () => {
  const trace = C.traceEncryption(seq(32), seq(19));
  assert.strictEqual(trace.epochs.length, 12);
  assert.strictEqual(trace.epochs[0].growthSteps.length, 19);
  assert.strictEqual(trace.epochs[11].growthSteps[18].i, 18);
  assert.strictEqual(C.bytesToHex(Uint8Array.from(trace.final)), '394e29cd496a2630c8776177aa6807944f1cfa');
  trace.epochs.forEach((ep, idx) => assert.strictEqual(ep.index, idx));
});

console.log(passed + ' checks passed');
