/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Pashamin
 *
 * CEP-2 — Crystal Encryption Protocol (JavaScript-порт для интерфейса).
 *
 * Полностью самодостаточная реализация: SHA-256, HMAC-SHA256, PBKDF2,
 * scrypt, блочный шифр CEP-2, режим CTR, конверт CEP2:...
 * Совместима с cep2.py байт-в-байт (тест-векторы в SPEC2.md).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.CEP2 = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ======================================================================
  // Константы CEP-2
  // ======================================================================

  var HEX_RADIUS = 2;
  var N = 19;
  var KEY_SIZE = 32;
  var EPOCHS = 12;
  var SALT_SIZE = 16;
  var NONCE_SIZE = 8;
  var TAG_SIZE = 32;
  var HEADER_SIZE = 4 + SALT_SIZE + NONCE_SIZE + 4;
  var MAGIC = [67, 69, 80, 50]; // "CEP2"
  var TOKEN_PREFIX = 'CEP2:';

  var PI32 = new Uint32Array([
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917
  ]);

  var DIRS = [[1, 0], [1, -1], [0, -1], [-1, 0], [-1, 1], [0, 1]];

  // ======================================================================
  // SHA-256 / HMAC / PBKDF2 (чистый JS, без WebCrypto)
  // ======================================================================

  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  var SHA256_H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  function rotr32(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  function sha256(msg) {
    var len = msg.length;
    var bitLenHi = Math.floor(len / 0x20000000);
    var bitLenLo = (len << 3) >>> 0;
    var paddedLen = ((len + 9 + 63) >> 6) << 6;

    var buf = new Uint8Array(paddedLen);
    buf.set(msg);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    var H = new Uint32Array(SHA256_H);
    var w = new Uint32Array(64);

    for (var off = 0; off < paddedLen; off += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = dv.getUint32(off + i * 4, false);
      }
      for (i = 16; i < 64; i++) {
        var x = w[i - 15];
        var y = w[i - 2];
        var s0 = (rotr32(x, 7) ^ rotr32(x, 18) ^ (x >>> 3)) >>> 0;
        var s1 = (rotr32(y, 17) ^ rotr32(y, 19) ^ (y >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      var a = H[0], b = H[1], c = H[2], d = H[3];
      var e = H[4], f = H[5], g = H[6], h = H[7];

      for (i = 0; i < 64; i++) {
        var S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
        var ch = ((e & f) ^ (~e & g)) >>> 0;
        var temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        var S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
        var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        var temp2 = (S0 + maj) >>> 0;

        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }

      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    for (var j = 0; j < 8; j++) odv.setUint32(j * 4, H[j], false);
    return out;
  }

  function concatBytes(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  function hmacSha256(key, msg) {
    if (key.length > 64) key = sha256(key);
    var keyBlock = new Uint8Array(64);
    keyBlock.set(key, 0);
    var ipad = new Uint8Array(64);
    var opad = new Uint8Array(64);
    for (var i = 0; i < 64; i++) {
      ipad[i] = keyBlock[i] ^ 0x36;
      opad[i] = keyBlock[i] ^ 0x5c;
    }
    var inner = sha256(concatBytes(ipad, msg));
    return sha256(concatBytes(opad, inner));
  }

  function pbkdf2Sha256(password, salt, iterations, dkLen) {
    var out = new Uint8Array(dkLen);
    var blocks = Math.ceil(dkLen / 32);
    for (var block = 1; block <= blocks; block++) {
      var saltBlock = new Uint8Array(salt.length + 4);
      saltBlock.set(salt, 0);
      new DataView(saltBlock.buffer).setUint32(salt.length, block, false);
      var u = hmacSha256(password, saltBlock);
      var t = new Uint8Array(u);
      for (var j = 1; j < iterations; j++) {
        u = hmacSha256(password, u);
        for (var k = 0; k < 32; k++) t[k] ^= u[k];
      }
      var take = Math.min(32, dkLen - (block - 1) * 32);
      out.set(t.subarray(0, take), (block - 1) * 32);
    }
    return out;
  }

  // ======================================================================
  // scrypt (RFC 7914): N = 16384, r = 8, p = 1
  // ======================================================================

  function rotl32(x, n) {
    x = x >>> 0;
    n &= 31;
    if (n === 0) return x;
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  // Salsa20/8 на месте: b (16 слов) превращается в Salsa20/8(b) + b.
  function salsa208InPlace(b) {
    var x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3];
    var x4 = b[4], x5 = b[5], x6 = b[6], x7 = b[7];
    var x8 = b[8], x9 = b[9], x10 = b[10], x11 = b[11];
    var x12 = b[12], x13 = b[13], x14 = b[14], x15 = b[15];
    var o0 = x0, o1 = x1, o2 = x2, o3 = x3, o4 = x4, o5 = x5, o6 = x6, o7 = x7;
    var o8 = x8, o9 = x9, o10 = x10, o11 = x11, o12 = x12, o13 = x13, o14 = x14, o15 = x15;

    for (var round = 0; round < 8; round += 2) {
      // column round
      x4 ^= rotl32((x0 + x12) >>> 0, 7);   x8 ^= rotl32((x4 + x0) >>> 0, 9);
      x12 ^= rotl32((x8 + x4) >>> 0, 13);  x0 ^= rotl32((x12 + x8) >>> 0, 18);
      x9 ^= rotl32((x5 + x1) >>> 0, 7);    x13 ^= rotl32((x9 + x5) >>> 0, 9);
      x1 ^= rotl32((x13 + x9) >>> 0, 13);  x5 ^= rotl32((x1 + x13) >>> 0, 18);
      x14 ^= rotl32((x10 + x6) >>> 0, 7);  x2 ^= rotl32((x14 + x10) >>> 0, 9);
      x6 ^= rotl32((x2 + x14) >>> 0, 13);  x10 ^= rotl32((x6 + x2) >>> 0, 18);
      x3 ^= rotl32((x15 + x11) >>> 0, 7);  x7 ^= rotl32((x3 + x15) >>> 0, 9);
      x11 ^= rotl32((x7 + x3) >>> 0, 13);  x15 ^= rotl32((x11 + x7) >>> 0, 18);
      // row round
      x1 ^= rotl32((x0 + x3) >>> 0, 7);    x2 ^= rotl32((x1 + x0) >>> 0, 9);
      x3 ^= rotl32((x2 + x1) >>> 0, 13);   x0 ^= rotl32((x3 + x2) >>> 0, 18);
      x6 ^= rotl32((x5 + x4) >>> 0, 7);    x7 ^= rotl32((x6 + x5) >>> 0, 9);
      x4 ^= rotl32((x7 + x6) >>> 0, 13);   x5 ^= rotl32((x4 + x7) >>> 0, 18);
      x11 ^= rotl32((x10 + x9) >>> 0, 7);  x8 ^= rotl32((x11 + x10) >>> 0, 9);
      x9 ^= rotl32((x8 + x11) >>> 0, 13);  x10 ^= rotl32((x9 + x8) >>> 0, 18);
      x12 ^= rotl32((x15 + x14) >>> 0, 7); x13 ^= rotl32((x12 + x15) >>> 0, 9);
      x14 ^= rotl32((x13 + x12) >>> 0, 13); x15 ^= rotl32((x14 + x13) >>> 0, 18);
    }

    b[0] = (x0 + o0) >>> 0; b[1] = (x1 + o1) >>> 0; b[2] = (x2 + o2) >>> 0; b[3] = (x3 + o3) >>> 0;
    b[4] = (x4 + o4) >>> 0; b[5] = (x5 + o5) >>> 0; b[6] = (x6 + o6) >>> 0; b[7] = (x7 + o7) >>> 0;
    b[8] = (x8 + o8) >>> 0; b[9] = (x9 + o9) >>> 0; b[10] = (x10 + o10) >>> 0; b[11] = (x11 + o11) >>> 0;
    b[12] = (x12 + o12) >>> 0; b[13] = (x13 + o13) >>> 0; b[14] = (x14 + o14) >>> 0; b[15] = (x15 + o15) >>> 0;
  }

  // BlockMix без аллокаций: X[32r] -> Y[32r]; Z, Z2 — рабочие буферы по 16 слов.
  function blockMixInto(X, Y, r, Z, Z2) {
    var chunks = 2 * r;
    var last = 16 * (chunks - 1);
    for (var k = 0; k < 16; k++) Z[k] = X[last + k];

    for (var i = 0; i < chunks; i++) {
      var off = 16 * i;
      for (k = 0; k < 16; k++) Z2[k] = Z[k] ^ X[off + k];
      salsa208InPlace(Z2);

      var dest = (i & 1) ? (r + ((i - 1) >> 1)) : (i >> 1);
      var doff = 16 * dest;
      for (k = 0; k < 16; k++) Y[doff + k] = Z2[k];

      var tmp = Z; Z = Z2; Z2 = tmp;
    }
  }

  function bytesToWordsLE(bytes) {
    var words = new Uint32Array(bytes.length / 4);
    for (var i = 0; i < words.length; i++) {
      var o = i * 4;
      words[i] = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
    }
    return words;
  }

  function wordsToBytesLE(words) {
    var out = new Uint8Array(words.length * 4);
    for (var i = 0; i < words.length; i++) {
      var o = i * 4;
      out[o] = words[i] & 0xff;
      out[o + 1] = (words[i] >>> 8) & 0xff;
      out[o + 2] = (words[i] >>> 16) & 0xff;
      out[o + 3] = (words[i] >>> 24) & 0xff;
    }
    return out;
  }

  function romix(words, blockCount, r) {
    var blockWords = 32 * r; // 256 слов для r=8
    var V = new Uint32Array(blockCount * blockWords);
    var X = new Uint32Array(words);
    var Y = new Uint32Array(blockWords);
    var Z = new Uint32Array(16), Z2 = new Uint32Array(16);

    var i, tmp;
    for (i = 0; i < blockCount; i++) {
      V.set(X, i * blockWords);
      blockMixInto(X, Y, r, Z, Z2);
      tmp = X; X = Y; Y = tmp;
    }

    var lastChunkFirstWord = 16 * (2 * r - 1);
    var mask = blockCount - 1; // N — степень двойки
    for (i = 0; i < blockCount; i++) {
      var j = X[lastChunkFirstWord] & mask;
      var off = j * blockWords;
      for (var k = 0; k < blockWords; k++) X[k] = (X[k] ^ V[off + k]) >>> 0;
      blockMixInto(X, Y, r, Z, Z2);
      tmp = X; X = Y; Y = tmp;
    }
    return X;
  }

  function scrypt(password, salt, NParam, r, p, dkLen) {
    var blockBytes = 128 * r;
    var B = pbkdf2Sha256(password, salt, 1, p * blockBytes);
    for (var i = 0; i < p; i++) {
      var chunk = B.subarray(i * blockBytes, (i + 1) * blockBytes);
      var mixed = romix(bytesToWordsLE(chunk), NParam, r);
      B.set(wordsToBytesLE(mixed), i * blockBytes);
    }
    return pbkdf2Sha256(password, B, 1, dkLen);
  }

  // ======================================================================
  // Утилиты
  // ======================================================================

  var encoder = new TextEncoder();
  var decoder = new TextDecoder('utf-8', { fatal: true });

  function utf8Encode(str) { return encoder.encode(str); }
  function utf8Decode(bytes) { return decoder.decode(bytes); }

  function bytesToHex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, '0');
    }
    return s;
  }

  function hexToBytes(hex) {
    var clean = hex.replace(/\s+/g, '');
    if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
      throw new Error('некорректный hex');
    }
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function randomBytes(n) {
    var out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
  }

  function bytesToBase64Url(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlToBytes(str) {
    if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('некорректная base64url-строка');
    var s = str.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4 !== 0) s += '=';
    var bin;
    try { bin = atob(s); } catch (e) { throw new Error('некорректная base64url-строка'); }
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  // ======================================================================
  // Геометрия кристалла
  // ======================================================================

  function hexDistance(q, r) {
    return Math.max(Math.abs(q), Math.abs(r), Math.abs(q + r));
  }

  function buildCoords() {
    var coords = [[0, 0]];
    for (var ring = 1; ring <= HEX_RADIUS; ring++) {
      var q = -ring, r = ring;
      for (var d = 0; d < DIRS.length; d++) {
        var dq = DIRS[d][0], dr = DIRS[d][1];
        for (var step = 0; step < ring; step++) {
          coords.push([q, r]);
          q += dq;
          r += dr;
        }
      }
    }
    return coords;
  }

  var COORDS = buildCoords();
  var INDEX = {};
  COORDS.forEach(function (c, i) { INDEX[c[0] + ',' + c[1]] = i; });

  var RINGS = COORDS.map(function (c) { return hexDistance(c[0], c[1]); });

  var NBRS = COORDS.map(function (c) {
    return DIRS.map(function (d) {
      var key = (c[0] + d[0]) + ',' + (c[1] + d[1]);
      return Object.prototype.hasOwnProperty.call(INDEX, key) ? INDEX[key] : -1;
    });
  });

  function symCoord(q, r, sym) {
    if (sym >= 6) {
      var t = q + r;
      r = -r;
      q = t;
    }
    var k = sym % 6;
    for (var i = 0; i < k; i++) {
      var nq = -r, nr = q + r;
      q = nq; r = nr;
    }
    return [q, r];
  }

  function inverseSym(sym) {
    return sym >= 6 ? sym : (6 - sym) % 6;
  }

  var SYM_PERM = [];
  for (var symIdx = 0; symIdx < 12; symIdx++) {
    var perm = [];
    for (var ci = 0; ci < N; ci++) {
      var sc = symCoord(COORDS[ci][0], COORDS[ci][1], symIdx);
      perm.push(INDEX[sc[0] + ',' + sc[1]]);
    }
    SYM_PERM.push(perm);
  }

  function symName(sym) {
    var sup = ['', '', '²', '³', '⁴', '⁵'];
    var k = sym % 6;
    var deg = k * 60;
    if (sym < 6) {
      if (k === 0) return { code: 'E', label: 'Тождество', detail: 'без поворота' };
      var code = k === 1 ? 'R' : 'R' + sup[k];
      return { code: code, label: 'Поворот на ' + deg + '°', detail: code };
    }
    var rcode = k === 0 ? 'S' : (k === 1 ? 'R·S' : 'R' + sup[k] + '·S');
    return {
      code: rcode,
      label: k === 0 ? 'Отражение S' : ('Отражение S + поворот R' + (k === 1 ? '' : sup[k]) + ' (' + deg + '°)'),
      detail: rcode
    };
  }

  // ======================================================================
  // Кристаллизация
  // ======================================================================

  function rotl8(x, n) {
    n &= 7;
    x &= 0xff;
    if (n === 0) return x;
    return ((x << n) | (x >>> (8 - n))) & 0xff;
  }

  function deposit(neigh, cellIndex, g0, g1) {
    var v0 = neigh[0], v1 = neigh[1], v2 = neigh[2];
    var v3 = neigh[3], v4 = neigh[4], v5 = neigh[5];

    var a = (v0 + rotl8(v1, 1)) & 0xff;
    var b = (v2 ^ rotl8(v3, 2)) & 0xff;
    var c = (v4 + rotl8(v5, 3)) & 0xff;

    var t = (a + (b ^ c) + g0 + cellIndex) & 0xff;
    var u = (v0 * v3 + v1 * v4 + v2 * v5 + g1) & 0xff;
    return rotl8(t ^ rotl8(u, 5), 1);
  }

  function neighborsOf(state, i) {
    var nb = NBRS[i];
    var vals = [0, 0, 0, 0, 0, 0];
    for (var k = 0; k < 6; k++) vals[k] = nb[k] < 0 ? 0 : state[nb[k]];
    return vals;
  }

  function grow(cells, g0, g1, inverse) {
    var out = cells.slice();
    if (!inverse) {
      for (var i = 0; i < N; i++) {
        out[i] = (out[i] + deposit(neighborsOf(out, i), i, g0, g1)) & 0xff;
      }
    } else {
      for (i = N - 1; i >= 0; i--) {
        out[i] = (out[i] - deposit(neighborsOf(out, i), i, g0, g1)) & 0xff;
      }
    }
    return out;
  }

  function applySym(cells, sym) {
    var out = new Array(N);
    var perm = SYM_PERM[sym];
    for (var i = 0; i < N; i++) out[perm[i]] = cells[i];
    return out;
  }

  function keyMix(words, epoch, step) {
    var c = PI32[(epoch * 3 + step) % 16];
    for (var i = 0; i < 8; i++) {
      var a = words[i];
      var b = words[(i + 1) % 8];
      var d = words[(i + 3) % 8];
      var e = words[(i + 5) % 8];

      var t = (a + rotl32((b ^ c) >>> 0, ((i + step) % 31) + 1)) >>> 0;
      t = (t ^ rotl32((d + PI32[(i + epoch + step) % 16]) >>> 0, ((i * 3 + step + 1) % 31) + 1)) >>> 0;
      t = (t + rotl32(e, 13)) >>> 0;
      t = Math.imul(t, (PI32[(i + epoch + step * 2) % 16] | 1)) >>> 0;
      words[i] = t;
    }
  }

  function expandKey(key) {
    if (key.length !== KEY_SIZE) throw new Error('ключ CEP-2 должен быть длиной 32 байта');
    var words = Array.from(bytesToWordsLE(key));
    var epochs = [];

    for (var epoch = 0; epoch < EPOCHS; epoch++) {
      for (var step = 0; step < 3; step++) keyMix(words, epoch, step);
      var raw = wordsToBytesLE(words);
      var imp = Array.from(raw.subarray(0, N));
      epochs.push({
        imp: imp,
        g0: raw[N],
        g1: raw[N + 1],
        sym: raw[N + 2] % 12
      });
    }
    return epochs;
  }

  function encryptBlock(block, epochs) {
    if (block.length !== N) throw new Error('блок CEP-2 должен быть длиной 19 байт');
    var cells = Array.from(block);
    for (var e = 0; e < epochs.length; e++) {
      var ep = epochs[e];
      cells = grow(cells, ep.g0, ep.g1, false);
      cells = applySym(cells, ep.sym);
      for (var i = 0; i < N; i++) cells[i] = (cells[i] + ep.imp[i]) & 0xff;
    }
    return Uint8Array.from(cells);
  }

  function decryptBlock(block, epochs) {
    if (block.length !== N) throw new Error('блок CEP-2 должен быть длиной 19 байт');
    var cells = Array.from(block);
    for (var e = epochs.length - 1; e >= 0; e--) {
      var ep = epochs[e];
      for (var i = 0; i < N; i++) cells[i] = (cells[i] - ep.imp[i]) & 0xff;
      cells = applySym(cells, inverseSym(ep.sym));
      cells = grow(cells, ep.g0, ep.g1, true);
    }
    return Uint8Array.from(cells);
  }

  function traceEncryption(keyBytes, plaintextBlock) {
    if (keyBytes.length !== KEY_SIZE) throw new Error('ключ CEP-2 должен быть длиной 32 байта');
    if (plaintextBlock.length !== N) throw new Error('блок CEP-2 должен быть длиной 19 байт');

    var epochs = expandKey(keyBytes);
    var state = Array.from(plaintextBlock);
    var trace = {
      key: Array.from(keyBytes),
      initial: state.slice(),
      epochs: [],
      final: null
    };

    for (var e = 0; e < EPOCHS; e++) {
      var ep = epochs[e];
      var start = state.slice();

      // Рост: записываем каждый шаг для пошаговой визуализации.
      var work = start.slice();
      var growthSteps = [];
      for (var i = 0; i < N; i++) {
        var neighIdx = NBRS[i];
        var neighVals = neighborsOf(work, i);
        var beforeVal = work[i];
        var delta = deposit(neighVals, i, ep.g0, ep.g1);
        var afterVal = (beforeVal + delta) & 0xff;
        work[i] = afterVal;
        growthSteps.push({
          i: i,
          before: beforeVal,
          delta: delta,
          after: afterVal,
          neighbors: neighIdx.slice(),
          neighborValues: neighVals,
          stateBeforeStep: null
        });
      }

      var grown = work.slice();
      var symApplied = applySym(grown, ep.sym);
      var finalState = symApplied.map(function (v, idx) { return (v + ep.imp[idx]) & 0xff; });

      trace.epochs.push({
        index: e,
        start: start,
        grown: grown,
        symApplied: symApplied,
        final: finalState,
        growthSteps: growthSteps,
        imp: ep.imp.slice(),
        g0: ep.g0,
        g1: ep.g1,
        sym: ep.sym
      });
      state = finalState;
    }

    trace.final = state.slice();
    return trace;
  }

  // ======================================================================
  // Ключи из пароля, CTR, конверт
  // ======================================================================

  function deriveKeys(password, salt) {
    if (salt.length !== SALT_SIZE) throw new Error('соль должна быть длиной 16 байт');
    var material = scrypt(utf8Encode(password), salt, 16384, 8, 1, 32);
    var encKey = hmacSha256(material, utf8Encode('CEP-2/enc'));
    var macKey = hmacSha256(material, utf8Encode('CEP-2/mac'));
    return { encKey: encKey, macKey: macKey, material: material };
  }

  function ctrKeystreamBlock(encKey, nonce, counter) {
    var epochs = expandKey(encKey);
    var input = new Uint8Array(N);
    input.set(nonce, 0);
    new DataView(input.buffer).setBigUint64(8, BigInt(counter), true);
    input[16] = 67; input[17] = 69; input[18] = 80; // "CEP"
    return encryptBlock(input, epochs);
  }

  function xorKeystream(data, encKey, nonce) {
    var epochs = expandKey(encKey);
    var out = new Uint8Array(data.length);
    var block = new Uint8Array(N);
    var counter = 0;
    for (var offset = 0; offset < data.length; offset += N) {
      block.set(nonce, 0);
      new DataView(block.buffer).setBigUint64(8, BigInt(counter), true);
      block[16] = 67; block[17] = 69; block[18] = 80;
      var ks = encryptBlock(block, epochs);
      var chunkLen = Math.min(N, data.length - offset);
      for (var i = 0; i < chunkLen; i++) out[offset + i] = data[offset + i] ^ ks[i];
      counter++;
    }
    return out;
  }

  function encodeEnvelope(data, password, salt, nonce) {
    if (!salt) salt = randomBytes(SALT_SIZE);
    if (!nonce) nonce = randomBytes(NONCE_SIZE);
    var keys = deriveKeys(password, salt);
    var ciphertext = xorKeystream(data, keys.encKey, nonce);

    if (ciphertext.length > 0xffffffff) throw new Error('слишком длинный текст');
    var header = new Uint8Array(HEADER_SIZE);
    header.set(MAGIC, 0);
    header.set(salt, 4);
    header.set(nonce, 20);
    new DataView(header.buffer).setUint32(28, ciphertext.length, true);

    var tag = hmacSha256(keys.macKey, concatBytes(header, ciphertext));
    var blob = new Uint8Array(HEADER_SIZE + ciphertext.length + TAG_SIZE);
    blob.set(header, 0);
    blob.set(ciphertext, HEADER_SIZE);
    blob.set(tag, HEADER_SIZE + ciphertext.length);

    return {
      token: TOKEN_PREFIX + bytesToBase64Url(blob),
      header: header,
      ciphertext: ciphertext,
      salt: salt,
      nonce: nonce,
      encKey: keys.encKey,
      macKey: keys.macKey,
      tag: tag,
      material: keys.material
    };
  }

  function encryptBytes(data, password, opts) {
    opts = opts || {};
    return encodeEnvelope(data, password, opts.salt || null, opts.nonce || null).token;
  }

  function encryptText(text, password, opts) {
    return encryptBytes(utf8Encode(text), password, opts);
  }

  function decryptBytes(token, password) {
    if (token.slice(0, TOKEN_PREFIX.length) !== TOKEN_PREFIX) {
      throw new Error('токен не начинается с CEP2:');
    }
    var body = token.slice(TOKEN_PREFIX.length);
    var blob = base64UrlToBytes(body);
    if (blob.length < HEADER_SIZE + TAG_SIZE) throw new Error('токен слишком короткий');
    for (var i = 0; i < 4; i++) {
      if (blob[i] !== MAGIC[i]) throw new Error('неверный магический заголовок');
    }

    var salt = blob.slice(4, 20);
    var nonce = blob.slice(20, 28);
    var declaredLength = new DataView(blob.buffer, blob.byteOffset + 28, 4).getUint32(0, true);
    var ciphertext = blob.slice(HEADER_SIZE, blob.length - TAG_SIZE);
    var tag = blob.slice(blob.length - TAG_SIZE);
    if (ciphertext.length !== declaredLength) {
      throw new Error('длина шифртекста не совпадает с заголовком');
    }

    var keys = deriveKeys(password, salt);
    var expectedTag = hmacSha256(keys.macKey, concatBytes(blob.slice(0, HEADER_SIZE), ciphertext));
    if (!constantTimeEqual(tag, expectedTag)) {
      throw new Error('неверный пароль или повреждённые данные');
    }

    var plaintext = xorKeystream(ciphertext, keys.encKey, nonce);
    return {
      bytes: plaintext,
      salt: salt,
      nonce: nonce,
      encKey: keys.encKey,
      macKey: keys.macKey,
      ciphertext: ciphertext,
      header: blob.slice(0, HEADER_SIZE)
    };
  }

  function decryptText(token, password) {
    var res = decryptBytes(token, password);
    try {
      res.text = utf8Decode(res.bytes);
    } catch (e) {
      throw new Error('расшифрованные данные не являются корректным UTF-8');
    }
    return res;
  }

  return {
    N: N,
    KEY_SIZE: KEY_SIZE,
    EPOCHS: EPOCHS,
    SALT_SIZE: SALT_SIZE,
    NONCE_SIZE: NONCE_SIZE,
    PI32: PI32,
    COORDS: COORDS,
    RINGS: RINGS,
    NBRS: NBRS,
    SYM_PERM: SYM_PERM,
    sha256: sha256,
    hmacSha256: hmacSha256,
    pbkdf2Sha256: pbkdf2Sha256,
    scrypt: scrypt,
    utf8Encode: utf8Encode,
    utf8Decode: utf8Decode,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    randomBytes: randomBytes,
    bytesToBase64Url: bytesToBase64Url,
    base64UrlToBytes: base64UrlToBytes,
    hexDistance: hexDistance,
    symName: symName,
    inverseSym: inverseSym,
    rotl8: rotl8,
    rotl32: rotl32,
    deposit: deposit,
    neighborsOf: neighborsOf,
    grow: grow,
    applySym: applySym,
    expandKey: expandKey,
    encryptBlock: encryptBlock,
    decryptBlock: decryptBlock,
    traceEncryption: traceEncryption,
    deriveKeys: deriveKeys,
    ctrKeystreamBlock: ctrKeystreamBlock,
    xorKeystream: xorKeystream,
    encryptBytes: encryptBytes,
    encryptText: encryptText,
    decryptBytes: decryptBytes,
    decryptText: decryptText,
    encodeEnvelope: encodeEnvelope
  };
}));
