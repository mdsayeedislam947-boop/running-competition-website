// Minimal QR Code generator (byte mode, error-correction level M, versions 1-9).
// Written for this project so the payment QR works with no internet/CDN.
// Usage: var qr = qrMatrix("upi://pay?..."); // {size, modules[y][x] = true/false}
(function (global) {
  'use strict';
  // GF(256) tables, primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d)
  var EXP = new Array(512), LOG = new Array(256);
  (function () {
    var x = 1;
    for (var i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
    for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
  })();
  function gfMul(a, b) { return a && b ? EXP[LOG[a] + LOG[b]] : 0; }

  function rsGenerator(deg) {
    var poly = [1];
    for (var i = 0; i < deg; i++) {
      var next = new Array(poly.length + 1).fill(0);
      for (var j = 0; j < poly.length; j++) {
        next[j] ^= gfMul(poly[j], EXP[i]);
        next[j + 1] ^= poly[j];
      }
      poly = next;
    }
    return poly; // coefficients, highest degree last-ish (constant term first)
  }
  function rsEncode(data, ecLen) {
    var gen = rsGenerator(ecLen);
    var res = new Array(ecLen).fill(0);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ res[ecLen - 1];
      for (var j = ecLen - 1; j > 0; j--) {
        res[j] = res[j - 1] ^ gfMul(gen[j], factor);
      }
      res[0] = gfMul(gen[0], factor);
    }
    return res.reverse();
  }

  // EC level M block table: [ecCodewordsPerBlock, [[blocks, dataCwEach], ...]]
  var EC_M = {
    1: [10, [[1, 16]]],
    2: [16, [[1, 28]]],
    3: [26, [[1, 44]]],
    4: [18, [[2, 32]]],
    5: [24, [[2, 43]]],
    6: [16, [[4, 27]]],
    7: [18, [[4, 31]]],
    8: [22, [[2, 38], [2, 39]]],
    9: [22, [[3, 36], [2, 37]]],
  };
  var ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
  };
  var REMAINDER = { 1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0 };
  var VERSION_INFO = { 7: 0x07c94, 8: 0x085bc, 9: 0x09a99 };

  function utf8Bytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.codePointAt(i);
      if (c > 0xffff) i++;
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return out;
  }

  function dataCodewords(bytes, version) {
    var totalData = EC_M[version][1].reduce(function (s, g) { return s + g[0] * g[1]; }, 0);
    var bits = [];
    function push(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); }
    push(0x4, 4);            // byte mode
    push(bytes.length, 8);   // length (versions 1-9)
    bytes.forEach(function (b) { push(b, 8); });
    var cap = totalData * 8;
    if (bits.length > cap) return null;
    push(0, Math.min(4, cap - bits.length));       // terminator
    while (bits.length % 8) bits.push(0);
    var pads = [0xec, 0x11], pi = 0;
    while (bits.length < cap) { push(pads[pi++ % 2], 8); }
    var cw = [];
    for (var i = 0; i < bits.length; i += 8) {
      var v = 0; for (var j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      cw.push(v);
    }
    return cw;
  }

  function finalBits(bytes, version) {
    var data = dataCodewords(bytes, version);
    if (!data) return null;
    var ecLen = EC_M[version][0], groups = EC_M[version][1];
    var blocks = [], pos = 0;
    groups.forEach(function (g) {
      for (var i = 0; i < g[0]; i++) {
        var blockData = data.slice(pos, pos + g[1]); pos += g[1];
        blocks.push({ data: blockData, ec: rsEncode(blockData, ecLen) });
      }
    });
    var out = [];
    var maxData = Math.max.apply(null, blocks.map(function (b) { return b.data.length; }));
    for (var i = 0; i < maxData; i++)
      blocks.forEach(function (b) { if (i < b.data.length) out.push(b.data[i]); });
    for (var k = 0; k < ecLen; k++)
      blocks.forEach(function (b) { out.push(b.ec[k]); });
    var bits = [];
    out.forEach(function (cw) { for (var i = 7; i >= 0; i--) bits.push((cw >> i) & 1); });
    for (var r = 0; r < REMAINDER[version]; r++) bits.push(0);
    return bits;
  }

  function buildMatrix(version) {
    var size = version * 4 + 17;
    var m = [], fn = [];
    for (var y = 0; y < size; y++) { m.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
    function set(x, y, v) { if (x >= 0 && x < size && y >= 0 && y < size) { m[y][x] = v; fn[y][x] = true; } }
    // Finder patterns + separators
    function drawFinder(x0, y0) {
      for (var dy = -1; dy <= 7; dy++) for (var dx = -1; dx <= 7; dx++) {
        var x = x0 + dx, y = y0 + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        var dark = (dx >= 0 && dx <= 6 && (dy === 0 || dy === 6)) ||
                   (dy >= 0 && dy <= 6 && (dx === 0 || dx === 6)) ||
                   (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4);
        set(x, y, dark);
      }
    }
    drawFinder(0, 0); drawFinder(size - 7, 0); drawFinder(0, size - 7);
    // Timing patterns
    for (var i = 8; i < size - 8; i++) {
      set(i, 6, i % 2 === 0); set(6, i, i % 2 === 0);
    }
    // Alignment patterns
    var centers = ALIGN[version];
    centers.forEach(function (cy) {
      centers.forEach(function (cx) {
        if ((cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)) return;
        for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      });
    });
    // Dark module
    set(8, size - 8, true);
    // Reserve format info areas
    for (var k = 0; k < 9; k++) { if (!fn[8][k]) set(k, 8, false); if (!fn[k][8]) set(8, k, false); }
    for (var k2 = 0; k2 < 8; k2++) { set(size - 1 - k2, 8, false); set(8, size - 1 - k2, false); }
    set(8, size - 8, true);
    // Version info areas
    if (version >= 7) {
      for (var a = 0; a < 6; a++) for (var b = 0; b < 3; b++) {
        set(size - 11 + b, a, false); set(a, size - 11 + b, false);
      }
    }
    return { size: size, m: m, fn: fn };
  }

  var MASKS = [
    function (x, y) { return (x + y) % 2 === 0; },
    function (x, y) { return y % 2 === 0; },
    function (x) { return x % 3 === 0; },
    function (x, y) { return (x + y) % 3 === 0; },
    function (x, y) { return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0; },
    function (x, y) { var p = x * y; return p % 2 + p % 3 === 0; },
    function (x, y) { var p = x * y; return (p % 2 + p % 3) % 2 === 0; },
    function (x, y) { return ((x + y) % 2 + (x * y) % 3) % 2 === 0; },
  ];

  function placeData(base, bits, mask) {
    var size = base.size;
    var m = base.m.map(function (row) { return row.slice(); });
    var i = 0, upward = true;
    for (var x = size - 1; x > 0; x -= 2) {
      if (x === 6) x = 5;
      for (var vert = 0; vert < size; vert++) {
        var y = upward ? size - 1 - vert : vert;
        for (var dx = 0; dx < 2; dx++) {
          var xx = x - dx;
          if (base.fn[y][xx]) continue;
          var bit = i < bits.length ? bits[i++] === 1 : false;
          if (MASKS[mask](xx, y)) bit = !bit;
          m[y][xx] = bit;
        }
      }
      upward = !upward;
    }
    return m;
  }

  function formatBits(mask) {
    var data = (0x0 << 3) | mask; // EC level M indicator = 00
    var rem = data;
    for (var i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
    return ((data << 10) | (rem & 0x3ff)) ^ 0x5412;
  }
  function placeFormat(m, size, mask) {
    var bits = formatBits(mask);
    function bit(i) { return ((bits >> i) & 1) === 1; }
    // Around top-left finder
    var coords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],
                   [7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    coords1.forEach(function (c, i) { m[c[1]][c[0]] = bit(14 - i); });
    // Split copies: top row right + left column bottom
    for (var i = 0; i < 8; i++) m[8][size - 1 - i] = bit(14 - i);
    for (var j = 0; j < 7; j++) m[size - 7 + j][8] = bit(6 - j);
    m[size - 8][8] = true; // dark module
  }
  function placeVersion(m, size, version) {
    if (version < 7) return;
    var bits = VERSION_INFO[version];
    for (var i = 0; i < 18; i++) {
      var v = ((bits >> i) & 1) === 1;
      m[Math.floor(i / 3)][size - 11 + (i % 3)] = v;
      m[size - 11 + (i % 3)][Math.floor(i / 3)] = v;
    }
  }

  function penalty(m, size) {
    var score = 0, x, y, run, color;
    // Rule 1: runs of >=5 same colour in rows/columns
    for (y = 0; y < size; y++) {
      run = 1; color = m[y][0];
      for (x = 1; x < size; x++) {
        if (m[y][x] === color) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; color = m[y][x]; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (x = 0; x < size; x++) {
      run = 1; color = m[0][x];
      for (y = 1; y < size; y++) {
        if (m[y][x] === color) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; color = m[y][x]; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    // Rule 2: 2x2 blocks
    for (y = 0; y < size - 1; y++) for (x = 0; x < size - 1; x++) {
      if (m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) score += 3;
    }
    // Rule 3: finder-like patterns
    var pat1 = [1,0,1,1,1,0,1,0,0,0,0], pat2 = [0,0,0,0,1,0,1,1,1,0,1];
    function matchPat(get, start) {
      var a = true, b = true;
      for (var i = 0; i < 11; i++) {
        if (get(start + i) !== !!pat1[i]) a = false;
        if (get(start + i) !== !!pat2[i]) b = false;
      }
      return a || b;
    }
    for (y = 0; y < size; y++) for (x = 0; x + 11 <= size; x++)
      if (matchPat(function (xx) { return m[y][xx]; }, x)) score += 40;
    for (x = 0; x < size; x++) for (y = 0; y + 11 <= size; y++)
      if (matchPat(function (yy) { return m[yy][x]; }, y)) score += 40;
    // Rule 4: dark ratio
    var dark = 0;
    for (y = 0; y < size; y++) for (x = 0; x < size; x++) if (m[y][x]) dark++;
    var ratio = dark * 100 / (size * size);
    score += Math.floor(Math.abs(ratio - 50) / 5) * 10;
    return score;
  }

  function qrMatrix(text) {
    var bytes = utf8Bytes(String(text));
    for (var version = 1; version <= 9; version++) {
      var bits = finalBits(bytes, version);
      if (!bits) continue;
      var base = buildMatrix(version);
      var best = null, bestScore = Infinity;
      for (var mask = 0; mask < 8; mask++) {
        var m = placeData(base, bits, mask);
        placeFormat(m, base.size, mask);
        placeVersion(m, base.size, version);
        var s = penalty(m, base.size);
        if (s < bestScore) { bestScore = s; best = m; }
      }
      return { size: base.size, version: version, modules: best };
    }
    throw new Error('Text too long for QR');
  }

  function drawQr(canvas, text, px) {
    var qr = qrMatrix(text);
    var quiet = 4, total = qr.size + quiet * 2;
    var scale = Math.max(1, Math.floor((px || 280) / total));
    canvas.width = canvas.height = total * scale;
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000';
    for (var y = 0; y < qr.size; y++) for (var x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
    return qr;
  }

  global.qrMatrix = qrMatrix;
  global.drawQr = drawQr;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { qrMatrix: qrMatrix, drawQr: drawQr };
  }
})(typeof window !== 'undefined' ? window : globalThis);
