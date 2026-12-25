/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Pashamin
 *
 * CEP-2 — интерфейс: шифрование текста, управление анимацией кристаллизации,
 * синхронизация 3D-сцены, панелей и инспектора ячеек.
 */
(function () {
  'use strict';

  var C = window.CEP2;
  var $ = function (id) { return document.getElementById(id); };

  var BASE_DURATION = { growth: 0.045, symmetry: 0.3, impurity: 0.035 };
  var PANEL_INTERVAL = 70; // мс: текст панелей обновляем не чаще ~14 раз/с
  var DEFAULT_SPEED = 2;
  var STAGE_LABEL = { growth: 'Рост', symmetry: 'Симметрия', impurity: 'Примеси' };
  var STAGE_CHIP = { growth: 'Рост кристалла', symmetry: 'Симметрия D₆', impurity: 'Примеси' };

  // Та же минеральная шкала, что и в 3D (crystal3d.js) — для точек у байтов.
  var MINERAL_STOPS = [
    [0.0, [0x2e, 0x7d, 0x78]],
    [0.34, [0x35, 0x67, 0x96]],
    [0.67, [0x6a, 0x4c, 0x9c]],
    [1.0, [0xc2, 0x8a, 0x2e]]
  ];
  var panelsDueAt = 0;

  function mineralCss(value) {
    var t = Math.max(0, Math.min(1, value / 255));
    var rgb = MINERAL_STOPS[MINERAL_STOPS.length - 1][1];
    for (var i = 1; i < MINERAL_STOPS.length; i++) {
      var a = MINERAL_STOPS[i - 1], b = MINERAL_STOPS[i];
      if (t <= b[0] || i === MINERAL_STOPS.length - 1) {
        var k = Math.max(0, Math.min(1, (t - a[0]) / (b[0] - a[0])));
        rgb = [0, 1, 2].map(function (c) {
          return Math.round(a[1][c] + (b[1][c] - a[1][c]) * k);
        });
        break;
      }
    }
    return 'rgb(' + rgb[0] + ',' + rgb[1] + ',' + rgb[2] + ')';
  }

  var state = {
    trace: null,
    events: [],
    epochStart: [],
    epochEnd: [],
    eventIndex: 0,
    activeEvent: null,
    eventElapsed: 0,
    eventClock: 0,
    playing: false,
    speed: DEFAULT_SPEED,
    values: new Array(C.N).fill(0),
    selected: 0,
    hovered: null,
    useApi: false,
    busy: false,
    source: 'spec'
  };

  var scene = null;
  var lastTs = 0;

  // ----------------------------------------------------------------------
  // Мелкие утилиты
  // ----------------------------------------------------------------------

  function hex2(v) {
    return (v & 0xff).toString(16).padStart(2, '0');
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function bytesRow(values) {
    var out = '<div class="bytes-row">';
    for (var i = 0; i < values.length; i++) {
      out += '<span class="byte-chip"><i style="background:' + mineralCss(values[i]) + '"></i>' + hex2(values[i]) + '</span>';
    }
    return out + '</div>';
  }

  function nextFrame() {
    return new Promise(function (resolve) {
      requestAnimationFrame(function () { setTimeout(resolve, 0); });
    });
  }

  // ----------------------------------------------------------------------
  // Статус и занятость крипто-кнопок
  // ----------------------------------------------------------------------

  function setStatus(text, type) {
    var el = $('cryptoStatus');
    el.textContent = text;
    el.className = 'status' + (type ? ' ' + type : '');
  }

  function setBusy(busy) {
    state.busy = busy;
    $('encryptBtn').disabled = busy;
    $('decryptBtn').disabled = busy;
    $('encryptBtn').textContent = busy ? 'Шифрую…' : 'Зашифровать';
    $('decryptBtn').textContent = busy ? 'Считаю…' : 'Расшифровать';
  }

  // ----------------------------------------------------------------------
  // 3D-сцена
  // ----------------------------------------------------------------------

  function showFallback() {
    var fb = $('webglFallback');
    var canvas = $('scene');
    if (fb) fb.hidden = false;
    if (canvas) canvas.style.display = 'none';
  }

  function initScene() {
    if (!window.THREE || !window.CrystalScene) {
      showFallback();
      return;
    }
    try {
      scene = new window.CrystalScene($('scene'), {
        onSelect: handleSceneSelect,
        onHover: handleSceneHover,
        labelsLayer: $('labelsLayer')
      });
      scene.setSelection(state.selected);
      scene.setHighlights({ active: null, neighbors: [], stage: 'idle' });
    } catch (err) {
      console.error('CEP-2: не удалось создать 3D-сцену', err);
      scene = null;
      showFallback();
    }
  }

  function handleSceneSelect(index) {
    selectCell(index);
  }

  function handleSceneHover(index, clientX, clientY) {
    state.hovered = index;
    var tip = $('tooltip');
    if (!tip) return;

    if (index === null || index === undefined) {
      tip.hidden = true;
      return;
    }

    var coord = C.COORDS[index];
    var v = state.values[index];
    tip.innerHTML = '<b>#' + index + '</b> <span>(' + coord[0] + ', ' + coord[1] + ')</span> · ' +
      '<span>значение</span> <code>0x' + hex2(v) + '</code> <span>(' + v + ')</span>';
    tip.hidden = false;
    moveTooltip(clientX, clientY);
  }

  function moveTooltip(x, y) {
    var tip = $('tooltip');
    if (!tip || tip.hidden) return;
    var pad = 14;
    var w = tip.offsetWidth || 180;
    var h = tip.offsetHeight || 32;
    var nx = x + pad;
    var ny = y + pad;
    if (nx + w > window.innerWidth - 8) nx = x - w - pad;
    if (ny + h > window.innerHeight - 8) ny = y - h - pad;
    tip.style.left = Math.max(8, nx) + 'px';
    tip.style.top = Math.max(8, ny) + 'px';
  }

  // ----------------------------------------------------------------------
  // Загрузка трассы и подготовка событий
  // ----------------------------------------------------------------------

  function buildEvents(trace) {
    var events = [];
    var epochStart = [];
    var epochEnd = [];

    trace.epochs.forEach(function (ep) {
      epochStart[ep.index] = events.length;
      // Рост: 19 шагов, затем симметрия D6, затем 19 шагов примесей —
      // всё подряд, без «пустых» пауз и скачков.
      ep.growthSteps.forEach(function (step) {
        events.push({ type: 'growth', epoch: ep.index, step: step });
      });
      events.push({ type: 'symmetry', epoch: ep.index, sym: ep.sym });
      for (var i = 0; i < C.N; i++) {
        events.push({
          type: 'impurity',
          epoch: ep.index,
          step: {
            i: i,
            before: ep.symApplied[i],
            delta: ep.imp[i],
            after: ep.final[i]
          }
        });
      }
      epochEnd[ep.index] = events.length;
    });

    epochStart[trace.epochs.length] = events.length;
    epochEnd[trace.epochs.length] = events.length;
    return { events: events, epochStart: epochStart, epochEnd: epochEnd };
  }

  function updateSeedSummaries(trace) {
    $('seedInputSummary').textContent = C.bytesToHex(new Uint8Array(trace.initial));
    $('seedOutputSummary').textContent = C.bytesToHex(new Uint8Array(trace.final));
    $('keyHex').value = C.bytesToHex(new Uint8Array(trace.key));
    $('blockHex').value = C.bytesToHex(new Uint8Array(trace.initial));
  }

  function resetPlaybackInternal() {
    state.eventIndex = 0;
    state.activeEvent = null;
    state.eventElapsed = 0;
    state.eventClock = 0;
    state.playing = false;
    if (state.trace) state.values = state.trace.initial.slice();
    if (scene) {
      scene.setValues(state.values, true);
      scene.setHighlights({ active: null, neighbors: [], stage: 'idle' });
      scene.setSelection(state.selected);
    }
  }

  function resetPlayback() {
    if (!state.trace) return;
    resetPlaybackInternal();
    updateUI(true);
  }

  function loadTrace(trace, opts) {
    opts = opts || {};
    state.trace = trace;
    state.source = opts.source || 'manual';
    var built = buildEvents(trace);
    state.events = built.events;
    state.epochStart = built.epochStart;
    state.epochEnd = built.epochEnd;
    updateSeedSummaries(trace);
    resetPlaybackInternal();
    updateUI(true);
    if (opts.autoplay) startPlaying();
  }

  function loadSpecTrace(autoplay) {
    var key = new Uint8Array(32);
    var block = new Uint8Array(19);
    for (var i = 0; i < 32; i++) key[i] = i;
    for (i = 0; i < 19; i++) block[i] = i;
    var trace = C.traceEncryption(key, block);
    loadTrace(trace, { autoplay: autoplay !== false, source: 'spec' });
  }

  function loadRandomTrace() {
    var key = C.randomBytes(32);
    var block = C.randomBytes(19);
    var trace = C.traceEncryption(key, block);
    loadTrace(trace, { autoplay: true, source: 'random' });
  }

  function loadManualTrace() {
    if (state.busy) return;
    var key, block;
    try {
      key = C.hexToBytes($('keyHex').value);
    } catch (e) {
      setStatus('Ошибка: ключ — некорректный hex', 'err');
      return;
    }
    if (key.length !== 32) {
      setStatus('Ошибка: ключ должен быть 32 байта (64 hex), сейчас ' + key.length + ' байт', 'err');
      return;
    }
    try {
      block = C.hexToBytes($('blockHex').value);
    } catch (e) {
      setStatus('Ошибка: блок — некорректный hex', 'err');
      return;
    }
    if (block.length !== 19) {
      setStatus('Ошибка: блок должен быть 19 байт (38 hex), сейчас ' + block.length + ' байт', 'err');
      return;
    }

    try {
      var trace = C.traceEncryption(key, block);
      loadTrace(trace, { autoplay: true, source: 'manual' });
      setStatus('Ручная затравка применена: блок 19 байт зашифрован', 'ok');
    } catch (e) {
      setStatus('Ошибка: ' + e.message, 'err');
    }
  }

  function visualizeCtrBlock(encKey, nonce) {
    // Первый блок CTR-гаммы: nonce (8) || counter = 0 (8, LE) || "CEP" (3).
    var block = new Uint8Array(19);
    block.set(nonce, 0);
    new DataView(block.buffer).setBigUint64(8, 0n, true);
    block[16] = 67; block[17] = 69; block[18] = 80;
    var trace = C.traceEncryption(encKey, block);
    loadTrace(trace, { autoplay: true, source: 'ctr' });
  }

  // ----------------------------------------------------------------------
  // Применение событий к состоянию
  // ----------------------------------------------------------------------

  function applyEvent(ev) {
    var ep = state.trace.epochs[ev.epoch];

    if (ev.type === 'growth') {
      var s = ev.step;
      state.values[s.i] = s.after;
      if (scene) {
        scene.setValues(state.values);
        scene.setHighlights({
          active: s.i,
          neighbors: s.neighbors.filter(function (j) { return j >= 0; }),
          stage: 'growth'
        });
      }
    } else if (ev.type === 'symmetry') {
      state.values = ep.symApplied.slice();
      if (scene) {
        scene.setValues(state.values);
        scene.setHighlights({ active: null, neighbors: [], stage: 'symmetry' });
        scene.pulseSymmetry();
      }
    } else if (ev.type === 'impurity') {
      var s = ev.step;
      state.values[s.i] = s.after;
      if (scene) {
        scene.setValues(state.values);
        scene.setHighlights({ active: s.i, neighbors: [], stage: 'impurity' });
        if (s.i === 0) scene.pulseImpurity();
      }
    }
  }

  function advanceEvent(silent) {
    if (!state.trace) return false;
    if (state.eventIndex >= state.events.length) return false;

    var ev = state.events[state.eventIndex];
    state.eventIndex += 1;
    state.activeEvent = ev;
    state.eventElapsed = 0;
    state.eventClock = performance.now();
    applyEvent(ev);

    var finished = state.eventIndex >= state.events.length;
    if (finished) {
      state.playing = false;
      state.eventElapsed = 0;
      state.eventClock = 0;
    }

    if (!silent) updateUI(true);
    return true;
  }

  function durationFor(ev) {
    return BASE_DURATION[ev.type] || 0.1;
  }

  function startPlaying() {
    if (!state.trace) return;
    if (state.eventIndex >= state.events.length) {
      resetPlaybackInternal();
    }
    if (state.eventIndex >= state.events.length) return;

    state.playing = true;
    if (!state.activeEvent) {
      advanceEvent(); // применит первое событие и вызовет updateUI
    } else {
      state.eventClock = performance.now() - state.eventElapsed * 1000;
      updateUI(true);
    }
  }

  function togglePlay() {
    if (!state.trace) return;
    if (state.playing) {
      state.eventElapsed = Math.max(0, (performance.now() - state.eventClock) / 1000);
      state.playing = false;
      state.eventClock = 0;
      updateUI(true);
    } else {
      startPlaying();
    }
  }

  function stepForward() {
    if (!state.trace) return;
    state.playing = false;
    if (state.eventIndex >= state.events.length) return;
    advanceEvent();
  }

  function jumpToEpoch(epoch) {
    if (!state.trace) return;
    state.playing = false;
    state.eventElapsed = 0;
    state.eventClock = 0;

    if (epoch >= state.trace.epochs.length) {
      state.eventIndex = state.events.length;
      state.activeEvent = state.events[state.events.length - 1];
      state.values = state.trace.final.slice();
      if (scene) {
        scene.setValues(state.values, true);
        scene.setHighlights({ active: null, neighbors: [], stage: 'done' });
        scene.setSelection(state.selected);
      }
    } else {
      state.eventIndex = state.epochStart[epoch];
      state.activeEvent = null;
      state.values = state.trace.epochs[epoch].start.slice();
      if (scene) {
        scene.setValues(state.values, true);
        scene.setHighlights({ active: null, neighbors: [], stage: 'idle' });
        scene.setSelection(state.selected);
      }
    }

    updateUI(true);
  }

  // ----------------------------------------------------------------------
  // Отрисовка панели «Что происходит»
  // ----------------------------------------------------------------------

  function renderReady() {
    var trace = state.trace;
    return {
      title: 'Затравка готова',
      badgeType: 'idle',
      badgeText: 'Ожидание',
      body:
        '<p>Ключ развёрнут в <b>12 эпох</b>: у каждой свои <code>g₀</code>, <code>g₁</code>, ' +
        '<code>imp[19]</code> и элемент симметрии D₆.</p>' +
        '<p>Блок из 19 байт пройдёт цепочку <b>рост → симметрия → примеси</b> в каждой эпохе. ' +
        'Нажмите «Запустить» или «Шаг».</p>' +
        '<div class="mini-formula">эпоха = рост(19 шагов) → D₆ → +imp[19] mod 256</div>' +
        '<div class="mini-label">Входной блок</div>' + bytesRow(trace.initial)
    };
  }

  function renderGrowth(ev) {
    var ep = state.trace.epochs[ev.epoch];
    var s = ev.step;
    var ring = C.RINGS[s.i];
    var ringName = ring === 0 ? 'затравка' : (ring === 1 ? 'кольцо 1' : 'внешнее кольцо');

    var nbHtml = '';
    for (var k = 0; k < 6; k++) {
      var j = s.neighbors[k];
      var v = s.neighborValues[k];
      if (j < 0) {
        nbHtml += '<div class="nb-val vacuum"><span>сосед ' + k + ' · вакуум</span>0</div>';
      } else {
        nbHtml += '<div class="nb-val"><span>сосед ' + k + ' · #' + j + '</span>' + v + ' · 0x' + hex2(v) + '</div>';
      }
    }

    return {
      title: 'Рост · ячейка #' + s.i,
      badgeType: 'growth',
      badgeText: STAGE_LABEL.growth,
      body:
        '<p>Ячейка <b>#' + s.i + '</b> (' + ringName + ') осаждает вклад от соседей и прибавляет его к своему значению.</p>' +
        '<div class="kv-row">' +
          '<code>0x' + hex2(s.before) + '</code><span>+ deposit</span>' +
          '<code class="hl-code">0x' + hex2(s.delta) + '</code><span>=</span>' +
          '<code class="hl-code">0x' + hex2(s.after) + '</code><span>· mod 256</span>' +
        '</div>' +
        '<div class="mini-label">Шесть соседей по кругу (вакуум = 0)</div>' +
        '<div class="nb-values">' + nbHtml + '</div>' +
        '<div class="mini-meta">g₀ = 0x' + hex2(ep.g0) + ' (' + ep.g0 + ') · g₁ = 0x' + hex2(ep.g1) + ' (' + ep.g1 + ')</div>'
    };
  }

  function renderSymmetry(ev) {
    var name = C.symName(ev.sym);
    var perm = C.SYM_PERM[ev.sym];
    var moves = [];
    for (var i = 0; i < C.N; i++) {
      if (perm[i] !== i) moves.push('<span class="sym-move">#' + i + ' → #' + perm[i] + '</span>');
    }
    if (moves.length > 8) moves = moves.slice(0, 8);

    return {
      title: 'Симметрия D₆ · ' + name.label,
      badgeType: 'symmetry',
      badgeText: STAGE_LABEL.symmetry,
      body:
        '<p>Вся решётка преобразуется элементом <b>' + name.code + '</b>: атом из ячейки p переезжает ' +
        'в σ(p). Значения не меняются — это перестановка 19 ячеек.</p>' +
        '<div class="sym-big"><b>' + name.code + '</b><span>' + name.label + '</span></div>' +
        '<div class="mini-formula">R(q, r) = (−r, q + r) &nbsp;·&nbsp; S(q, r) = (q + r, −r)</div>' +
        (moves.length
          ? '<div class="mini-label">Некоторые переносы</div><div class="sym-moves">' + moves.join('') + '</div>'
          : '<p class="mini-meta">Тождественная перестановка: все 19 ячеек остаются на местах.</p>')
    };
  }

  function renderImpurity(ev) {
    var ep = state.trace.epochs[ev.epoch];
    var s = ev.step;
    var cells = '';
    for (var i = 0; i < C.N; i++) {
      cells += '<div class="imp-cell' + (i === s.i ? ' active' : '') + '"><span>#' + i + '</span>+' + hex2(ep.imp[i]) + '</div>';
    }
    return {
      title: 'Примеси · ячейка #' + s.i,
      badgeType: 'impurity',
      badgeText: STAGE_LABEL.impurity,
      body:
        '<p>К ячейке <b>#' + s.i + '</b> прибавляется её байт примеси <code>imp[' + s.i + ']</code> из key schedule эпохи (mod 256).</p>' +
        '<div class="kv-row">' +
          '<code>0x' + hex2(s.before) + '</code><span>+ imp</span>' +
          '<code class="hl-code">0x' + hex2(s.delta) + '</code><span>=</span>' +
          '<code class="hl-code">0x' + hex2(s.after) + '</code><span>· mod 256</span>' +
        '</div>' +
        '<div class="mini-label">imp[0..18] — 19 байт из 32-байтного материала эпохи</div>' +
        '<div class="imp-grid">' + cells + '</div>' +
        '<div class="mini-formula">x[i] = (x[i] + imp[i]) mod 256</div>'
    };
  }

  function renderDone() {
    var trace = state.trace;
    var last = trace.epochs[trace.epochs.length - 1];
    return {
      title: 'Кристаллизация завершена',
      badgeType: 'done',
      badgeText: 'Готово',
      body:
        '<p>12 эпох пройдены: блок из 19 байт превращён в выход гаммы. В CTR он XOR-ится с текстом; ' +
        'при расшифровке кристалл растворяется в обратном порядке.</p>' +
        '<div class="mini-label">Выходной блок · 19 байт</div>' +
        '<div class="out-block">' + C.bytesToHex(new Uint8Array(trace.final)) + '</div>' +
        bytesRow(trace.final) +
        '<div class="mini-meta">последняя эпоха: ' + C.symName(last.sym).code +
        ' · g₀ = 0x' + hex2(last.g0) + ' · g₁ = 0x' + hex2(last.g1) + '</div>'
    };
  }

  function updateProcessPanel() {
    if (!state.trace) return;
    var done = state.eventIndex >= state.events.length;
    var view;

    if (done) view = renderDone();
    else if (state.activeEvent) {
      if (state.activeEvent.type === 'growth') view = renderGrowth(state.activeEvent);
      else if (state.activeEvent.type === 'symmetry') view = renderSymmetry(state.activeEvent);
      else view = renderImpurity(state.activeEvent);
    } else {
      view = renderReady();
    }

    $('processCard').dataset.stage = view.badgeType;
    var badge = $('processBadge');
    badge.className = 'stage-chip ' + view.badgeType;
    badge.textContent = view.badgeText;
    $('processTitle').textContent = view.title;
    $('processBody').innerHTML = view.body;
  }

  // ----------------------------------------------------------------------
  // Инспектор ячейки
  // ----------------------------------------------------------------------

  function selectCell(index) {
    if (index < 0 || index >= C.N) return;
    state.selected = index;
    if (scene) scene.setSelection(index);
    renderCellInspector();
  }

  function renderCellInspector() {
    if (!state.trace) return;
    var idx = state.selected;
    var v = state.values[idx];
    var coord = C.COORDS[idx];
    var ring = C.RINGS[idx];
    var nbrs = C.NBRS[idx];
    var count = 0;
    for (var k = 0; k < 6; k++) if (nbrs[k] >= 0) count++;

    var ringLabel = ring === 0 ? 'затравка' : (ring === 1 ? 'кольцо 1' : 'внешнее кольцо');
    var role = ring === 0 ? 'центр · затравка' : (ring === 1 ? 'внутреннее кольцо' : (count === 3 ? 'угол грани' : 'грань'));

    $('cellIndex').textContent = '#' + idx;
    $('cellRing').textContent = ringLabel;
    $('cellCoords').textContent = '(' + coord[0] + ', ' + coord[1] + ')';
    $('cellValue').textContent = '0x' + hex2(v) + ' · ' + v;
    $('cellNbCount').textContent = String(count);
    $('cellRole').textContent = role;

    var html = '';
    for (k = 0; k < 6; k++) {
      var j = nbrs[k];
      if (j < 0) {
        html += '<button type="button" class="neighbor-chip" disabled><b>—</b><span>вакуум · ' + k + '</span></button>';
      } else {
        html += '<button type="button" class="neighbor-chip" data-cell="' + j + '">' +
          '<b>#' + j + '</b><span>0x' + hex2(state.values[j]) + ' · ' + state.values[j] + '</span>' +
          '</button>';
      }
    }
    $('cellNeighbors').innerHTML = html;
  }

  // ----------------------------------------------------------------------
  // HUD, прогресс, эпохи, транспорт
  // ----------------------------------------------------------------------

  function currentEpochIndex() {
    if (!state.trace) return 0;
    if (state.eventIndex >= state.events.length) return C.EPOCHS - 1;
    if (state.activeEvent) return state.activeEvent.epoch;
    var next = state.events[state.eventIndex];
    return next ? next.epoch : 0;
  }

  function progressFraction() {
    if (!state.trace || !state.events.length) return 0;
    if (state.eventIndex >= state.events.length) return 1;
    if (!state.activeEvent) return state.eventIndex / state.events.length;
    var dur = durationFor(state.activeEvent) / state.speed;
    var frac = dur > 0 ? Math.min(1, state.eventElapsed / dur) : 0;
    return Math.max(0, Math.min(1, (state.eventIndex - 1 + frac) / state.events.length));
  }

  function updateProgressBar() {
    var pct = progressFraction() * 100;
    $('eventProgress').style.width = pct.toFixed(2) + '%';
  }

  function updateHud() {
    var done = state.eventIndex >= state.events.length;
    var epoch = currentEpochIndex();
    $('hudEpoch').textContent = pad2(epoch + 1);

    var chip = $('hudStage');
    var step = $('hudStep');

    if (done) {
      chip.className = 'stage-chip done';
      chip.textContent = 'Готово';
      step.textContent = 'Кристаллизация завершена · блок 19 байт готов';
    } else if (state.activeEvent) {
      var ev = state.activeEvent;
      chip.className = 'stage-chip ' + ev.type;
      chip.textContent = STAGE_CHIP[ev.type];
      if (ev.type === 'growth') {
        step.textContent = 'Эпоха ' + (ev.epoch + 1) + ' · рост · ячейка #' + ev.step.i +
          ': 0x' + hex2(ev.step.before) + ' + 0x' + hex2(ev.step.delta) + ' = 0x' + hex2(ev.step.after);
      } else if (ev.type === 'symmetry') {
        var name = C.symName(ev.sym);
        step.textContent = 'Эпоха ' + (ev.epoch + 1) + ' · симметрия ' + name.code + ' · ' + name.label;
      } else {
        step.textContent = 'Эпоха ' + (ev.epoch + 1) + ' · примесь · ячейка #' + ev.step.i +
          ': 0x' + hex2(ev.step.before) + ' + 0x' + hex2(ev.step.delta) + ' = 0x' + hex2(ev.step.after);
      }
    } else {
      chip.className = 'stage-chip idle';
      chip.textContent = 'Ожидание';
      step.textContent = 'Эпоха ' + (epoch + 1) + ' · затравка готова · нажмите ▶ или «Шаг»';
    }
  }

  function updateEpochDots() {
    var done = state.eventIndex >= state.events.length;
    var next = state.events[state.eventIndex];
    var activeEpoch = -1;
    if (!done) activeEpoch = state.activeEvent ? state.activeEvent.epoch : (next ? next.epoch : 0);

    var buttons = $('epochDots').children;
    for (var e = 0; e < buttons.length; e++) {
      var b = buttons[e];
      var isDone = done || state.eventIndex >= state.epochEnd[e];
      b.classList.toggle('done', isDone);
      b.classList.toggle('active', e === activeEpoch);
      if (e === activeEpoch) b.setAttribute('aria-current', 'step');
      else b.removeAttribute('aria-current');
    }
  }

  function updateTransport() {
    var done = state.eventIndex >= state.events.length;
    var playIcon = $('playIcon');
    var playLabel = $('playLabel');

    if (state.playing) {
      playIcon.textContent = '❚❚';
      playLabel.textContent = 'Пауза';
    } else if (done) {
      playIcon.textContent = '↺';
      playLabel.textContent = 'Заново';
    } else if (state.activeEvent) {
      playIcon.textContent = '▶';
      playLabel.textContent = 'Продолжить';
    } else {
      playIcon.textContent = '▶';
      playLabel.textContent = 'Запустить';
    }

    $('stepBtn').disabled = done;
    $('resetBtn').disabled = !state.activeEvent && !state.playing && state.eventIndex === 0;

    // активная скорость
    var speedBtns = $('speedGroup').querySelectorAll('.speed-btn');
    for (var i = 0; i < speedBtns.length; i++) {
      var b = speedBtns[i];
      b.classList.toggle('active', Number(b.dataset.speed) === state.speed);
    }
  }

  function updateUI(force) {
    if (!state.trace) return;
    var done = state.eventIndex >= state.events.length;
    var visualStage = done ? 'done' : (state.activeEvent ? state.activeEvent.type : 'idle');
    var plate = $('workplate');
    var viewport = $('viewport');
    if (plate) plate.dataset.stage = visualStage;
    if (viewport) viewport.dataset.stage = visualStage;

    updateHud();
    updateEpochDots();
    updateTransport();
    updateProgressBar();

    // Текстовые панели перерисовываем не чаще раза в PANEL_INTERVAL,
    // чтобы анимация событий не превращалась в «слайд-шоу» из innerHTML.
    var now = (typeof performance !== 'undefined' ? performance.now() : Date.now());
    if (!force && now < panelsDueAt) return;
    panelsDueAt = now + PANEL_INTERVAL;

    if (done && scene) {
      scene.setHighlights({ active: null, neighbors: [], stage: 'done' });
    }
    updateProcessPanel();
    renderCellInspector();
  }

  // ----------------------------------------------------------------------
  // Главный цикл воспроизведения
  // ----------------------------------------------------------------------

  function tick() {
    requestAnimationFrame(tick);
    if (!state.playing || !state.activeEvent) return;

    // Таймлайн считается по реальному времени (performance.now), а не по
    // сумме кадров: при просадке FPS события не растягиваются в «слайд-шоу»,
    // а догоняют расписание за один кадр.
    var now = performance.now();
    if (!state.eventClock) state.eventClock = now;
    var elapsed = Math.max(0, (now - state.eventClock) / 1000);
    var processed = false;

    while (state.playing && state.activeEvent) {
      var dur = durationFor(state.activeEvent) / state.speed;
      if (elapsed < dur) {
        state.eventElapsed = elapsed;
        break;
      }
      elapsed -= dur;
      if (state.eventIndex >= state.events.length) {
        state.playing = false;
        state.eventElapsed = 0;
        state.eventClock = 0;
        processed = true;
        break;
      }
      processed = true;
      advanceEvent(true); // молча: UI обновим один раз после цикла
      if (state.eventIndex >= state.events.length) {
        state.playing = false;
        state.eventElapsed = 0;
        state.eventClock = 0;
        break;
      }
      // Переносим «перелёт» времени на следующий эпизод, чтобы при низком
      // FPS таймлайн не отставал от реального времени.
      state.eventClock = now - elapsed * 1000;
      state.eventElapsed = elapsed;
    }

    if (processed) updateUI(true);
    else updateProgressBar();
  }

  // ----------------------------------------------------------------------
  // Шифрование / расшифрование (сервер или JS-fallback)
  // ----------------------------------------------------------------------

  async function detectApi() {
    if (location.protocol !== 'http:' && location.protocol !== 'https:') {
      state.useApi = false;
      return;
    }
    // GitHub Pages — статический хостинг, API там нет: сразу JS-режим.
    if (/(^|\.)github\.io$/i.test(location.hostname)) {
      state.useApi = false;
      return;
    }
    try {
      var resp = await fetch('api/health', { cache: 'no-store' });
      if (!resp.ok) return;
      var data = await resp.json();
      state.useApi = !!(data && data.ok && data.protocol === 'CEP-2');
    } catch (e) {
      state.useApi = false;
    }
  }

  async function serverRequest(path, payload) {
    var resp;
    try {
      resp = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    } catch (e) {
      return { unavailable: true };
    }
    if (resp.status === 404 || resp.status === 405) return { unavailable: true };
    var data = {};
    try { data = await resp.json(); } catch (e) { /* ignore */ }
    if (!resp.ok) throw new Error(data.error || ('Ошибка сервера: HTTP ' + resp.status));
    return { data: data };
  }

  async function encryptSmart(text, password) {
    if (state.useApi) {
      var res = await serverRequest('api/encrypt', { text: text, password: password });
      if (!res.unavailable) {
        return { token: res.data.token, encKeyHex: res.data.encKey, nonceHex: res.data.nonce };
      }
      state.useApi = false;
    }
    var env = C.encodeEnvelope(C.utf8Encode(text), password);
    return {
      token: env.token,
      encKeyHex: C.bytesToHex(env.encKey),
      nonceHex: C.bytesToHex(env.nonce)
    };
  }

  async function decryptSmart(token, password) {
    if (state.useApi) {
      var res = await serverRequest('api/decrypt', { token: token, password: password });
      if (!res.unavailable) {
        return { text: res.data.text, encKeyHex: res.data.encKey, nonceHex: res.data.nonce };
      }
      state.useApi = false;
    }
    var dec = C.decryptText(token, password);
    return {
      text: dec.text,
      encKeyHex: C.bytesToHex(dec.encKey),
      nonceHex: C.bytesToHex(dec.nonce)
    };
  }

  async function doEncrypt() {
    if (state.busy) return;
    var text = $('plainText').value;
    var password = $('password').value;
    if (!text.length) { setStatus('Введите текст для шифрования', 'err'); return; }
    if (!password.length) { setStatus('Введите пароль', 'err'); return; }

    setBusy(true);
    setStatus('scrypt: растягиваю пароль' + (state.useApi ? '…' : ' (JS, пара секунд)…'), 'busy');
    await nextFrame();

    try {
      var res = await encryptSmart(text, password);
      $('tokenField').value = res.token;
      visualizeCtrBlock(C.hexToBytes(res.encKeyHex), C.hexToBytes(res.nonceHex));
      setStatus('Готово: ' + res.token.length + ' символов · HMAC-SHA256', 'ok');
    } catch (e) {
      setStatus('Ошибка: ' + e.message, 'err');
    } finally {
      setBusy(false);
    }
  }

  async function doDecrypt() {
    if (state.busy) return;
    var token = $('tokenField').value.trim();
    var password = $('password').value;
    if (!token) { setStatus('Вставьте токен CEP2:… в поле выше', 'err'); return; }
    if (!password.length) { setStatus('Введите пароль', 'err'); return; }

    setBusy(true);
    setStatus('scrypt + проверка HMAC' + (state.useApi ? '…' : ' (JS, пара секунд)…'), 'busy');
    await nextFrame();

    try {
      var res = await decryptSmart(token, password);
      $('plainText').value = res.text;
      visualizeCtrBlock(C.hexToBytes(res.encKeyHex), C.hexToBytes(res.nonceHex));
      setStatus('Расшифровано · HMAC проверен · UTF-8 корректен', 'ok');
    } catch (e) {
      setStatus('Ошибка: ' + e.message, 'err');
    } finally {
      setBusy(false);
    }
  }

  async function copyToken() {
    var token = $('tokenField').value.trim();
    if (!token) { setStatus('Токен пуст — сначала зашифруйте текст', 'err'); return; }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(token);
      } else {
        throw new Error('clipboard unavailable');
      }
      setStatus('Токен скопирован в буфер обмена', 'ok');
    } catch (e) {
      // fallback для file:// или старых браузеров
      try {
        var field = $('tokenField');
        field.focus();
        field.select();
        var ok = document.execCommand('copy');
        if (!ok) throw new Error('copy failed');
        setStatus('Токен скопирован (fallback)', 'ok');
      } catch (e2) {
        setStatus('Не удалось скопировать — выделите токен вручную', 'err');
      }
    }
  }

  // ----------------------------------------------------------------------
  // События интерфейса
  // ----------------------------------------------------------------------

  function buildEpochDots() {
    var wrap = $('epochDots');
    wrap.innerHTML = '';
    for (var e = 0; e < C.EPOCHS; e++) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'epoch-dot';
      b.dataset.epoch = String(e);
      b.textContent = String(e + 1);
      b.title = 'Перейти к началу эпохи ' + (e + 1);
      wrap.appendChild(b);
    }
  }

  function bindEvents() {
    $('encryptBtn').addEventListener('click', doEncrypt);
    $('decryptBtn').addEventListener('click', doDecrypt);
    $('copyTokenBtn').addEventListener('click', copyToken);

    $('togglePw').addEventListener('click', function () {
      var pw = $('password');
      var show = pw.type === 'password';
      pw.type = show ? 'text' : 'password';
      $('togglePw').classList.toggle('active', show);
      $('togglePw').setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
    });

    $('applySeedBtn').addEventListener('click', loadManualTrace);
    $('randomSeedBtn').addEventListener('click', function () {
      loadRandomTrace();
      setStatus('Случайная затравка из CSPRNG загружена', 'ok');
    });
    $('specSeedBtn').addEventListener('click', function () {
      loadSpecTrace(true);
      setStatus('Вектор из SPEC2.md загружен: ключ 00…1f, блок 00…12', 'ok');
    });

    $('playBtn').addEventListener('click', togglePlay);
    $('stepBtn').addEventListener('click', stepForward);
    $('resetBtn').addEventListener('click', resetPlayback);

    $('speedGroup').addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('.speed-btn') : null;
      if (!btn) return;
      var sp = Number(btn.dataset.speed);
      if (sp > 0) {
        state.speed = sp;
        updateTransport();
        updateProgressBar();
      }
    });

    $('epochDots').addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('.epoch-dot') : null;
      if (!btn) return;
      jumpToEpoch(Number(btn.dataset.epoch));
    });

    $('cellNeighbors').addEventListener('click', function (e) {
      var btn = e.target.closest ? e.target.closest('.neighbor-chip[data-cell]') : null;
      if (!btn) return;
      selectCell(Number(btn.dataset.cell));
    });

    $('labelsBtn').addEventListener('click', function () {
      var on = !$('labelsBtn').classList.contains('active');
      $('labelsBtn').classList.toggle('active', on);
      if (scene) scene.setLabelsVisible(on);
    });

    $('autoRotateBtn').addEventListener('click', function () {
      var on = !$('autoRotateBtn').classList.contains('active');
      $('autoRotateBtn').classList.toggle('active', on);
      if (scene) scene.setAutoRotate(on);
    });

    $('resetCameraBtn').addEventListener('click', function () {
      if (scene) scene.resetCamera();
    });

    // Ctrl+Enter в поле текста — зашифровать
    $('plainText').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        doEncrypt();
      }
    });
  }

  function init() {
    buildEpochDots();
    bindEvents();
    initScene();
    loadSpecTrace(true);
    setStatus('Готово к работе', '');
    detectApi();
    requestAnimationFrame(tick);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
}());
