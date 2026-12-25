/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Pashamin
 *
 * CEP-2 — 3D-визуализация гексагонального кристалла (Three.js r128).
 *
 * Оптимизация: все 19 столбиков рисуются одним InstancedMesh (1 draw call),
 * без прозрачности/clearcoat/спрайтов и пост-эффектов; метки ячеек — DOM-теги;
 * WebGL перерисовывается только когда что-то изменилось (или включён автоповорот).
 */
(function (global) {
  'use strict';

  var N = 19;
  var TWO_PI = Math.PI * 2;
  var SQRT3 = Math.sqrt(3);

  var BASE_Y = 0.02;
  var MIN_H = 0.18;
  var HEIGHT_RANGE = 3.05;

  // Минеральная шкала значения байта: бирюза → флюорит → аметист → пирит.
  var MINERAL_STOPS = [
    { t: 0.00, c: [0x2e, 0x7d, 0x78] },
    { t: 0.34, c: [0x35, 0x67, 0x96] },
    { t: 0.67, c: [0x6a, 0x4c, 0x9c] },
    { t: 1.00, c: [0xc2, 0x8a, 0x2e] }
  ];

  var STAGE_RGB = {
    idle: [0x59, 0x64, 0x5f],
    growth: [0x0f, 0x76, 0x6e],
    symmetry: [0x6d, 0x4f, 0xa3],
    impurity: [0x9a, 0x62, 0x1c],
    done: [0x2f, 0x6b, 0x45]
  };
  var STAGE_HEX = {
    idle: 0x59645f,
    growth: 0x0f766e,
    symmetry: 0x6d4fa3,
    impurity: 0x9a621c,
    done: 0x2f6b45
  };

  var INK = 0x17201d;

  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function easeOutCubic(t) { return 1 - Math.pow(1 - t, 3); }

  function axialToXZ(q, r) {
    return { x: 1.5 * q, z: SQRT3 * (r + q / 2) };
  }

  function mineralRGB(value, out) {
    var t = clamp(value / 255, 0, 1);
    for (var i = 1; i < MINERAL_STOPS.length; i++) {
      var a = MINERAL_STOPS[i - 1], b = MINERAL_STOPS[i];
      if (t <= b.t || i === MINERAL_STOPS.length - 1) {
        var k = (t - a.t) / (b.t - a.t);
        k = clamp(k, 0, 1);
        out[0] = a.c[0] + (b.c[0] - a.c[0]) * k;
        out[1] = a.c[1] + (b.c[1] - a.c[1]) * k;
        out[2] = a.c[2] + (b.c[2] - a.c[2]) * k;
        return out;
      }
    }
    return out;
  }

  function makeHexPoints(radius) {
    var pts = [];
    for (var i = 0; i < 6; i++) {
      var a = i * Math.PI / 3;
      pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
    }
    return pts;
  }

  function CrystalScene(canvas, callbacks) {
    this.canvas = canvas;
    this.callbacks = callbacks || {};
    this.coords = (global.CEP2 && global.CEP2.COORDS) || [];
    this.nbrs = (global.CEP2 && global.CEP2.NBRS) || [];

    this.targets = new Float32Array(N);
    this.display = new Float32Array(N);
    this.labelEls = [];

    this.selected = 0;
    this.hovered = null;
    this.active = null;
    this.neighbors = [];
    this.stage = 'idle';

    this.stagePulse = null;
    this.pulseP = 0;

    this.stateDirty = true;
    this.dirty = true;
    this.labelsVisible = true;

    this.tmpColor = new THREE.Color();
    this.tmpColor2 = new THREE.Color();
    this.tmpColor3 = new THREE.Color();
    this.tmpVec = new THREE.Vector3();
    this.tmpRGB = [0, 0, 0];
    this.tmpRGB2 = [0, 0, 0];
    this.dummy = new THREE.Object3D();

    this.raycaster = new THREE.Raycaster();
    this.pointer = new THREE.Vector2();
    this.pointerDown = null;

    this.clock = new THREE.Clock();
    this._raf = this._raf.bind(this);

    this._initRenderer();
    this._initScene();
    this._initCrystal();
    this._initGround();
    this._initRings();
    this._initLinks();
    this._initLabels();
    this._initEvents();
    this._initResize();
    this._updateState();
    requestAnimationFrame(this._raf);
  }

  // ----------------------------------------------------------------------
  // Инициализация
  // ----------------------------------------------------------------------

  CrystalScene.prototype._initRenderer = function () {
    this.renderer = new THREE.WebGLRenderer({
      canvas: this.canvas,
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance'
    });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    this.renderer.setClearColor(0x000000, 0);
    var dom = this.renderer.domElement;
    dom.style.cursor = 'grab';
  };

  CrystalScene.prototype._initScene = function () {
    this.scene = new THREE.Scene();

    var rect = this.canvas.parentElement.getBoundingClientRect();
    this.camera = new THREE.PerspectiveCamera(
      34,
      Math.max(1, rect.width) / Math.max(1, rect.height),
      0.1,
      70
    );
    this.camera.position.set(8.4, 9.4, 11.6);

    this.controls = new THREE.OrbitControls(this.camera, this.renderer.domElement);
    this.controls.target.set(0, 1.25, 0);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.085;
    this.controls.enablePan = false;
    this.controls.minDistance = 6;
    this.controls.maxDistance = 22;
    this.controls.minPolarAngle = 0.22;
    this.controls.maxPolarAngle = Math.PI * 0.485;
    this.controls.rotateSpeed = 0.75;
    this.controls.zoomSpeed = 0.8;
    this.controls.autoRotate = true;
    this.controls.autoRotateSpeed = 0.38;
    this.controls.update();

    var self = this;
    this.controls.addEventListener('change', function () { self.dirty = true; });

    // Свет: без теней и без физически корректных материалов — дёшево и контрастно.
    this.scene.add(new THREE.AmbientLight(0xfff9ef, 0.62));

    var key = new THREE.DirectionalLight(0xfff4e0, 0.78);
    key.position.set(6, 13, 8);
    this.scene.add(key);

    var fill = new THREE.DirectionalLight(0xdfeeff, 0.34);
    fill.position.set(-8, 5, -7);
    this.scene.add(fill);

    this.scene.add(new THREE.HemisphereLight(0xffffff, 0x8a7d68, 0.28));
  };

  CrystalScene.prototype._initCrystal = function () {
    // Одна геометрия и один InstancedMesh: все 19 столбиков = 1 draw call.
    // rotateY(PI/2) ориентирует вершины шестиугольника по осям ячеек (к +x).
    var geo = new THREE.CylinderGeometry(0.80, 0.80, 1, 6, 1, false);
    geo.rotateY(Math.PI / 2);
    geo.translate(0, 0.5, 0); // низ на y=0, верх на y=1 — масштабируем по height

    var mat = new THREE.MeshPhongMaterial({
      color: 0xffffff,
      specular: 0x3a3020,
      shininess: 46,
      flatShading: true
    });

    this.mesh = new THREE.InstancedMesh(geo, mat, N);
    this.mesh.frustumCulled = false;
    this.mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);

    var white = new THREE.Color(1, 1, 1);
    for (var i = 0; i < N; i++) this.mesh.setColorAt(i, white);
    if (this.mesh.instanceColor) {
      this.mesh.instanceColor.setUsage(THREE.DynamicDrawUsage);
      this.mesh.instanceColor.needsUpdate = true;
    }
    this.scene.add(this.mesh);

    // Предрасчёт XZ-позиций.
    this.cellX = new Float32Array(N);
    this.cellZ = new Float32Array(N);
    for (i = 0; i < N; i++) {
      var c = this.coords[i] || [0, 0];
      var p = axialToXZ(c[0], c[1]);
      this.cellX[i] = p.x;
      this.cellZ[i] = p.z;
    }
    this.mesh.geometry.computeBoundingSphere();
  };

  CrystalScene.prototype._initGround = function () {
    // Тонкая чертёжная сетка на полу.
    var grid = new THREE.GridHelper(12, 12, INK, INK);
    grid.position.y = 0;
    grid.material.transparent = true;
    grid.material.opacity = 0.1;
    grid.material.depthWrite = false;
    grid.renderOrder = 0;
    this.scene.add(grid);

    // Внешний шестиугольный контур.
    var ringPts = makeHexPoints(4.95);
    var ringGeo = new THREE.BufferGeometry().setFromPoints(ringPts);
    this.outerRing = new THREE.LineLoop(ringGeo, new THREE.LineBasicMaterial({
      color: INK,
      transparent: true,
      opacity: 0.42
    }));
    this.outerRing.position.y = 0.006;
    this.scene.add(this.outerRing);

    // Второй контур — для пульса стадии.
    this.pulseRing = new THREE.LineLoop(ringGeo.clone(), new THREE.LineBasicMaterial({
      color: STAGE_HEX.symmetry,
      transparent: true,
      opacity: 0
    }));
    this.pulseRing.position.y = 0.012;
    this.pulseRing.visible = false;
    this.scene.add(this.pulseRing);
  };

  CrystalScene.prototype._initRings = function () {
    // Плоские шестиугольные кольца на торце ячейки.
    function hexRing(inner, outer) {
      var geo = new THREE.RingGeometry(inner, outer, 6, 1);
      geo.rotateX(-Math.PI / 2);
      return geo;
    }

    this.selectedRing = new THREE.Mesh(
      hexRing(0.86, 0.94),
      new THREE.MeshBasicMaterial({ color: INK, side: THREE.DoubleSide })
    );
    this.selectedRing.visible = false;
    this.selectedRing.renderOrder = 2;
    this.scene.add(this.selectedRing);

    this.activeRing = new THREE.Mesh(
      hexRing(0.95, 1.035),
      new THREE.MeshBasicMaterial({ color: STAGE_HEX.growth, side: THREE.DoubleSide })
    );
    this.activeRing.visible = false;
    this.activeRing.renderOrder = 3;
    this.scene.add(this.activeRing);
  };

  CrystalScene.prototype._initLinks = function () {
    this.linkPositions = new Float32Array(6 * 2 * 3);
    this.linkGeo = new THREE.BufferGeometry();
    this.linkGeo.setAttribute('position', new THREE.BufferAttribute(this.linkPositions, 3));
    this.linkGeo.setDrawRange(0, 0);
    this.linkLines = new THREE.LineSegments(
      this.linkGeo,
      new THREE.LineBasicMaterial({
        color: STAGE_HEX.growth,
        transparent: true,
        opacity: 0.6,
        depthWrite: false
      })
    );
    this.linkLines.frustumCulled = false;
    this.linkLines.visible = false;
    this.linkLines.renderOrder = 4;
    this.scene.add(this.linkLines);
  };

  CrystalScene.prototype._initLabels = function () {
    this.labelsLayer = this.callbacks.labelsLayer || null;
    if (!this.labelsLayer) return;
    this.labelsLayer.innerHTML = '';
    for (var i = 0; i < N; i++) {
      var el = document.createElement('div');
      el.className = 'cell-tag';
      el.textContent = String(i);
      this.labelsLayer.appendChild(el);
      this.labelEls.push(el);
    }
  };

  // ----------------------------------------------------------------------
  // Геометрия и отрисовка состояния
  // ----------------------------------------------------------------------

  CrystalScene.prototype._height = function (i) {
    return MIN_H + (clamp(this.display[i], 0, 255) / 255) * HEIGHT_RANGE;
  };

  CrystalScene.prototype._updateState = function () {
    var stage = this.stage;
    var active = this.active;
    var pulse = this.stagePulse ? Math.sin(this.pulseP * Math.PI) : 0;
    var pulse = this.stagePulse ? Math.sin(this.pulseP * Math.PI) : 0;
    var white = this.tmpColor3.setRGB(1, 1, 1);
    var blendTarget = null;

    // Лёгкий аметистовый отлив всей решётки — только в момент симметрии.
    // Примеси не перекрашивают кристалл: их отмечает кольцо и активная ячейка.
    if (pulse > 0 && this.stagePulse.type === 'symmetry') {
      blendTarget = this.tmpColor2.setRGB(
        STAGE_RGB.symmetry[0] / 255,
        STAGE_RGB.symmetry[1] / 255,
        STAGE_RGB.symmetry[2] / 255
      );
    }

    for (var i = 0; i < N; i++) {
      var h = this._height(i);

      this.dummy.position.set(this.cellX[i], BASE_Y, this.cellZ[i]);
      this.dummy.scale.set(1, h, 1);
      this.dummy.rotation.set(0, 0, 0);
      this.dummy.updateMatrix();
      this.mesh.setMatrixAt(i, this.dummy.matrix);

      // Цвет: минеральная шкала значения + подсветка стадии/ячейки.
      mineralRGB(this.display[i], this.tmpRGB);
      var r = this.tmpRGB[0] / 255;
      var g = this.tmpRGB[1] / 255;
      var b = this.tmpRGB[2] / 255;

      if (blendTarget) {
        // При симметрии — мягкий аметистовый отлив.
        var amount = 0.34 * pulse;
        r += (blendTarget.r - r) * amount;
        g += (blendTarget.g - g) * amount;
        b += (blendTarget.b - b) * amount;
      }
      if (active === i) {
        r += (1.0 - r) * 0.2;
        g += (0.98 - g) * 0.2;
        b += (0.92 - b) * 0.2;
      } else if (this.hovered === i) {
        r += (white.r - r) * 0.14;
        g += (white.g - g) * 0.14;
        b += (white.b - b) * 0.14;
      }

      this.tmpColor.setRGB(r, g, b);
      this.mesh.setColorAt(i, this.tmpColor);
    }
    this.mesh.instanceMatrix.needsUpdate = true;
    if (this.mesh.instanceColor) this.mesh.instanceColor.needsUpdate = true;

    // Кольцо выбранной ячейки.
    if (this.selected !== null && this.selected >= 0 && this.selected < N) {
      var sh = this._height(this.selected);
      this.selectedRing.visible = true;
      this.selectedRing.position.set(
        this.cellX[this.selected],
        BASE_Y + sh + 0.018,
        this.cellZ[this.selected]
      );
    } else {
      this.selectedRing.visible = false;
    }

    // Кольцо активной (растущей) ячейки.
    if (active !== null && active >= 0 && active < N) {
      var ah = this._height(active);
      this.activeRing.visible = true;
      this.activeRing.position.set(this.cellX[active], BASE_Y + ah + 0.024, this.cellZ[active]);
      this.activeRing.material.color.setHex(STAGE_HEX[stage] || STAGE_HEX.growth);
    } else {
      this.activeRing.visible = false;
    }

    // Связи активной ячейки с соседями (только для роста).
    var linkCount = 0;
    this.linkLines.visible = false;
    if (active !== null && active >= 0 && active < N && this.neighbors.length) {
      var ax = this.cellX[active], az = this.cellZ[active];
      var ay = BASE_Y + this._height(active) + 0.03;
      var nb = this.nbrs[active] || [];
      for (var k = 0; k < 6; k++) {
        var j = nb[k];
        if (j < 0 || this.neighbors.indexOf(j) === -1) continue;
        var o = linkCount * 6;
        this.linkPositions[o] = ax;
        this.linkPositions[o + 1] = ay;
        this.linkPositions[o + 2] = az;
        this.linkPositions[o + 3] = this.cellX[j];
        this.linkPositions[o + 4] = BASE_Y + this._height(j) + 0.035;
        this.linkPositions[o + 5] = this.cellZ[j];
        linkCount++;
      }
      if (linkCount > 0) {
        this.linkGeo.setDrawRange(0, linkCount * 2);
        this.linkGeo.attributes.position.needsUpdate = true;
        this.linkLines.visible = true;
        this.linkLines.material.color.setHex(STAGE_HEX[stage] || STAGE_HEX.growth);
      }
    }

    // Классы DOM-меток.
    for (i = 0; i < this.labelEls.length; i++) {
      var el = this.labelEls[i];
      var cls = 'cell-tag';
      if (active === i) cls += ' active';
      if (this.selected === i) cls += ' selected';
      if (this.hovered === i) cls += ' hovered';
      if (el.className !== cls) el.className = cls;
    }
  };

  CrystalScene.prototype._updateLabelPositions = function () {
    if (!this.labelsLayer || !this.labelEls.length) return;
    var parent = this.labelsLayer;
    var w = parent.clientWidth;
    var hgt = parent.clientHeight;
    if (w === 0 || hgt === 0) return;

    for (var i = 0; i < N; i++) {
      var el = this.labelEls[i];
      var y = BASE_Y + this._height(i) + 0.38;
      this.tmpVec.set(this.cellX[i], y, this.cellZ[i]).project(this.camera);
      if (this.tmpVec.z > 1 || this.tmpVec.z < -1) {
        el.style.display = 'none';
        continue;
      }
      el.style.display = '';
      var x = (this.tmpVec.x * 0.5 + 0.5) * w;
      var py = (-this.tmpVec.y * 0.5 + 0.5) * hgt;
      el.style.transform = 'translate(-50%, -50%) translate(' + x.toFixed(1) + 'px,' + py.toFixed(1) + 'px)';
    }
  };

  CrystalScene.prototype._tween = function (dt) {
    var alpha = 1 - Math.exp(-dt / 0.05);
    var moved = false;
    for (var i = 0; i < N; i++) {
      var cur = this.display[i];
      var tgt = this.targets[i];
      if (cur === tgt) continue;
      var nv = cur + (tgt - cur) * alpha;
      if (Math.abs(tgt - nv) < 0.05) nv = tgt;
      this.display[i] = nv;
      moved = true;
    }
    if (moved) {
      this.stateDirty = true;
      this.dirty = true;
    }
  };

  CrystalScene.prototype._updatePulse = function (dt) {
    if (!this.stagePulse) return;
    this.stagePulse.t += dt;
    var p = this.stagePulse.t / this.stagePulse.duration;
    if (p >= 1) {
      this.stagePulse = null;
      this.pulseP = 0;
      this.pulseRing.visible = false;
      this.stateDirty = true;
      this.dirty = true;
      return;
    }
    this.pulseP = p;
    this.stateDirty = true;
    this.dirty = true;

    var type = this.stagePulse.type;
    var color = type === 'symmetry' ? STAGE_HEX.symmetry : STAGE_HEX.impurity;
    var ring = this.pulseRing;
    ring.visible = true;
    ring.material.color.setHex(color);
    ring.material.opacity = (1 - p) * 0.7;
    var scale = 1 + 0.24 * easeOutCubic(p);
    ring.scale.set(scale, 1, scale);
    ring.rotation.y = type === 'symmetry' ? p * Math.PI / 3 : 0;
  };

  CrystalScene.prototype._raf = function () {
    requestAnimationFrame(this._raf);

    // При просадке FPS не зажимаем dt до 0.05: иначе подсветка и пульс
    // «зависают» и движение выглядит рывками. 0.25 с хватает, чтобы
    // анимация догоняла состояние за 1–2 кадра.
    var dt = Math.min(this.clock.getDelta(), 0.25);

    this.controls.update();
    if (this.controls.autoRotate) this.dirty = true;

    this._tween(dt);
    this._updatePulse(dt);

    if (this.stateDirty) {
      this._updateState();
      this.stateDirty = false;
    }

    if (this.dirty) {
      if (this.labelsVisible) this._updateLabelPositions();
      this.renderer.render(this.scene, this.camera);
      this.dirty = false;
    }
  };

  // ----------------------------------------------------------------------
  // Публичное API
  // ----------------------------------------------------------------------

  CrystalScene.prototype.setValues = function (values, snap) {
    var changed = false;
    for (var i = 0; i < N; i++) {
      var v = clamp(Number(values[i]) || 0, 0, 255);
      if (this.targets[i] !== v) {
        this.targets[i] = v;
        changed = true;
      }
      if (snap) this.display[i] = v;
      else if (this.display[i] === undefined) this.display[i] = v;
    }
    if (changed || snap) {
      this.stateDirty = true;
      this.dirty = true;
    }
  };

  CrystalScene.prototype.setSelection = function (index) {
    if (this.selected === index) return;
    this.selected = index;
    this.stateDirty = true;
    this.dirty = true;
  };

  CrystalScene.prototype.setHighlights = function (h) {
    h = h || {};
    var stage = h.stage || 'idle';
    if (stage !== this.stage && this.stagePulse) {
      this.stagePulse = null;
      this.pulseP = 0;
      this.pulseRing.visible = false;
    }
    this.active = (h.active === undefined) ? null : h.active;
    this.neighbors = (h.neighbors || []).slice();
    this.stage = stage;
    this.stateDirty = true;
    this.dirty = true;
  };

  CrystalScene.prototype.pulseSymmetry = function () {
    this.stagePulse = { type: 'symmetry', t: 0, duration: 0.55 };
    this.pulseP = 0;
    this.stateDirty = true;
    this.dirty = true;
  };

  CrystalScene.prototype.pulseImpurity = function () {
    this.stagePulse = { type: 'impurity', t: 0, duration: 0.45 };
    this.pulseP = 0;
    this.stateDirty = true;
    this.dirty = true;
  };

  CrystalScene.prototype.setAutoRotate = function (enabled) {
    this.controls.autoRotate = !!enabled;
    this.dirty = true;
  };

  CrystalScene.prototype.setLabelsVisible = function (visible) {
    this.labelsVisible = !!visible;
    if (this.labelsLayer) {
      this.labelsLayer.classList.toggle('labels-hidden', !this.labelsVisible);
    }
    this.dirty = true;
  };

  CrystalScene.prototype.resetCamera = function () {
    this.camera.position.set(8.4, 9.4, 11.6);
    this.controls.target.set(0, 1.25, 0);
    this.controls.update();
    this.dirty = true;
  };

  // ----------------------------------------------------------------------
  // Ввод
  // ----------------------------------------------------------------------

  CrystalScene.prototype._pick = function (clientX, clientY) {
    var rect = this.renderer.domElement.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return null;
    this.pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
    this.pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
    this.raycaster.setFromCamera(this.pointer, this.camera);
    var hits = this.raycaster.intersectObject(this.mesh, false);
    if (!hits.length) return null;
    var id = hits[0].instanceId;
    return (id === undefined || id === null) ? null : id;
  };

  CrystalScene.prototype._initEvents = function () {
    var self = this;
    var dom = this.renderer.domElement;

    dom.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      self.pointerDown = { x: e.clientX, y: e.clientY };
    });

    dom.addEventListener('pointerup', function (e) {
      if (!self.pointerDown) return;
      var dx = e.clientX - self.pointerDown.x;
      var dy = e.clientY - self.pointerDown.y;
      self.pointerDown = null;
      if (dx * dx + dy * dy <= 36 && (e.pointerType !== 'mouse' || e.button === 0)) {
        var idx = self._pick(e.clientX, e.clientY);
        if (idx !== null) {
          self.selected = idx;
          self.stateDirty = true;
          self.dirty = true;
          if (self.callbacks.onSelect) self.callbacks.onSelect(idx);
        }
      }
    });

    dom.addEventListener('pointermove', function (e) {
      if (e.buttons !== 0) {
        if (self.hovered !== null) {
          self.hovered = null;
          self.stateDirty = true;
          self.dirty = true;
          if (self.callbacks.onHover) self.callbacks.onHover(null, e.clientX, e.clientY);
        }
        return;
      }
      // На тач-устройствах hover не нужен.
      if (e.pointerType === 'touch') return;

      var idx = self._pick(e.clientX, e.clientY);
      if (idx !== self.hovered) {
        self.hovered = idx;
        self.stateDirty = true;
        self.dirty = true;
      }
      dom.style.cursor = idx !== null ? 'pointer' : 'grab';
      if (self.callbacks.onHover) self.callbacks.onHover(idx, e.clientX, e.clientY);
    });

    dom.addEventListener('pointerleave', function (e) {
      if (self.hovered !== null) {
        self.hovered = null;
        self.stateDirty = true;
        self.dirty = true;
      }
      dom.style.cursor = 'grab';
      if (self.callbacks.onHover) self.callbacks.onHover(null, e.clientX, e.clientY);
    });

    dom.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  };

  // ----------------------------------------------------------------------
  // Размер
  // ----------------------------------------------------------------------

  CrystalScene.prototype._initResize = function () {
    var self = this;
    function resize() {
      var parent = self.renderer.domElement.parentElement;
      var w = parent.clientWidth;
      var h = parent.clientHeight;
      if (w === 0 || h === 0) return;
      self.renderer.setSize(w, h, false);
      self.camera.aspect = w / h;
      self.camera.updateProjectionMatrix();
      self.dirty = true;
    }
    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(resize).observe(this.renderer.domElement.parentElement);
    }
    window.addEventListener('resize', resize);
    resize();
  };

  // ----------------------------------------------------------------------
  // Экспорт (для отладки/тестов)
  // ----------------------------------------------------------------------

  global.CrystalScene = CrystalScene;
  global.CrystalScene.mineralHex = function (value) {
    var rgb = mineralRGB(value, [0, 0, 0]);
    return '#' + rgb.map(function (c) {
      return Math.round(c).toString(16).padStart(2, '0');
    }).join('');
  };
}(window));
