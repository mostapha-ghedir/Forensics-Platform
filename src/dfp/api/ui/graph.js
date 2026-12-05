'use strict';
/* DFP graph engine — dependency-free, canvas based, CSP-safe.
 * Modes: '3d' (force-directed, perspective, orbit camera), '2d' (flattened force layout),
 * 'tree' (layered process tree).
 * Nodes: process (circle), endpoint (diamond), file (rounded square).
 * Edges: parent_of, connected_to, handle_to, executed_from, read, wrote.
 * All text is rendered via Canvas fillText: evidence text never enters the DOM here. */
(function () {
  const TAU = Math.PI * 2;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const EDGE_KINDS = ['parent_of', 'connected_to', 'handle_to', 'executed_from', 'read', 'wrote'];
  const REST = { parent_of: 64, connected_to: 98, handle_to: 120, executed_from: 90, read: 105, wrote: 105 };
  const K_SPRING = { parent_of: 0.05, connected_to: 0.02, handle_to: 0.008, executed_from: 0.025, read: 0.015, wrote: 0.015 };
  const FILE_EDGES = new Set(['executed_from', 'read', 'wrote']);

  class GraphView {
    constructor(canvas, opts = {}) {
      this.cv = canvas;
      this.ctx = canvas.getContext('2d');
      this.opts = Object.assign({ interactive: true, autoRotate: true, labels: true, shift: 0 }, opts);
      this.dpr = Math.min(window.devicePixelRatio || 1, 2);
      this.reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      this.W = 0; this.H = 0;
      this.mode = 'tree';
      this.nodes = []; this.edges = []; this.byId = new Map();
      this.vn = []; this.ve = [];
      this.flags = new Map();
      this.hiddenKinds = new Set();
      this.focusThreats = false;
      this.showLabels = !!this.opts.labels;
      this.query = ''; this.queryActive = false;
      this.hover = null; this.selected = null; this.selSet = null; this.focusSet = null;
      this.alpha = 1;
      this.autoRotate = this.opts.autoRotate && !this.reduce;
      this.cam = { yaw: 0.5, pitch: 0.32, zoom: 1, panX: 0, panY: 0 };
      this.tgt = { yaw: 0.5, pitch: 0.32, zoom: 1, panX: 0, panY: 0 };
      this.pointers = new Map();
      this.drag = null;
      this.raf = 0; this.running = false;
      this.onSelect = null; this.onHover = null; this.onChange = null;
      this.sprites = new Map();
      this.refreshTheme();
      this._loop = this._loop.bind(this);
      if (this.opts.interactive) this._bind();
      this._ro = new ResizeObserver(() => this.resize());
      this._ro.observe(this.cv);
      this.resize();
    }

    /* ───────── theme ───────── */
    refreshTheme() {
      this.col = {
        proc: cssVar('--c-proc'),
        end: cssVar('--c-end'),
        file: cssVar('--c-file') || cssVar('--accent'),
        root: cssVar('--c-root'),
        parent: cssVar('--c-e-parent'),
        conn: cssVar('--c-e-conn'),
        handle: cssVar('--c-e-handle'),
        fileEdge: cssVar('--c-e-file') || cssVar('--c-file') || cssVar('--accent'),
        high: cssVar('--high'),
        medium: cssVar('--med'),
        low: cssVar('--low'),
        label: cssVar('--g-label'),
        bg: cssVar('--g-bg-b'),
        accent: cssVar('--accent'),
      };
      this.font = cssVar('--font') || 'sans-serif';
      this.sprites.clear();
    }

    resize() {
      const r = this.cv.getBoundingClientRect();
      if (!r.width || !r.height) return;
      this.W = r.width; this.H = r.height;
      this.cv.width = Math.round(r.width * this.dpr);
      this.cv.height = Math.round(r.height * this.dpr);
      if (this.nodes.length && !this._userMoved) this.fit(false);
    }

    /* ───────── data ───────── */
    setData(nodes, edges, flags) {
      this.flags = flags || new Map();
      this.byId = new Map();
      this.nodes = (nodes || []).map((n, i) => {
        let props = n.props;
        if (typeof props === 'string') { try { props = JSON.parse(props); } catch { props = {}; } }
        const o = {
          id: n.entity_id,
          kind: n.kind || 'process',
          label: String(n.label || n.entity_id || ''),
          props: props || {},
          x: 0, y: 0, z: 0, vx: 0, vy: 0, vz: 0,
          adj: [], deg: 0, parent: null, kids: [], depth: 0,
          tx: 0, ty: 0, vis: true, match: false, pinned: false, idx: i,
          sx: 0, sy: 0, sf: 1, sz: 0, sr: 5, r: 5, phase: Math.random() * TAU,
        };
        this.byId.set(o.id, o);
        return o;
      });
      const seen = new Set();
      this.edges = [];
      for (const e of edges || []) {
        const a = this.byId.get(e.src), b = this.byId.get(e.dst);
        if (!a || !b || a === b) continue;
        const key = e.kind + '|' + e.src + '|' + e.dst;
        if (seen.has(key)) continue;
        seen.add(key);
        const ed = { a, b, kind: e.kind, vis: true };
        this.edges.push(ed);
        a.adj.push(ed); b.adj.push(ed);
        a.deg++; b.deg++;
        if (e.kind === 'parent_of' && !b.parent) { b.parent = a; a.kids.push(b); }
      }
      this._initPositions();
      for (const n of this.nodes) {
        const sev = this.flags.get(n.id);
        n.sev = sev || null;
        const baseR = n.kind === 'endpoint' ? 4.6 : n.kind === 'file' ? 4.8 : 5.4;
        n.r = baseR + Math.min(6.5, Math.sqrt(n.deg) * 1.45) + (n.kind === 'process' && !n.parent ? 2 : 0) + (sev ? 1.6 : 0);
      }
      this._layoutTree();
      this.selected = null; this.selSet = null; this.focusSet = null; this.hover = null;
      this._userMoved = false;
      this.applyFilters();
      this.alpha = 1;
      const warm = this.nodes.length <= 450 ? 160 : 50;
      if (this.mode !== 'tree') for (let i = 0; i < warm; i++) this._tick(true);
      if (this.mode === 'tree') this._snapTree();
      this.fit(false);
      this.start();
    }

    _initPositions() {
      const n = this.nodes.length;
      const R = Math.sqrt(n) * 34 + 40;
      const roots = this.nodes.filter((x) => x.kind === 'process' && !x.parent);
      const place = (o, base, depth) => {
        o.depth = depth;
        for (const k of o.kids) {
          if (k.placed) continue;
          k.placed = true;
          k.x = base.x + (Math.random() - 0.5) * 70;
          k.y = base.y + (Math.random() - 0.5) * 70;
          k.z = base.z + (Math.random() - 0.5) * 70;
          place(k, k, depth + 1);
        }
      };
      for (const r of this.nodes) r.placed = false;
      for (const r of roots) {
        r.placed = true;
        const u = Math.random() * TAU, v = Math.acos(2 * Math.random() - 1), rr = R * Math.cbrt(Math.random());
        r.x = rr * Math.sin(v) * Math.cos(u); r.y = rr * Math.sin(v) * Math.sin(u); r.z = rr * Math.cos(v);
        place(r, r, 0);
      }
      for (const o of this.nodes) {
        if (o.placed) continue;
        const nb = o.adj[0] ? (o.adj[0].a === o ? o.adj[0].b : o.adj[0].a) : null;
        const b = nb || { x: 0, y: 0, z: 0 };
        o.x = b.x + (Math.random() - 0.5) * 90; o.y = b.y + (Math.random() - 0.5) * 90; o.z = b.z + (Math.random() - 0.5) * 90;
        o.placed = true;
      }
    }

    _layoutTree() {
      const colW = 195, rowH = 30;
      const procs = this.nodes.filter((n) => n.kind === 'process');
      const roots = procs.filter((n) => !n.parent);
      const done = new Set();
      let leaf = 0, maxDepth = 0;
      const walk = (n, d) => {
        done.add(n); n.depth = d; maxDepth = Math.max(maxDepth, d);
        const ks = n.kids.filter((k) => !done.has(k)).sort((a, b) => a.label.localeCompare(b.label));
        if (!ks.length) { n.ty = leaf++ * rowH; }
        else { for (const k of ks) walk(k, d + 1); n.ty = ks.reduce((s, k) => s + k.ty, 0) / ks.length; }
        n.tx = d * colW;
      };
      roots.sort((a, b) => a.label.localeCompare(b.label));
      for (const r of roots) walk(r, 0);
      for (const p of procs) if (!done.has(p)) walk(p, 0);

      const ownerY = (e) => {
        const ys = e.adj.map((x) => (x.a === e ? x.b : x.a).ty).filter((v) => Number.isFinite(v));
        return ys.length ? ys.reduce((s, v) => s + v, 0) / ys.length : 0;
      };

      const eps = this.nodes.filter((n) => n.kind === 'endpoint').sort((a, b) => ownerY(a) - ownerY(b));
      const files = this.nodes.filter((n) => n.kind === 'file').sort((a, b) => ownerY(a) - ownerY(b));
      const span = Math.max(leaf, eps.length, files.length) * rowH;

      eps.forEach((e, i) => {
        e.tx = (maxDepth + 1.55) * colW;
        e.ty = eps.length > 1 ? (i / (eps.length - 1)) * Math.max(span - rowH, 0) : 0;
      });
      const fileCol = eps.length ? maxDepth + 2.75 : maxDepth + 1.55;
      files.forEach((f, i) => {
        f.tx = fileCol * colW;
        f.ty = files.length > 1 ? (i / (files.length - 1)) * Math.max(span - rowH, 0) : 0;
      });

      const all = this.nodes;
      const cx = all.reduce((s, n) => s + n.tx, 0) / (all.length || 1);
      const cy = all.reduce((s, n) => s + n.ty, 0) / (all.length || 1);
      for (const n of all) { n.tx -= cx; n.ty -= cy; }
    }

    _snapTree() { for (const n of this.nodes) { n.x = n.tx; n.y = n.ty; n.z = 0; } }

    /* ───────── filters / selection ───────── */
    applyFilters() {
      const hk = this.hiddenKinds;
      const allFileEdgesHidden = hk.has('executed_from') && hk.has('read') && hk.has('wrote');
      let keep = null;
      if (this.focusThreats) {
        keep = new Set();
        for (const n of this.nodes) {
          if (!n.sev) continue;
          keep.add(n);
          for (let p = n.parent; p && !keep.has(p); p = p.parent) keep.add(p);
          for (const e of n.adj) keep.add(e.a === n ? e.b : e.a);
        }
      }
      for (const n of this.nodes) {
        const hideEp = n.kind === 'endpoint' && hk.has('connected_to');
        const hideFile = n.kind === 'file' && allFileEdgesHidden;
        n.vis = (!keep || keep.has(n)) && !hideEp && !hideFile;
      }
      for (const e of this.edges) e.vis = !hk.has(e.kind) && e.a.vis && e.b.vis;
      this.vn = this.nodes.filter((n) => n.vis);
      this.ve = this.edges.filter((e) => e.vis);
      if (this.selected && !this.selected.vis) this.select(null);
      this.alpha = Math.max(this.alpha, 0.5);
      this._emit();
    }

    setKindHidden(kind, hidden) {
      if (kind === 'file_ops') {
        for (const fk of FILE_EDGES) hidden ? this.hiddenKinds.add(fk) : this.hiddenKinds.delete(fk);
      } else {
        hidden ? this.hiddenKinds.add(kind) : this.hiddenKinds.delete(kind);
      }
      this.applyFilters();
    }

    setThreatFocus(on) { this.focusThreats = !!on; this.applyFilters(); this.fit(true); }
    setLabelsVisible(on) { this.showLabels = !!on; this._emit(); }

    setQuery(q) {
      this.query = (q || '').trim().toLowerCase();
      this.queryActive = !!this.query;
      let c = 0;
      for (const n of this.nodes) {
        n.match = this.queryActive && n.vis && ((n.label + ' ' + n.id + ' ' + (n.props.pid ?? '') + ' ' + (n.props.image_path || '')).toLowerCase().includes(this.query));
        if (n.match) c++;
      }
      return c;
    }
    firstMatch() { return this.vn.find((n) => n.match) || null; }

    select(nodeOrId, opts = {}) {
      const n = typeof nodeOrId === 'string' ? this.byId.get(nodeOrId) : nodeOrId;
      this.selected = n || null;
      this.selSet = null;
      if (n) {
        this.selSet = new Set([n]);
        for (const e of n.adj) if (e.vis) this.selSet.add(e.a === n ? e.b : e.a);
        if (opts.focus) this.focusNode(n);
      }
      if (this.onSelect) this.onSelect(n || null);
    }

    neighbors(n) {
      return n.adj.filter((e) => e.vis).map((e) => ({
        node: e.a === n ? e.b : e.a,
        kind: e.kind,
        dir: e.a === n ? 'out' : 'in',
      }));
    }

    focusEntities(ids) {
      const set = new Set();
      for (const id of ids || []) { const n = this.byId.get(id); if (n && n.vis) set.add(n); }
      this.focusSet = set.size ? set : null;
      this.selected = null; this.selSet = null;
      if (set.size) this.fit(true, [...set]);
      return set.size;
    }
    clearFocus() { this.focusSet = null; }

    setMode(m) {
      if (m === this.mode) return;
      const prev = this.mode;
      this.mode = m;
      if (m === '3d') {
        for (const n of this.nodes) if (Math.abs(n.z) < 1) n.z = (Math.random() - 0.5) * 90;
        this.tgt.yaw = this.cam.yaw; this.tgt.pitch = this.cam.pitch || 0.32;
        if (!this._userRotated && !this.reduce && this.opts.autoRotate) this.autoRotate = true;
        this.alpha = 1;
      } else if (m === '2d') {
        this.tgt.yaw = 0; this.tgt.pitch = 0; this.autoRotate = false; this.alpha = 0.9;
      } else {
        this.tgt.yaw = 0; this.tgt.pitch = 0; this.autoRotate = false;
        for (const n of this.nodes) { n.vx = n.vy = n.vz = 0; }
        this.alpha = 1;
      }
      if (prev === 'tree' && m !== 'tree') for (const n of this.nodes) { n.vx = n.vy = n.vz = 0; }
      this._userMoved = false;
      this.fit(true, null, 450);
      this.fit(true, null, 1500);
      this._emit();
    }

    setAutoRotate(on) { this.autoRotate = !!on && this.mode === '3d'; if (on) this._userRotated = false; this._emit(); }

    /* ───────── simulation ───────── */
    _tick(silent) {
      const N = this.vn, a = this.alpha;
      if (this.mode === 'tree') {
        let moved = 0;
        for (const n of this.nodes) {
          const dx = n.tx - n.x, dy = n.ty - n.y;
          n.x += dx * 0.14; n.y += dy * 0.14; n.z *= 0.8;
          moved = Math.max(moved, Math.abs(dx), Math.abs(dy));
        }
        this.alpha = moved < 0.2 ? 0 : 1;
        return;
      }
      const flat = this.mode === '2d';
      const n = N.length;
      const kRep = 2600 + Math.min(n, 600) * 3;
      const maxD2 = 520 * 520;
      const dense = n > 700;
      for (let i = 0; i < n; i++) {
        const p = N[i];
        const lim = dense ? 120 : n;
        for (let s = 0; s < lim; s++) {
          const j = dense ? (Math.random() * n) | 0 : s;
          if (j === i || (!dense && j < i)) continue;
          const q = N[j];
          const dx = p.x - q.x, dy = p.y - q.y, dz = flat ? 0 : p.z - q.z;
          const d2 = dx * dx + dy * dy + dz * dz + 40;
          if (d2 > maxD2) continue;
          const f = (kRep / d2) * a * (dense ? n / 120 * 0.5 : 1);
          const d = Math.sqrt(d2), fx = (dx / d) * f, fy = (dy / d) * f, fz = (dz / d) * f;
          p.vx += fx; p.vy += fy; p.vz += fz;
          if (!dense) { q.vx -= fx; q.vy -= fy; q.vz -= fz; }
        }
      }
      for (const e of this.ve) {
        const p = e.a, q = e.b;
        const dx = q.x - p.x, dy = q.y - p.y, dz = flat ? 0 : q.z - p.z;
        const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
        const rest = REST[e.kind] || 90;
        const ks = K_SPRING[e.kind] || 0.02;
        const f = (d - rest) * ks * a;
        const fx = (dx / d) * f, fy = (dy / d) * f, fz = (dz / d) * f;
        p.vx += fx; p.vy += fy; p.vz += fz; q.vx -= fx; q.vy -= fy; q.vz -= fz;
      }
      const g = 0.012 * a;
      for (const p of N) {
        p.vx -= p.x * g; p.vy -= p.y * g; p.vz -= p.z * g;
        if (p.pinned) { p.vx = p.vy = p.vz = 0; continue; }
        p.vx *= 0.82; p.vy *= 0.82; p.vz *= 0.82;
        p.x += p.vx; p.y += p.vy;
        if (flat) { p.z *= 0.8; p.vz = 0; } else p.z += p.vz;
      }
      this.alpha = silent ? this.alpha * 0.985 : this.alpha * 0.992;
      if (this.alpha < 0.015) this.alpha = 0;
    }

    /* ───────── camera ───────── */
    _rot(yaw, pitch) { return { cy: Math.cos(yaw), sy: Math.sin(yaw), cp: Math.cos(pitch), sp: Math.sin(pitch) }; }

    _project(n, r, zoom, panX, panY, persp) {
      const x1 = n.x * r.cy + n.z * r.sy, z1 = -n.x * r.sy + n.z * r.cy;
      const y2 = n.y * r.cp - z1 * r.sp, z2 = n.y * r.sp + z1 * r.cp;
      const f = persp ? 900 / (900 + clamp(z2, -700, 4000)) : 1;
      n.sf = f; n.sz = z2;
      n.sx = this.W / 2 + panX + x1 * f * zoom;
      n.sy = this.H / 2 + panY + y2 * f * zoom;
      n.sr = n.r * f * Math.sqrt(zoom) * (this.opts.interactive ? 1 : 0.9);
    }

    fit(animate = true, subset = null, delay = 0) {
      const run = () => {
        if (delay && this._userMoved) return;
        const list = subset || this.vn;
        if (!list.length || !this.W) return;
        const t = this.tgt;
        let zoom, px = 0, py = 0;
        const shift = this.opts.shift * this.W * (document.documentElement.dir === 'rtl' ? -1 : 1);
        if (this.mode === '3d') {
          let R = 1;
          for (const n of list) R = Math.max(R, Math.hypot(n.x, n.y, n.z));
          zoom = clamp((Math.min(this.W, this.H) * 0.5 * (this.opts.interactive ? 0.82 : 0.78)) / R, 0.05, 5);
          if (subset) {
            const c = { x: 0, y: 0, z: 0 };
            for (const n of list) { c.x += n.x; c.y += n.y; c.z += n.z; }
            c.x /= list.length; c.y /= list.length; c.z /= list.length;
            let r2 = 40; for (const n of list) r2 = Math.max(r2, Math.hypot(n.x - c.x, n.y - c.y, n.z - c.z));
            zoom = clamp((Math.min(this.W, this.H) * 0.34) / r2, 0.2, 4);
            const rr = this._rot(t.yaw, t.pitch);
            const x1 = c.x * rr.cy + c.z * rr.sy, z1 = -c.x * rr.sy + c.z * rr.cy, y2 = c.y * rr.cp - z1 * rr.sp;
            px = -x1 * zoom; py = -y2 * zoom;
          }
        } else {
          let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
          for (const n of list) {
            const x = this.mode === 'tree' ? n.tx : n.x, y = this.mode === 'tree' ? n.ty : n.y;
            minX = Math.min(minX, x); maxX = Math.max(maxX, x); minY = Math.min(minY, y); maxY = Math.max(maxY, y);
          }
          if (this.mode === 'tree') maxX += 120;
          const bw = Math.max(maxX - minX, 60), bh = Math.max(maxY - minY, 60);
          zoom = Math.min((this.W * 0.86) / bw, (this.H * 0.8) / bh);
          if (this.mode === 'tree' && !subset) zoom = Math.max(zoom, Math.min(1, (this.W * 0.9) / bw));
          zoom = clamp(zoom, 0.04, 4);
          px = -((minX + maxX) / 2) * zoom;
          py = this.mode === 'tree' && bh * zoom > this.H * 0.85 && !subset ? 56 - this.H / 2 - minY * zoom : -((minY + maxY) / 2) * zoom;
        }
        t.zoom = zoom; t.panX = px + shift; t.panY = py;
        if (!animate) { this.cam.zoom = t.zoom; this.cam.panX = t.panX; this.cam.panY = t.panY; this.cam.yaw = t.yaw; this.cam.pitch = t.pitch; }
      };
      delay ? setTimeout(run, delay) : run();
    }

    focusNode(n) {
      const z = Math.min(Math.max(this.cam.zoom * 1.5, 1.1), 6);
      const k = z / this.cam.zoom;
      this.tgt.zoom = z;
      this.tgt.panX = -(n.sx - this.W / 2 - this.cam.panX) * k;
      this.tgt.panY = -(n.sy - this.H / 2 - this.cam.panY) * k;
      this._userMoved = true;
    }

    /* ───────── rendering ───────── */
    start() { if (!this.running) { this.running = true; this.raf = requestAnimationFrame(this._loop); } }
    stop() { this.running = false; cancelAnimationFrame(this.raf); }
    dispose() { this.stop(); this._ro.disconnect(); }

    _loop(ts) {
      if (!this.running) return;
      this.raf = requestAnimationFrame(this._loop);
      if (!this.W) { this.resize(); return; }
      if (this.alpha > 0) this._tick(false);
      const c = this.cam, t = this.tgt;
      if (this.autoRotate && this.mode === '3d') t.yaw += 0.0022;
      const k = 0.14;
      c.zoom += (t.zoom - c.zoom) * k; c.panX += (t.panX - c.panX) * k; c.panY += (t.panY - c.panY) * k;
      c.yaw += (t.yaw - c.yaw) * k; c.pitch += (t.pitch - c.pitch) * k;
      this._draw(ts / 1000);
    }

    _sprite(color) {
      let s = this.sprites.get(color);
      if (s) return s;
      s = document.createElement('canvas'); s.width = s.height = 96;
      const g = s.getContext('2d'), grd = g.createRadialGradient(48, 48, 0, 48, 48, 48);
      grd.addColorStop(0, color); grd.addColorStop(0.28, color); grd.addColorStop(1, 'rgba(0,0,0,0)');
      g.globalAlpha = 1; g.fillStyle = grd; g.fillRect(0, 0, 96, 96);
      this.sprites.set(color, s);
      return s;
    }

    _draw(time) {
      const ctx = this.ctx, W = this.W, H = this.H, c = this.cam, d = this.dpr;
      ctx.setTransform(d, 0, 0, d, 0, 0);
      ctx.clearRect(0, 0, W, H);
      if (!this.vn.length) return;
      const persp = this.mode === '3d';
      const r = this._rot(c.yaw, c.pitch);
      const N = this.vn;
      for (const n of N) this._project(n, r, c.zoom, c.panX, c.panY, persp);
      const dimOn = !!(this.selSet || this.focusSet || this.queryActive);
      const emphN = (n) => (this.selSet && this.selSet.has(n)) || (this.focusSet && this.focusSet.has(n)) || (this.queryActive && n.match);
      const sel = this.selected, hov = this.hover;
      const tree = this.mode === 'tree';
      const col = this.col;
      const fade = (f) => (persp ? 0.3 + 0.7 * clamp((f - 0.62) / 0.75, 0, 1) : 1);

      /* edges */
      ctx.lineCap = 'round';
      const hot = [];
      for (const e of this.ve) {
        const on = (sel && (e.a === sel || e.b === sel)) || (hov && (e.a === hov || e.b === hov)) ||
          (this.focusSet && this.focusSet.has(e.a) && this.focusSet.has(e.b)) || (this.queryActive && (e.a.match || e.b.match));
        if (on) { hot.push(e); continue; }
        const base = e.kind === 'parent_of' ? 0.52 : e.kind === 'connected_to' ? 0.52 : FILE_EDGES.has(e.kind) ? 0.44 : 0.36;
        const a = base * fade((e.a.sf + e.b.sf) / 2) * (dimOn ? 0.12 : 1) * (tree && e.kind === 'handle_to' ? 0.45 : 1);
        this._edge(ctx, e, a, 1, false, time, tree);
      }
      for (const e of hot) this._edge(ctx, e, 0.96, 2.1, true, time, tree);

      /* nodes */
      const order = persp ? N.slice().sort((p, q) => q.sz - p.sz) : N.slice().sort((p, q) => (p.sev ? 1 : 0) - (q.sev ? 1 : 0));
      for (const n of order) {
        const em = !dimOn || emphN(n);
        const al = (em ? 1 : 0.16) * fade(n.sf);
        const color = n.sev ? col[n.sev] : n.kind === 'endpoint' ? col.end : n.kind === 'file' ? col.file : !n.parent ? col.root : col.proc;
        const rad = n.sr;
        if (em) {
          ctx.globalAlpha = al * (n.sev ? 0.85 : 0.45);
          const gs = rad * (n.sev ? 6.4 : 4.4);
          ctx.drawImage(this._sprite(color), n.sx - gs / 2, n.sy - gs / 2, gs, gs);
        }
        ctx.globalAlpha = al;
        ctx.fillStyle = color;
        ctx.beginPath();
        if (n.kind === 'endpoint') {
          ctx.moveTo(n.sx, n.sy - rad * 1.25); ctx.lineTo(n.sx + rad * 1.25, n.sy);
          ctx.lineTo(n.sx, n.sy + rad * 1.25); ctx.lineTo(n.sx - rad * 1.25, n.sy); ctx.closePath();
        } else if (n.kind === 'file') {
          const s = rad * 1.8;
          ctx.roundRect(n.sx - s / 2, n.sy - s / 2, s, s, 2.5);
        } else {
          ctx.arc(n.sx, n.sy, rad, 0, TAU);
        }
        ctx.fill();
        ctx.lineWidth = 1.5; ctx.strokeStyle = col.bg; ctx.stroke();
        if (!n.parent && n.kind === 'process' && !n.sev) {
          ctx.strokeStyle = col.proc; ctx.lineWidth = 1.8;
          ctx.beginPath(); ctx.arc(n.sx, n.sy, rad + 3, 0, TAU); ctx.stroke();
        }
        if (n.sev && em) {
          ctx.strokeStyle = color; ctx.lineWidth = 1.6;
          ctx.beginPath(); ctx.arc(n.sx, n.sy, rad + 4, 0, TAU); ctx.stroke();
          if (!this.reduce && n.sev !== 'low') {
            const p = (time * 0.8 + n.phase) % 1;
            ctx.globalAlpha = al * (1 - p) * 0.6; ctx.lineWidth = 1.4;
            ctx.beginPath(); ctx.arc(n.sx, n.sy, rad + 5 + p * 14, 0, TAU); ctx.stroke();
          }
        }
        if (this.queryActive && n.match) {
          ctx.globalAlpha = 1; ctx.strokeStyle = col.accent; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(n.sx, n.sy, rad + 6, 0, TAU); ctx.stroke();
        }
        if (n === sel || n === hov) {
          ctx.globalAlpha = 1; ctx.strokeStyle = col.label; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(n.sx, n.sy, rad + (n === sel ? 7 : 5), 0, TAU); ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
      if (this.showLabels) this._labels(ctx, order, dimOn);
    }

    _edge(ctx, e, alpha, width, animate, time, tree) {
      const a = e.a, b = e.b;
      const color = e.kind === 'parent_of' ? this.col.parent
        : e.kind === 'connected_to' ? this.col.conn
        : FILE_EDGES.has(e.kind) ? this.col.fileEdge
        : this.col.handle;
      ctx.globalAlpha = alpha; ctx.strokeStyle = color; ctx.fillStyle = color;
      ctx.lineWidth = width * (this.mode === '3d' ? clamp((a.sf + b.sf) / 2, 0.6, 1.5) : 1);
      const dashed = e.kind === 'handle_to';
      const dotted = FILE_EDGES.has(e.kind);
      if (dashed) ctx.setLineDash([5, 5]);
      else if (dotted) ctx.setLineDash([3, 4]);
      else if (animate) ctx.setLineDash([8, 6]);
      else ctx.setLineDash([]);
      if (animate && !this.reduce) ctx.lineDashOffset = -time * 22; else ctx.lineDashOffset = 0;
      ctx.beginPath();
      let ex = b.sx, ey = b.sy, ang;
      if (tree) {
        const mx = (a.sx + b.sx) / 2;
        ctx.moveTo(a.sx, a.sy); ctx.bezierCurveTo(mx, a.sy, mx, b.sy, b.sx, b.sy);
        ang = b.sx >= a.sx ? 0 : Math.PI; ex = b.sx - Math.cos(ang) * (b.sr + 2); ey = b.sy;
      } else {
        ctx.moveTo(a.sx, a.sy); ctx.lineTo(b.sx, b.sy);
        ang = Math.atan2(b.sy - a.sy, b.sx - a.sx); ex = b.sx - Math.cos(ang) * (b.sr + 3); ey = b.sy - Math.sin(ang) * (b.sr + 3);
      }
      ctx.stroke();
      ctx.setLineDash([]);
      if (e.kind !== 'handle_to' && alpha > 0.2 && b.sr > 2.5) {
        const s = 3.4 + width * 1.5;
        ctx.beginPath();
        ctx.moveTo(ex, ey);
        ctx.lineTo(ex - Math.cos(ang - 0.45) * s * 1.5, ey - Math.sin(ang - 0.45) * s * 1.5);
        ctx.lineTo(ex - Math.cos(ang + 0.45) * s * 1.5, ey - Math.sin(ang + 0.45) * s * 1.5);
        ctx.closePath(); ctx.fill();
      }
      ctx.globalAlpha = 1;
    }

    _labels(ctx, order, dimOn) {
      const W = this.W, H = this.H;
      const cand = [];
      const bigZoom = this.cam.zoom > (this.mode === 'tree' ? 0.55 : 1.9);
      for (const n of order) {
        if (n.sx < -40 || n.sx > W + 40 || n.sy < -20 || n.sy > H + 20) continue;
        let pr = 0;
        if (n === this.selected) pr = 100;
        else if (n === this.hover) pr = 95;
        else if (this.queryActive && n.match) pr = 80;
        else if (this.selSet && this.selSet.has(n)) pr = 70;
        else if (this.focusSet && this.focusSet.has(n)) pr = 70;
        else if (n.sev && !dimOn) pr = 60;
        else if (!dimOn && (bigZoom || (this.mode === 'tree' && this.vn.length < 90))) pr = 20 + n.r;
        else if (!dimOn && n.deg >= 6) pr = 15 + n.deg * 0.2;
        if (pr) cand.push([pr, n]);
      }
      cand.sort((p, q) => q[0] - p[0]);
      const boxes = [];
      ctx.font = `500 11.5px ${this.font}`; ctx.textBaseline = 'middle'; ctx.direction = 'ltr'; ctx.lineJoin = 'round';
      let drawn = 0;
      for (const [pr, n] of cand) {
        if (drawn > 110) break;
        let txt = n.label; if (txt.length > 28) txt = txt.slice(0, 27) + '…';
        const w = ctx.measureText(txt).width, x = n.sx + n.sr + 7, y = n.sy;
        const box = [x - 3, y - 8, x + w + 3, y + 8];
        if (pr < 90 && boxes.some((b) => box[0] < b[2] && box[2] > b[0] && box[1] < b[3] && box[3] > b[1])) continue;
        boxes.push(box); drawn++;
        ctx.globalAlpha = 1;
        ctx.lineWidth = 4; ctx.strokeStyle = this.col.bg; ctx.strokeText(txt, x, y);
        ctx.fillStyle = this.col.label; ctx.fillText(txt, x, y);
      }
    }

    /* ───────── interaction ───────── */
    pick(x, y) {
      let best = null, bd = Infinity;
      for (const n of this.vn) {
        const dx = n.sx - x, dy = n.sy - y, d2 = dx * dx + dy * dy, lim = n.sr + 6;
        if (d2 <= lim * lim && (d2 - n.sz * 0.0001 < bd)) { bd = d2 - n.sz * 0.0001; best = n; }
      }
      return best;
    }

    _emit() { if (this.onChange) this.onChange(this); }
    _local(ev) { const r = this.cv.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; }

    _bind() {
      const cv = this.cv;
      cv.addEventListener('contextmenu', (e) => e.preventDefault());
      cv.addEventListener('pointerdown', (ev) => {
        cv.setPointerCapture(ev.pointerId);
        const [x, y] = this._local(ev);
        this.pointers.set(ev.pointerId, { x, y });
        if (this.pointers.size === 2) { this.drag = null; this._pinch = this._pinchState(); return; }
        const hit = this.pick(x, y);
        this.drag = { id: ev.pointerId, sx: x, sy: y, lx: x, ly: y, moved: false, node: hit, pan: ev.button === 2 || ev.button === 1 || ev.shiftKey || this.mode !== '3d' };
        cv.classList.add('is-drag');
        cv.focus({ preventScroll: true });
      });
      cv.addEventListener('pointermove', (ev) => {
        const [x, y] = this._local(ev);
        if (this.pointers.has(ev.pointerId)) this.pointers.set(ev.pointerId, { x, y });
        if (this.pointers.size === 2 && this._pinch) { this._doPinch(); return; }
        const dr = this.drag;
        if (dr && dr.id === ev.pointerId) {
          const dx = x - dr.lx, dy = y - dr.ly;
          dr.lx = x; dr.ly = y;
          if (!dr.moved && Math.hypot(x - dr.sx, y - dr.sy) > 4) dr.moved = true;
          if (!dr.moved) return;
          if (dr.node) this._dragNode(dr.node, dx, dy);
          else if (dr.pan) { this.cam.panX += dx; this.cam.panY += dy; this.tgt.panX = this.cam.panX; this.tgt.panY = this.cam.panY; this._userMoved = true; }
          else {
            this.cam.yaw += dx * 0.006; this.cam.pitch = clamp(this.cam.pitch + dy * 0.006, -1.45, 1.45);
            this.tgt.yaw = this.cam.yaw; this.tgt.pitch = this.cam.pitch; this.autoRotate = false; this._userRotated = true; this._emit();
          }
          if (this.onHover) this.onHover(null);
          return;
        }
        const h = this.pick(x, y);
        if (h !== this.hover) { this.hover = h; cv.classList.toggle('is-hover', !!h); }
        if (this.onHover) this.onHover(h, x, y);
      });
      const up = (ev) => {
        this.pointers.delete(ev.pointerId);
        if (this.pointers.size < 2) this._pinch = null;
        const dr = this.drag;
        cv.classList.remove('is-drag');
        if (dr && dr.id === ev.pointerId) {
          if (dr.node) dr.node.pinned = false;
          if (!dr.moved) this.select(dr.node, {});
          this.drag = null;
        }
      };
      cv.addEventListener('pointerup', up);
      cv.addEventListener('pointercancel', up);
      cv.addEventListener('pointerleave', () => { if (!this.drag) { this.hover = null; cv.classList.remove('is-hover'); if (this.onHover) this.onHover(null); } });
      cv.addEventListener('wheel', (ev) => {
        ev.preventDefault();
        const [x, y] = this._local(ev);
        this._zoomAt(x, y, Math.pow(1.0016, -ev.deltaY * (ev.deltaMode === 1 ? 16 : 1)));
      }, { passive: false });
      cv.addEventListener('dblclick', (ev) => {
        const [x, y] = this._local(ev), h = this.pick(x, y);
        if (h) { this.select(h); this.focusNode(h); } else this.fit(true);
      });
      cv.addEventListener('keydown', (ev) => {
        const k = ev.key;
        if (k === '+' || k === '=') this._zoomAt(this.W / 2, this.H / 2, 1.2);
        else if (k === '-') this._zoomAt(this.W / 2, this.H / 2, 1 / 1.2);
        else if (k === 'f' || k === 'F') this.fit(true);
        else if (k === 'r' || k === 'R') this.setAutoRotate(!this.autoRotate);
        else if (k === 'Escape') { this.select(null); this.focusSet = null; }
        else if (k.startsWith('Arrow')) {
          const s = 0.08;
          if (this.mode === '3d') { this.tgt.yaw += (k === 'ArrowLeft' ? -s : k === 'ArrowRight' ? s : 0); this.tgt.pitch = clamp(this.tgt.pitch + (k === 'ArrowUp' ? -s : k === 'ArrowDown' ? s : 0), -1.45, 1.45); this.autoRotate = false; }
          else { this.tgt.panX += (k === 'ArrowLeft' ? 60 : k === 'ArrowRight' ? -60 : 0); this.tgt.panY += (k === 'ArrowUp' ? 60 : k === 'ArrowDown' ? -60 : 0); }
        } else return;
        ev.preventDefault();
      });
    }

    _zoomAt(x, y, k) {
      const z = clamp(this.cam.zoom * k, 0.04, 12), kk = z / this.cam.zoom;
      const ox = x - this.W / 2, oy = y - this.H / 2;
      this.cam.panX = ox - (ox - this.cam.panX) * kk; this.cam.panY = oy - (oy - this.cam.panY) * kk; this.cam.zoom = z;
      this.tgt.zoom = this.cam.zoom; this.tgt.panX = this.cam.panX; this.tgt.panY = this.cam.panY;
      this._userMoved = true;
    }

    _pinchState() {
      const [a, b] = [...this.pointers.values()];
      return { d: Math.hypot(a.x - b.x, a.y - b.y) || 1, mx: (a.x + b.x) / 2, my: (a.y + b.y) / 2 };
    }
    _doPinch() {
      const s = this._pinchState(), p = this._pinch;
      this._zoomAt(s.mx, s.my, s.d / p.d);
      this.cam.panX += s.mx - p.mx; this.cam.panY += s.my - p.my; this.tgt.panX = this.cam.panX; this.tgt.panY = this.cam.panY;
      this._pinch = s;
    }

    _dragNode(n, dx, dy) {
      n.pinned = true;
      const k = 1 / (n.sf * this.cam.zoom);
      if (this.mode === '3d') {
        const r = this._rot(this.cam.yaw, this.cam.pitch);
        const x1 = dx * k, y2 = dy * k;
        const y = y2 * r.cp, z1 = -y2 * r.sp;
        n.x += x1 * r.cy - z1 * r.sy; n.y += y; n.z += x1 * r.sy + z1 * r.cy;
      } else if (this.mode === 'tree') { n.tx += dx * k; n.ty += dy * k; n.x = n.tx; n.y = n.ty; }
      else { n.x += dx * k; n.y += dy * k; }
      n.vx = n.vy = n.vz = 0;
      if (this.mode !== 'tree') this.alpha = Math.max(this.alpha, 0.35);
    }

    stats() { return { nodes: this.vn.length, edges: this.ve.length, total: this.nodes.length }; }
  }

  window.GraphView = GraphView;
  window.GraphView.EDGE_KINDS = EDGE_KINDS;
})();
