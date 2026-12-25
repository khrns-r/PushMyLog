// Alpine components. Everything that needs data goes through htmx instead, except more log rows.
document.addEventListener('alpine:init', () => {
  Alpine.data('autoForm', () => ({ submit() { this.$root.requestSubmit(); } }));

  // Drawn in the browser, so the secret is never sent to a QR code service.
  Alpine.data('qr', () => ({
    async init() {
      const el = this.$el, { generate } = await import('/vendor/lean-qr-nano-2.7.4.js');
      generate(el.dataset.text).toCanvas(el);
      el.hidden = false;
    },
  }));

  Alpine.data('queryBox', () => ({
    live: false,
    timer: null,
    init() { this.timer = setInterval(() => this.tick(), 10000); },
    destroy() { clearInterval(this.timer); },
    submit() { this.$refs.form.requestSubmit(); },
    // Live view waits while a log is open, the tab is hidden or a fixed time range is shown.
    tick() {
      const fixed = !this.$refs.form.elements.from.disabled;
      if (this.live && !fixed && !document.hidden && !document.querySelector('.tabulator-row.open')) this.submit();
    },
    preset() { this.fix('', ''); this.submit(); },
    zoom(e) {
      const select = this.$refs.form.elements.range;
      if (!select.querySelector('[value=custom]')) select.add(new Option('Custom', 'custom'));
      select.value = 'custom';
      this.fix(e.detail.from, e.detail.to);
      this.submit();
    },
    fix(from, to) {
      const { from: a, to: b } = this.$refs.form.elements;
      a.value = from; b.value = to;
      a.disabled = b.disabled = from === '';
    },
    // Any button with data-field and data-value adds a filter to the search.
    pick(e) {
      const { field, value, not, drill } = e.target.closest('[data-field]')?.dataset ?? {};
      if (!field) return;
      const plain = /^[\w.\-]+$/.test(value);
      const term = (not === undefined ? '' : '-') + field + ':' + (plain ? value : '"' + value.replaceAll('"', '\\"') + '"');
      let q = this.$refs.q.value.trim();
      if (drill !== undefined) q = q.replace(/(^|[^|])\|(?!\|).*$/s, '$1').trim();
      if (!q.includes(term)) this.$refs.q.value = (term + ' ' + q).trim();
      this.submit();
    },
  }));

  Alpine.data('chart', () => ({
    plot: null,
    watch: null,
    init() {
      const el = this.$el, css = getComputedStyle(el), color = n => css.getPropertyValue(n).trim();
      const { times, series } = JSON.parse(el.dataset.chart);
      const stack = el.dataset.mode === 'stack', names = Object.keys(series), raw = Object.values(series);
      const tz = document.body.dataset.tz, span = times.at(-1) - times[0];
      const format = o => { const f = new Intl.DateTimeFormat('en-GB', { timeZone: tz, ...o }); return s => f.format(s * 1000); };
      const full = format({ day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
      const tick = span > 5 * 86400 ? format({ day: '2-digit', month: 'short' }) : span > 86400 ? full : format({ hour: '2-digit', minute: '2-digit' });
      const number = v => v == null ? '-' : v.toLocaleString('en', v >= 1e5 ? { notation: 'compact', maximumFractionDigits: 1 } : {});
      const idle = stack ? r => r.reduce((a, b) => a + b, 0) : r => r.findLast(v => v != null); // shown when not hovering

      let rows = raw, shown = names.map((name, i) => ({ name, values: raw[i], color: name === '(other)' ? '--debug' : '--s' + (i + 1) }));
      if (stack) { // running totals with errors at the bottom, drawn tallest first
        const sum = times.map(() => 0);
        rows = raw.map(r => r.map((v, i) => sum[i] += v)).reverse();
        shown = names.map((name, i) => ({ name, values: raw[i], color: '--' + name })).reverse();
      }
      const axis = { stroke: color('--text-2'), grid: { stroke: color('--line'), width: 1 }, ticks: { show: false }, font: '12px system-ui' };
      this.plot = new uPlot({
        width: el.clientWidth, height: 170, tzDate: s => uPlot.tzDate(new Date(s * 1000), tz),
        cursor: { y: false, drag: { x: true, setScale: false } },
        scales: { y: { range: (u, lo, hi) => [Math.min(0, lo ?? 0), Math.max(hi ?? 0, 1) * 1.05] } },
        axes: [{ ...axis, space: 90, values: (u, s) => s.map(tick) }, { ...axis, size: 60, values: (u, s) => s.map(v => stack && v % 1 ? '' : number(v)) }],
        series: [{ label: 'Time', value: (u, v) => v == null ? (stack ? 'total' : 'latest') : full(v) }, ...shown.map(s => ({
          label: s.name, points: { show: false },
          stroke: stack ? color('--surface-1') : color(s.color), fill: stack ? color(s.color) : undefined, width: stack ? 1 : 2,
          paths: stack ? uPlot.paths.bars({ size: [0.9, 40] }) : undefined, spanGaps: true,
          value: (u, v, si, i) => number(i != null ? s.values[i] : idle(s.values)),
        }))],
        hooks: { setSelect: [u => {
          if (u.select.width < 5) return;
          const at = px => Math.round(u.posToVal(px, 'x') * 1000);
          el.dispatchEvent(new CustomEvent('zoom', { bubbles: true, detail: { from: at(u.select.left), to: at(u.select.left + u.select.width) } }));
        }] },
      }, [times, ...rows], el);
      // uPlot takes legend colours from the stroke, which is the gap colour on stacked bars.
      el.querySelectorAll('.u-series .u-marker').forEach((m, i) => { if (i) m.style.background = m.style.borderColor = color(shown[i - 1].color); });
      this.watch = new ResizeObserver(() => this.plot.setSize({ width: el.clientWidth, height: 170 }));
      this.watch.observe(el);
    },
    destroy() { this.watch?.disconnect(); this.plot?.destroy(); },
  }));

  // Results of "| count by" and "| top". A value adds itself to the search, like in a log.
  // Tables live outside Alpine's reactive data: Alpine would wrap every Tabulator object in a proxy.
  Alpine.data('countTable', () => {
    let table;
    return {
      init() {
        const { by, rows } = JSON.parse(this.$el.dataset.table);
        // Fields can hold dots, which Tabulator reads as nesting, so the columns are v0, v1, ...
        const data = rows.map(([values, count]) => Object.fromEntries([...values.map((v, i) => ['v' + i, v ?? '']), ['count', Number(count)]]));
        const value = field => cell => {
          const v = cell.getValue(), el = document.createElement(v === '' ? 'em' : 'button');
          el.textContent = v === '' ? 'none' : v;
          if (v !== '') { el.className = 'value'; Object.assign(el.dataset, { field, value: v, drill: '' }); }
          return el;
        };
        table = new Tabulator(this.$el, {
          data, layout: 'fitDataTable', renderVertical: 'basic',
          columns: [
            ...by.map((f, i) => ({ title: f, field: 'v' + i, titleFormatter: 'plaintext', formatter: value(f) })),
            { title: 'Logs', field: 'count', sorter: 'number', hozAlign: 'right', formatter: c => c.getValue().toLocaleString('en') },
          ],
        });
      },
      destroy() { table?.destroy(); },
    };
  });

  // The log list. A click on a row opens the whole log below it; its values add filters through queryBox.
  Alpine.data('logTable', () => {
    let table, next, source;
    const open = new Map(); // key -> detail element, put back whenever Tabulator redraws its row
    return {
      init() {
        const page = JSON.parse(this.$el.dataset.table);
        ({ more: next, source } = page);
        table = new Tabulator(this.$refs.table, {
          data: page.rows, index: 'key',
          layout: 'fitColumns', renderVertical: 'basic', responsiveLayout: 'hide',
          columnDefaults: { headerSort: false }, // newest first, one page at a time
          columns: [
            { title: 'Time', field: 'time', width: 130, responsive: 0 }, // 0: never hidden on small screens
            { title: 'Level', field: 'level', width: 80, responsive: 0 },
            { title: 'Host', field: 'host', width: 130, responsive: 2, tooltip: true },
            { title: 'App', field: 'app', width: 130, responsive: 1, tooltip: true },
            { title: 'Message', field: 'message', minWidth: 110, responsive: 0 },
          ],
          rowFormatter: row => {
            const el = row.getElement(), detail = open.get(row.getIndex());
            el.classList.add('level-' + row.getData().group);
            el.classList.toggle('open', !!detail);
            if (detail) el.append(detail);
          },
        });
        table.on('rowClick', (e, row) => {
          if (e.target.closest('.detail')) return; // a value in an open log: queryBox handles it
          const key = row.getIndex(), el = row.getElement();
          let detail = open.get(key);
          if (detail) {
            detail.remove(); open.delete(key); el.classList.remove('open');
            table.redraw(); // Tabulator fixes the height of its row area, so it measures again
            return;
          }
          detail = document.createElement('div');
          detail.className = 'detail'; detail.textContent = 'Loading…';
          open.set(key, detail); el.append(detail); el.classList.add('open');
          table.redraw();
          htmx.ajax('GET', `/logs/${key}?source=${source}`, { target: detail, swap: 'innerHTML' }).then(() => table.redraw());
        });
      },
      async loadMore() {
        const button = this.$refs.more;
        button.disabled = true;
        const res = await fetch(next, { headers: { Accept: 'application/json' } }).catch(() => null);
        const page = res?.headers.get('Content-Type')?.startsWith('application/json') ? await res.json() : null;
        if (!page) return location.reload(); // logged out, or the server is gone
        if (page.error) { button.textContent = page.error; return; }
        await table.addData(page.rows);
        next = page.more;
        if (next) button.disabled = false; else button.remove();
      },
      destroy() { table?.destroy(); },
    };
  });
});
