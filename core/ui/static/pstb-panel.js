// SPDX-License-Identifier: MIT
// Read-only PSTB migration panel (legacy key migration safety).
(function () {
  'use strict';
  var rows = [
    ['legacy_key_count', 'Legacy keys'],
    ['total_utxos', 'Known coins'],
    ['covered_utxos', 'Covered coins'],
    ['uncovered_utxos', 'Uncovered coins'],
    ['coverage_percent', 'Covered amount (%)'],
    ['coverage_status', 'Coverage'],
    ['exposure_status', 'Exposure'],
    ['total_batches', 'Batches'],
    ['funded_batches', 'Funded batches'],
    ['mature_batches', 'Mature batches'],
    ['ready_batches', 'Ready batches'],
    ['blocking_reasons', 'Blocking reasons']
  ];
  function text(v) {
    if (v === null || v === undefined) return '-';
    if (Array.isArray(v)) return v.length ? v.join(', ') : 'none';
    return String(v);
  }
  function render(d) {
    var card = document.getElementById('pstb-migration-card');
    if (!card) return;
    var s = d && d.summary;
    if (!d || !d.enabled || !s || (!s.legacy_key_count && !(d.groups || []).length)) {
      card.hidden = true;
      return;
    }
    var warn = document.getElementById('pstb-migration-warning');
    warn.textContent = d.warning || '';
    warn.hidden = !d.warning;
    var dl = document.getElementById('pstb-migration-summary');
    dl.textContent = '';
    rows.forEach(function (r) {
      var dt = document.createElement('dt');
      dt.textContent = r[1];
      var dd = document.createElement('dd');
      dd.textContent = text(s[r[0]]);
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    var ul = document.getElementById('pstb-migration-groups');
    ul.textContent = '';
    (d.groups || []).forEach(function (g) {
      var li = document.createElement('li');
      li.textContent = String(g.group_id || '').slice(0, 16) + ' - ' + text(g.group_status) +
        (g.release_ready ? ' - ready to release' : ' - blocked: ' + text(g.blocking_reasons));
      ul.appendChild(li);
    });
    document.getElementById('pstb-migration-note').textContent = d.lock_note || '';
    card.hidden = false;
  }
  function load() {
    fetch('/api/wallet/pstb-migration', { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(render)
      .catch(function () { render(null); });
  }
  document.addEventListener('DOMContentLoaded', load);
  window.addEventListener('hashchange', load);
  setInterval(load, 60000);
})();
