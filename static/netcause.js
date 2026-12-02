(function () {
  var panel = document.getElementById('panel');
  var CATS = {direct_identifier: 'Direct identifier match', multi_field: 'Multi-field correlation',
              single_field: 'Single-field correlation', temporal_association: 'Temporal association'};
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function row(k, v) {
    return (v === null || v === undefined || v === '') ? '' : '<tr><th>' + esc(k) + '</th><td>' + esc(v) + '</td></tr>';
  }
  function badge(s) { return '<span class="badge b-' + esc(s) + '">' + esc(s) + '</span>'; }

  function render(d) {
    var e = d.event, h = '', run = panel.dataset.run, inv = encodeURIComponent(panel.dataset.inv);
    h += '<div class="ph">' + badge(e.source_type) + ' <b>' + esc(e.event_type) + '</b> <span class="muted">#' + e.id + '</span></div>';
    h += '<p>' + esc(e.description) + '</p>';
    if (e.tz_assumed) h += '<div class="note">The source log has no timezone. UTC was assumed, so ordering against other sources depends on that assumption.</div>';
    if (d.order_gap !== null && d.order_gap < 0) {
      h += '<div class="note">This record is ' + Math.abs(d.order_gap).toFixed(1) + ' s earlier than the previous parsed record in the same file. '
        + 'Some services log the request start time or buffer writes, so this can be normal. The timestamp was not changed.</div>';
    }
    h += '<details open><summary>Normalized fields</summary><table>' + row('Time (UTC)', e.timestamp) + row('Source', e.source_type)
      + row('Event type', e.event_type) + row('Source IP', e.source_ip) + row('Destination IP', e.destination_ip)
      + row('Username', e.username) + row('Host', e.host) + '</table></details>';
    h += '<details open><summary>Original record</summary><pre>' + esc(e.raw_evidence) + '</pre></details>';
    h += '<details><summary>Provenance</summary><table>' + row('Event ID', e.id) + row('File', e.filename) + row('Path', e.source_file)
      + row('Line', e.source_line) + row('File SHA-256', e.file_sha256) + row('Timezone', e.tz_assumed ? 'assumed UTC' : 'in the log') + '</table></details>';
    if (e.extra && Object.keys(e.extra).length) {
      h += '<details><summary>Parsed fields</summary><pre>' + esc(JSON.stringify(e.extra, null, 2)) + '</pre></details>';
    }
    h += '<details ' + (d.links.length ? 'open' : '') + '><summary>Relationships (' + d.links.length + (run ? ', run ' + esc(run) : '') + ')</summary>';
    if (!d.links.length) h += '<p class="muted">No relationships recorded for this event in this run.</p>';
    else {
      h += '<ul>';
      d.links.forEach(function (l) {
        h += '<li data-open="' + l.other_id + '"><b>' + esc(CATS[l.category] || l.category) + '</b> <small>score ' + l.score + ', gap '
          + Math.round(l.time_diff_seconds) + ' s</small><div>' + badge(l.source_type) + ' ' + esc((l.description || '').slice(0, 80))
          + '</div><small class="muted">' + esc(l.reason) + '</small></li>';
      });
      h += '</ul>';
    }
    h += '</details>';
    h += '<p style="margin-top:10px"><a href="/event/' + e.id + '?inv=' + inv + (run ? '&run=' + run : '') + '">Open full event page</a></p>';
    panel.innerHTML = h;
  }

  function open(id) {
    if (!panel) return;
    panel.innerHTML = '<p class="muted">Loading event ' + id + '...</p>';
    var url = '/api/event/' + id + '?inv=' + encodeURIComponent(panel.dataset.inv) + (panel.dataset.run ? '&run=' + panel.dataset.run : '');
    fetch(url).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(render).catch(function (err) {
      panel.innerHTML = '<div class="note">Could not load event ' + id + ': ' + esc(err.message) + '</div>';
    });
  }

  function select(tr) {
    document.querySelectorAll('tr[data-id].sel').forEach(function (x) { x.classList.remove('sel'); });
    tr.classList.add('sel');
    open(tr.dataset.id);
  }
  document.addEventListener('click', function (ev) {
    var o = ev.target.closest('[data-open]');
    if (o && panel) { open(o.dataset.open); return; }
    var tr = ev.target.closest('tr[data-id]');
    if (tr && !ev.target.closest('a')) select(tr);
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Enter') return;
    var tr = ev.target.closest && ev.target.closest('tr[data-id]');
    if (tr) select(tr);
  });

  /* Sufficiency page: question filters */
  var list = document.getElementById('qlist');
  if (list) {
    var q = document.getElementById('qsearch'), cat = document.getElementById('qcat'), st = '';
    var apply = function () {
      var t = q.value.toLowerCase(), shown = 0;
      list.querySelectorAll('.qitem').forEach(function (el) {
        var ok = (!t || el.dataset.text.indexOf(t) > -1) && (!cat.value || el.dataset.cat === cat.value) && (!st || el.dataset.status === st);
        el.hidden = !ok;
        if (ok) shown++;
      });
      document.getElementById('qcount').textContent = shown + ' shown';
    };
    q.oninput = apply; cat.onchange = apply;
    document.querySelectorAll('.qstatus').forEach(function (b) {
      b.onclick = function () {
        st = b.dataset.status;
        document.querySelectorAll('.qstatus').forEach(function (x) { x.classList.toggle('on', x === b); });
        apply();
      };
    });
    apply();
  }
})();