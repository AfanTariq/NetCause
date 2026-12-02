(function () {
  var form = document.getElementById('impform');
  if (!form) return;
  var drop = document.getElementById('drop'), input = document.getElementById('files'),
      list = document.getElementById('flist'), go = document.getElementById('go'),
      wrap = document.getElementById('pwrap'), bar = document.getElementById('pbar'),
      status = document.getElementById('pstatus'), out = document.getElementById('results'),
      dlg = document.getElementById('confirm'), ctext = document.getElementById('ctext');
  var chosen = [];
  var LABEL = {
    imported: 'Imported',
    skipped_duplicate: 'Skipped: identical content was already imported',
    unsupported: 'Not imported: no parser recognised the format. Choose the log source manually and try again.',
    empty: 'Skipped: empty file',
    error: 'Failed'
  };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function size(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  function refresh() {
    list.innerHTML = chosen.map(function (f, i) {
      return '<li>' + esc(f.name) + ' <span class="muted">' + size(f.size) + '</span> <button type="button" class="btn ghost" data-rm="' + i + '">Remove</button></li>';
    }).join('');
    go.disabled = !chosen.length;
  }
  function add(files) {
    Array.prototype.forEach.call(files, function (f) {
      var dup = chosen.some(function (c) { return c.name === f.name && c.size === f.size && c.lastModified === f.lastModified; });
      if (!dup) chosen.push(f);
    });
    refresh();
  }
  drop.addEventListener('click', function () { input.click(); });
  drop.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
  drop.addEventListener('dragover', function (e) { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', function () { drop.classList.remove('over'); });
  drop.addEventListener('drop', function (e) { e.preventDefault(); drop.classList.remove('over'); add(e.dataTransfer.files); });
  input.addEventListener('change', function () { add(input.files); input.value = ''; });
  list.addEventListener('click', function (e) {
    var b = e.target.closest('[data-rm]');
    if (b) { chosen.splice(+b.dataset.rm, 1); refresh(); }
  });
  document.getElementById('clear').addEventListener('click', function () { chosen = []; refresh(); });

  function fail(msg) {
    bar.classList.remove('busy');
    status.textContent = '';
    out.innerHTML = '<div class="errbox">' + esc(msg) + '</div>';
    go.disabled = !chosen.length;
  }
  function render(data) {
    var counts = {};
    data.results.forEach(function (r) { counts[r.status] = (counts[r.status] || 0) + 1; });
    var h = '<div class="okbox">Finished. ' + Object.keys(counts).map(function (k) { return counts[k] + ' ' + k.replace('_', ' '); }).join(', ') + '.</div>';
    h += '<table><tr><th>File</th><th>Result</th><th>Source</th><th>Events</th><th>Lines</th><th>Not parsed</th><th>SHA-256</th></tr>';
    data.results.forEach(function (r) {
      h += '<tr><td>' + esc(r.filename) + '</td><td>' + esc(LABEL[r.status] || r.status) + (r.error ? '<div class="muted">' + esc(r.error) + '</div>' : '')
        + '</td><td>' + esc(r.source_type || '') + '</td><td>' + esc(r.events == null ? '' : r.events) + '</td><td>' + esc(r.lines == null ? '' : r.lines)
        + '</td><td>' + esc(r.lines_unrecognized == null ? '' : r.lines_unrecognized) + '</td><td class="mono">' + esc((r.sha256 || '').slice(0, 20)) + '</td></tr>';
    });
    h += '</table><p><a href="">Reload to refresh the inventory below</a></p>';
    out.innerHTML = h;
    status.textContent = '';
  }
  function send() {
    var fd = new FormData();
    fd.append('inv_name', document.getElementById('inv_name').value);
    fd.append('source', document.getElementById('source').value);
    fd.append('year', document.getElementById('year').value);
    chosen.forEach(function (f) { fd.append('files', f, f.name); });
    var xhr = new XMLHttpRequest();
    xhr.open('POST', form.dataset.api);
    wrap.hidden = false;
    bar.classList.remove('busy');
    bar.firstElementChild.style.width = '0';
    out.innerHTML = '';
    go.disabled = true;
    status.textContent = 'Uploading...';
    xhr.upload.onprogress = function (e) {
      if (!e.lengthComputable) return;
      var p = Math.round(e.loaded / e.total * 100);
      bar.firstElementChild.style.width = p + '%';
      status.textContent = 'Uploading ' + p + '% (' + size(e.loaded) + ' of ' + size(e.total) + ')';
    };
    xhr.upload.onload = function () {
      bar.firstElementChild.style.width = '';
      bar.classList.add('busy');
      status.textContent = 'Upload complete. The server is hashing, identifying, parsing and storing the files. It does not report progress per file, so this bar only shows that work is running.';
    };
    xhr.onload = function () {
      bar.classList.remove('busy');
      bar.firstElementChild.style.width = '100%';
      var data;
      try { data = JSON.parse(xhr.responseText); } catch (e) { fail('Server error (HTTP ' + xhr.status + '). See the terminal running app.py.'); return; }
      if (xhr.status !== 200 || data.error) { fail(data.error || ('HTTP ' + xhr.status)); return; }
      render(data);
      chosen = [];
      refresh();
    };
    xhr.onerror = function () { fail('Network error. Is app.py still running?'); };
    xhr.send(fd);
  }
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (!chosen.length) return;
    var total = chosen.reduce(function (a, f) { return a + f.size; }, 0);
    ctext.textContent = 'Import ' + chosen.length + ' file(s), ' + size(total) + ', into investigation "' + document.getElementById('inv_name').value
      + '"? Files are hashed and parsed on the server. The files you selected are not modified.';
    if (typeof dlg.showModal === 'function') { dlg.returnValue = ''; dlg.showModal(); }
    else if (window.confirm(ctext.textContent)) send();
  });
  dlg.addEventListener('close', function () { if (dlg.returnValue === 'yes') send(); });
  refresh();
})();