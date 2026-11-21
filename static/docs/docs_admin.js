/* /docs admin: drag-and-drop ordering, editor toolbar + live preview, photo resize, confirmations. */
(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var csrf = ($('[name=csrfmiddlewaretoken]') || {}).value || '';

  /* ---------- confirmations ---------- */
  document.addEventListener('submit', function (e) {
    var form = e.target, btn = e.submitter;
    var msg = (btn && btn.getAttribute('data-confirm')) || form.getAttribute('data-confirm');
    if (msg && !confirm(msg)) e.preventDefault();
  }, true);

  /* ---------- reorder: drag and drop + ↑/↓ buttons (keyboard friendly) ---------- */
  $$('.dx-sortable').forEach(function (list) {
    var url = list.getAttribute('data-reorder-url'), dragged = null;
    function save() {
      var ids = $$(':scope > [data-id]', list).map(function (li) { return li.getAttribute('data-id'); });
      fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf }, body: JSON.stringify({ ids: ids }) })
        .then(function (r) { if (!r.ok) throw new Error(); flash(list, 'Order saved'); })
        .catch(function () { flash(list, 'Could not save the order — reload and try again', true); });
    }
    list.addEventListener('dragstart', function (e) {
      dragged = e.target.closest('[data-id]'); if (!dragged) return;
      dragged.classList.add('is-dragging'); e.dataTransfer.effectAllowed = 'move';
    });
    list.addEventListener('dragend', function () {
      if (dragged) dragged.classList.remove('is-dragging');
      $$('.is-over', list).forEach(function (el) { el.classList.remove('is-over'); });
      dragged = null; save();
    });
    list.addEventListener('dragover', function (e) {
      var over = e.target.closest('[data-id]');
      if (!dragged || !over || over === dragged || over.parentElement !== list) return;
      e.preventDefault();
      var r = over.getBoundingClientRect(), after = e.clientY > r.top + r.height / 2;
      list.insertBefore(dragged, after ? over.nextSibling : over);
    });
    list.addEventListener('click', function (e) {
      var b = e.target.closest('[data-move]'); if (!b) return;
      var li = b.closest('[data-id]');
      if (b.getAttribute('data-move') === 'up' && li.previousElementSibling) list.insertBefore(li, li.previousElementSibling);
      else if (b.getAttribute('data-move') === 'down' && li.nextElementSibling) list.insertBefore(li.nextElementSibling, li);
      else return;
      b.focus(); save();
    });
  });
  function flash(near, text, bad) {
    var p = document.createElement('p');
    p.className = 'dx-alert ' + (bad ? 'dx-alert-error' : 'dx-alert-success'); p.setAttribute('role', 'status'); p.textContent = text;
    near.parentElement.insertBefore(p, near); setTimeout(function () { p.remove(); }, 2000);
  }

  /* ---------- team photos: centre-crop to a square, resize to 320×320 JPEG in the browser ---------- */
  $$('[data-photo-form]').forEach(function (form) {
    var file = $('[data-photo-input]', form), hidden = $('[name=photo_data]', form), status = $('.dx-photo-status', form);
    if (!file) return;
    file.addEventListener('change', function () {
      var f = file.files && file.files[0]; hidden.value = '';
      if (!f) return;
      if (!/^image\//.test(f.type)) { alert('Choose an image file.'); file.value = ''; return; }
      var img = new Image(), url = URL.createObjectURL(f);
      img.onload = function () {
        var side = Math.min(img.naturalWidth, img.naturalHeight), size = 320;
        var c = document.createElement('canvas'); c.width = c.height = size;
        var ctx = c.getContext('2d');
        ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, size, size);  // transparent PNGs get a clean background
        ctx.drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, size, size);
        hidden.value = c.toDataURL('image/jpeg', 0.86);
        URL.revokeObjectURL(url);
        if (status) status.textContent = 'Photo ready (' + Math.round(hidden.value.length * 0.75 / 1024) + ' KB)';
      };
      img.onerror = function () { alert('That image could not be read. Try a JPG or PNG.'); file.value = ''; };
      img.src = url;
    });
  });

  /* ---------- editor ---------- */
  var ta = $('#dx-body'), preview = $('#dx-preview');
  if (!ta) return;
  var SNIPPETS = {
    bold: ['**', '**', 'bold text'], italic: ['_', '_', 'italic text'], code: ['`', '`', 'code'],
    h3: ['\n### ', '\n', 'Heading'], ul: ['\n- ', '\n', 'List item'], ol: ['\n1. ', '\n', 'List item'],
    quote: ['\n> ', '\n', 'Quote'], link: ['[', '](https://)', 'link text'],
    table: ['\n| Column | Column |\n|---|---|\n| ', ' | value |\n', 'value'],
    diagram: ['\n```mermaid\nflowchart LR\n  A[', '] --> B[Next step]\n```\n', 'Start']
  };
  function wrap(kind) {
    var s = SNIPPETS[kind]; if (!s) return;
    var a = ta.selectionStart, b = ta.selectionEnd, sel = ta.value.slice(a, b) || s[2];
    ta.setRangeText(s[0] + sel + s[1], a, b, 'end');
    ta.selectionStart = a + s[0].length; ta.selectionEnd = ta.selectionStart + sel.length;
    ta.focus(); schedule();
  }
  $$('[data-md]').forEach(function (b) { b.addEventListener('click', function () { wrap(b.getAttribute('data-md')); }); });
  ta.addEventListener('keydown', function (e) {
    if (!(e.ctrlKey || e.metaKey)) return;
    var k = e.key.toLowerCase();
    if (k === 'b') { e.preventDefault(); wrap('bold'); }
    else if (k === 'i') { e.preventDefault(); wrap('italic'); }
    else if (k === 'k') { e.preventDefault(); wrap('link'); }
    else if (k === 's') { e.preventDefault(); var d = $('button[value=draft]'); if (d) d.click(); }
  });
  var dirty = false;
  ta.addEventListener('input', function () { dirty = true; schedule(); });
  $('#dx-editor-form').addEventListener('submit', function () { dirty = false; });
  window.addEventListener('beforeunload', function (e) { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

  var timer = null, seq = 0;
  function schedule() { clearTimeout(timer); timer = setTimeout(render, 350); }
  function render() {
    var my = ++seq, body = new URLSearchParams({ body: ta.value });
    fetch(ta.getAttribute('data-preview-url'), { method: 'POST', headers: { 'X-CSRFToken': csrf }, body: body })
      .then(function (r) { return r.json(); })
      .then(function (d) { if (my === seq) preview.innerHTML = d.html; })  // server-sanitized HTML
      .catch(function () {});
  }
})();
