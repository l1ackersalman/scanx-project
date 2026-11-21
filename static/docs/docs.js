/* /docs public page: search, scroll-spy, present mode, copy links, lazy Mermaid diagrams. */
(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var sections = $$('.dx-section');

  /* ---------- toast + copy ---------- */
  var toast = $('#dx-toast'), toastTimer;
  function say(msg) {
    if (!toast) return;
    toast.textContent = msg; toast.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { toast.hidden = true; }, 1800);
  }
  function copy(text) {
    var done = function () { say('Link copied'); };
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, function () { prompt('Copy this link:', text); }); }
    else { prompt('Copy this link:', text); }
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-copy]');
    if (b) { copy(b.getAttribute('data-copy')); var m = b.closest('details'); if (m) m.open = false; return; }
    var a = e.target.closest('[data-copy-anchor]');
    if (a) { e.preventDefault(); history.replaceState(null, '', a.getAttribute('href')); copy(location.href); }
  });

  /* ---------- theme ---------- */
  var themeBtn = $('#dx-theme');
  if (themeBtn) themeBtn.addEventListener('click', function () {
    var light = document.documentElement.getAttribute('data-theme') !== 'light';
    if (light) document.documentElement.setAttribute('data-theme', 'light'); else document.documentElement.removeAttribute('data-theme');
    try { localStorage.setItem('sx-theme', light ? 'light' : 'dark'); } catch (e) {}
    renderDiagrams(true);
  });

  /* ---------- scroll spy ---------- */
  var tocLinks = {};
  $$('[data-toc]').forEach(function (a) { tocLinks[a.getAttribute('data-toc')] = a; });
  if ('IntersectionObserver' in window && sections.length) {
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        Object.keys(tocLinks).forEach(function (k) { tocLinks[k].classList.remove('is-active'); });
        var l = tocLinks[en.target.id]; if (l) l.classList.add('is-active');
      });
    }, { rootMargin: '-20% 0px -70% 0px' });
    sections.forEach(function (s) { spy.observe(s); });
  }

  /* ---------- search ---------- */
  var input = $('#dx-search'), box = $('#dx-results');
  var index = sections.map(function (s) {
    var h = $('h2', s);
    return { id: s.id, title: h ? h.textContent.trim() : s.id, text: s.textContent.replace(/\s+/g, ' ').trim() };
  });
  function esc(t) { return t.replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function mark(t, q) {
    var i = t.toLowerCase().indexOf(q); if (i < 0) return esc(t);
    return esc(t.slice(0, i)) + '<mark>' + esc(t.slice(i, i + q.length)) + '</mark>' + esc(t.slice(i + q.length));
  }
  function search(q) {
    q = q.trim().toLowerCase();
    Object.keys(tocLinks).forEach(function (k) { tocLinks[k].classList.remove('is-dim'); });
    if (q.length < 2) { box.hidden = true; box.innerHTML = ''; return; }
    var hits = [];
    index.forEach(function (it) {
      var inTitle = it.title.toLowerCase().indexOf(q) >= 0, pos = it.text.toLowerCase().indexOf(q);
      if (inTitle || pos >= 0) hits.push({ it: it, score: inTitle ? 0 : 1, pos: pos });
    });
    hits.sort(function (a, b) { return a.score - b.score; });
    Object.keys(tocLinks).forEach(function (k) { if (!hits.some(function (h) { return h.it.id === k; })) tocLinks[k].classList.add('is-dim'); });
    box.innerHTML = hits.length ? hits.slice(0, 12).map(function (h, n) {
      var start = Math.max(0, h.pos - 50), snip = h.pos >= 0 ? (start ? '…' : '') + h.it.text.slice(start, h.pos + 90) + '…' : '';
      return '<a href="#' + h.it.id + '" role="option"' + (n === 0 ? ' aria-selected="true"' : '') + '>' + mark(h.it.title, q) + (snip ? '<small>' + mark(snip, q) + '</small>' : '') + '</a>';
    }).join('') : '<div class="dx-empty">No matches for “' + esc(q) + '”</div>';
    box.hidden = false;
  }
  if (input) {
    input.addEventListener('input', function () { search(input.value); });
    input.addEventListener('keydown', function (e) {
      var opts = $$('a', box), cur = opts.findIndex(function (o) { return o.getAttribute('aria-selected') === 'true'; });
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault(); if (!opts.length) return;
        var nx = (cur + (e.key === 'ArrowDown' ? 1 : -1) + opts.length) % opts.length;
        opts.forEach(function (o, i) { o.setAttribute('aria-selected', i === nx ? 'true' : 'false'); });
        opts[nx].scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'Enter' && cur >= 0) { e.preventDefault(); opts[cur].click(); }
      else if (e.key === 'Escape') { input.value = ''; search(''); input.blur(); }
    });
    box.addEventListener('click', function (e) { if (e.target.closest('a')) { box.hidden = true; } });
    document.addEventListener('click', function (e) { if (!e.target.closest('.dx-search')) box.hidden = true; });
    document.addEventListener('keydown', function (e) {
      if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); input.focus(); }
    });
  }

  /* ---------- present mode: pitch sections as slides ---------- */
  var slides = [$('.dx-hero')].concat($$('.dx-section[data-group="pitch"]')).filter(Boolean);
  var bar = $('.dx-present-bar'), count = $('#dx-present-count'), cur = 0;
  function show(i) {
    cur = Math.max(0, Math.min(slides.length - 1, i));
    slides.forEach(function (s, n) { s.classList.toggle('is-slide', n === cur); });
    if (count) count.textContent = (cur + 1) + ' / ' + slides.length;
  }
  function present(on) {
    document.body.classList.toggle('dx-present', on);
    if (bar) bar.hidden = !on;
    if (on) { show(0); renderDiagrams(); if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(function () {}); }
    else { slides.forEach(function (s) { s.classList.remove('is-slide'); }); if (document.fullscreenElement) document.exitFullscreen().catch(function () {}); }
  }
  var pbtn = $('#dx-present');
  if (pbtn) pbtn.addEventListener('click', function () { present(true); });
  if (bar) bar.addEventListener('click', function (e) {
    var b = e.target.closest('[data-present]'); if (!b) return;
    var a = b.getAttribute('data-present');
    if (a === 'next') show(cur + 1); else if (a === 'prev') show(cur - 1); else present(false);
  });
  document.addEventListener('keydown', function (e) {
    if (!document.body.classList.contains('dx-present')) return;
    if (e.key === 'ArrowRight' || e.key === 'PageDown' || e.key === ' ') { e.preventDefault(); show(cur + 1); }
    else if (e.key === 'ArrowLeft' || e.key === 'PageUp') { e.preventDefault(); show(cur - 1); }
    else if (e.key === 'Escape') present(false);
  });

  /* ---------- Mermaid diagrams (loaded only when a diagram is near the screen) ---------- */
  var MERMAID = 'https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.min.js';
  var blocks = $$('code.language-mermaid').map(function (code) {
    var pre = code.parentElement, div = document.createElement('div');
    div.className = 'dx-diagram'; div.setAttribute('data-src', code.textContent); div.setAttribute('role', 'img');
    div.setAttribute('aria-label', 'Diagram');
    div.appendChild(pre.cloneNode(true));
    pre.replaceWith(div);
    return div;
  });
  var loading = null;
  function loadMermaid() {
    if (window.mermaid) return Promise.resolve(window.mermaid);
    if (loading) return loading;
    loading = new Promise(function (ok, fail) {
      var s = document.createElement('script'); s.src = MERMAID; s.async = true;
      s.onload = function () { ok(window.mermaid); }; s.onerror = fail;
      document.head.appendChild(s);
    });
    return loading;
  }
  var rendered = false;
  function renderDiagrams(force) {
    if (!blocks.length || (rendered && !force)) return Promise.resolve();
    rendered = true;
    return loadMermaid().then(function (m) {
      var light = window.__docsPrint || document.documentElement.getAttribute('data-theme') === 'light';
      m.initialize({ startOnLoad: false, securityLevel: 'strict', theme: light ? 'neutral' : 'dark', fontFamily: 'Inter, sans-serif' });
      return Promise.all(blocks.map(function (div, i) {
        return m.render('dx-mmd-' + i + '-' + Date.now(), div.getAttribute('data-src')).then(function (r) { div.innerHTML = r.svg; })
          .catch(function () { /* keep the code visible if a diagram has a syntax error */ });
      }));
    }).catch(function () { /* offline: the diagram source stays readable */ });
  }
  if (!blocks.length) { window.__docsReady = true; }
  else if (window.__docsPrint || !('IntersectionObserver' in window)) { renderDiagrams().then(function () { window.__docsReady = true; }); }
  else {
    var io = new IntersectionObserver(function (entries) {
      if (entries.some(function (e) { return e.isIntersecting; })) { io.disconnect(); renderDiagrams().then(function () { window.__docsReady = true; }); }
    }, { rootMargin: '600px 0px' });
    blocks.forEach(function (b) { io.observe(b); });
  }
  window.addEventListener('beforeprint', function () { renderDiagrams(); });
})();
