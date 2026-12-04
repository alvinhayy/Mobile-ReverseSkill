/* Mobile-ReverseSkill docs — client behaviour (no framework). */
(function () {
  var ROOT = window.MRE_ROOT || "";

  /* ---- theme ---- */
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("mre-theme");
    if (saved) root.setAttribute("data-theme", saved);
    else if (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches)
      root.setAttribute("data-theme", "dark");
  } catch (e) {}
  var tb = document.getElementById("themeBtn");
  if (tb) tb.addEventListener("click", function () {
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("mre-theme", next); } catch (e) {}
  });

  /* ---- mobile sidebar ---- */
  var burger = document.getElementById("burger"), sb = document.getElementById("sidebar");
  if (burger && sb) {
    burger.addEventListener("click", function () { sb.classList.toggle("open"); });
    document.addEventListener("click", function (e) {
      if (sb.classList.contains("open") && !sb.contains(e.target) && e.target !== burger)
        sb.classList.remove("open");
    });
  }

  /* ---- copy buttons on code blocks ---- */
  document.querySelectorAll(".md .highlight, .md > pre").forEach(function (block) {
    var pre = block.matches("pre") ? block : block.querySelector("pre");
    if (!pre) return;
    var btn = document.createElement("button");
    btn.className = "copybtn"; btn.textContent = "copy"; btn.type = "button";
    btn.addEventListener("click", function () {
      var code = pre.innerText;
      try {
        navigator.clipboard.writeText(code).then(function () {
          btn.textContent = "copied ✓";
          setTimeout(function () { btn.textContent = "copy"; }, 1400);
        }).catch(function () { btn.textContent = "failed"; });
      } catch (e) { btn.textContent = "failed"; }
    });
    block.appendChild(btn);
  });

  /* ---- TOC scroll-spy ---- */
  var tocLinks = [].slice.call(document.querySelectorAll(".toc a"));
  if (tocLinks.length) {
    var targets = tocLinks.map(function (a) {
      var id = a.getAttribute("href").split("#")[1];
      return id ? document.getElementById(id) : null;
    });
    var spy = function () {
      var y = window.scrollY + 90, idx = -1;
      targets.forEach(function (t, i) { if (t && t.offsetTop <= y) idx = i; });
      tocLinks.forEach(function (a, i) { a.classList.toggle("on", i === idx); });
    };
    window.addEventListener("scroll", spy, { passive: true }); spy();
  }

  /* ---- search ---- */
  var input = document.getElementById("q"), panel = document.getElementById("results");
  var idx = null, sel = -1, items = [];
  var SEARCH_URL = window.MRE_SEARCH || (ROOT + "search.json");
  function load(cb) {
    if (idx) return cb();
    fetch(SEARCH_URL).then(function (r) { return r.json(); })
      .then(function (d) { idx = d; cb(); }).catch(function () { idx = []; cb(); });
  }
  function esc(s){return s.replace(/[&<>]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;"}[c];});}
  function render(q) {
    if (!q) { panel.hidden = true; panel.innerHTML = ""; return; }
    var ql = q.toLowerCase(), out = [];
    for (var i = 0; i < idx.length && out.length < 12; i++) {
      var p = idx[i];
      var hay = (p.t + " " + p.s + " " + p.x).toLowerCase();
      if (hay.indexOf(ql) === -1) continue;
      var pos = p.x.toLowerCase().indexOf(ql);
      var snip = pos >= 0 ? p.x.slice(Math.max(0, pos - 30), pos + 60) : p.x.slice(0, 90);
      out.push('<a href="' + ROOT + p.u + '"><div class="rt">' + esc(p.t) +
        '</div><div class="rs">' + esc(p.s) + '</div><div class="rx">…' + esc(snip) + '…</div></a>');
    }
    panel.innerHTML = out.length ? out.join("") : '<div class="empty">No matches</div>';
    panel.hidden = false; items = [].slice.call(panel.querySelectorAll("a")); sel = -1;
  }
  if (input && panel) {
    input.addEventListener("input", function () { load(function () { render(input.value.trim()); }); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "Escape") { panel.hidden = true; input.blur(); return; }
      if (!items.length) return;
      if (e.key === "ArrowDown") { e.preventDefault(); sel = (sel + 1) % items.length; }
      else if (e.key === "ArrowUp") { e.preventDefault(); sel = (sel - 1 + items.length) % items.length; }
      else if (e.key === "Enter" && sel >= 0) { window.location = items[sel].href; return; }
      else return;
      items.forEach(function (a, i) { a.classList.toggle("sel", i === sel); });
    });
    document.addEventListener("click", function (e) {
      if (!panel.contains(e.target) && e.target !== input) panel.hidden = true;
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "/" && document.activeElement !== input) { e.preventDefault(); input.focus(); }
    });
  }
})();
