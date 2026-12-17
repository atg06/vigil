(function () {
  var q = document.getElementById('q'), sev = document.getElementById('sev');
  var chips = document.getElementById('chips'), count = document.getElementById('count');
  var mod = '';
  function apply() {
    var term = q.value.toLowerCase().trim(), s = sev.value, shown = 0;
    var items = document.querySelectorAll('#cardview .item');
    items.forEach(function (el) {
      var ok = (!s || el.dataset.sev === s) && (!mod || el.dataset.mod === mod) &&
        (!term || el.dataset.q.indexOf(term) !== -1);
      el.style.display = ok ? '' : 'none';
      if (ok) shown++;
    });
    document.querySelectorAll('#tableview .item').forEach(function (el) {
      var ok = (!s || el.dataset.sev === s) && (!mod || el.dataset.mod === mod) &&
        (!term || el.dataset.q.indexOf(term) !== -1);
      el.style.display = ok ? '' : 'none';
    });
    count.textContent = shown + '/' + count.dataset.total + ' ' + count.dataset.label;
  }
  q.addEventListener('input', apply);
  sev.addEventListener('change', apply);
  chips.addEventListener('click', function (e) {
    var b = e.target.closest('.chip'); if (!b) return;
    chips.querySelectorAll('.chip').forEach(function (c) { c.classList.remove('active'); });
    b.classList.add('active'); mod = b.dataset.mod; apply();
  });
  function view(v) {
    document.body.className = 'view-' + v;
    document.getElementById('vcards').classList.toggle('active', v === 'cards');
    document.getElementById('vtable').classList.toggle('active', v === 'table');
  }
  document.getElementById('vcards').addEventListener('click', function () { view('cards'); });
  document.getElementById('vtable').addEventListener('click', function () { view('table'); });
  document.addEventListener('click', function (e) {
    var b = e.target.closest('.copy'); if (!b) return;
    e.preventDefault();
    var pre = b.parentNode.nextElementSibling, text = pre ? pre.textContent : '';
    var done = function () { b.textContent = b.dataset.copied; setTimeout(function () { b.textContent = b.dataset.label; }, 1200); };
    if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, done); }
    else { var t = document.createElement('textarea'); t.value = text; document.body.appendChild(t); t.select(); try { document.execCommand('copy'); } catch (x) {} document.body.removeChild(t); done(); }
  });
  window.addEventListener("beforeprint", function () { document.querySelectorAll("details.f").forEach(function (d) { d.open = true; }); });
  apply();
})();
