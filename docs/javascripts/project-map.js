// Progress bars of the project map, counted from the state cells of its own tables.
(function () {
  function count(table) {
    var n = { done: 0, doing: 0, todo: 0 };
    table.querySelectorAll("tbody tr td:nth-child(2)").forEach(function (cell) {
      var s = cell.textContent;
      if (s.indexOf("Done") >= 0) n.done++;
      else if (s.indexOf("In progress") >= 0) n.doing++;
      else if (s.indexOf("To do") >= 0) n.todo++;
    });
    return n;
  }
  function row(name, n) {
    var total = n.done + n.doing + n.todo;
    var el = document.createElement("div");
    el.className = "os-map-row";
    var label = document.createElement("span");
    label.textContent = name;
    var bar = document.createElement("span");
    bar.className = "os-map-bar";
    bar.setAttribute("aria-hidden", "true");
    ["done", "doing"].forEach(function (k) {
      var part = document.createElement("i");
      part.className = "os-map-" + k;
      part.style.width = (100 * n[k]) / total + "%";
      bar.appendChild(part);
    });
    var text = document.createElement("span");
    text.textContent = n.done + " of " + total + " done" + (n.doing ? ", " + n.doing + " in progress" : "");
    el.append(label, bar, text);
    return el;
  }
  function render() {
    var box = document.getElementById("os-map-summary");
    if (!box || box.childElementCount) return;
    var all = { done: 0, doing: 0, todo: 0 };
    var rows = [];
    document.querySelectorAll(".md-content h2").forEach(function (h) {
      if (h.id === "now" || h.id === "how-to-update") return;
      var next = h.nextElementSibling;
      var table = next && (next.matches("table") ? next : next.querySelector("table"));
      if (!table) return;
      var n = count(table);
      Object.keys(all).forEach(function (k) { all[k] += n[k]; });
      rows.push(row(h.firstChild.textContent, n));
    });
    if (!rows.length) return;
    var total = row("All areas", all);
    total.classList.add("os-map-total");
    box.append(total, ...rows);
    box.hidden = false;
  }
  if (window.document$) window.document$.subscribe(render);
  else document.addEventListener("DOMContentLoaded", render);
})();
