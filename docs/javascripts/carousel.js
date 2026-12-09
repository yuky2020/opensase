// Home page client screenshot carousel: tabs, swipe/scroll sync, autoplay.
(function () {
  function setup(root) {
    if (root.dataset.ready) return;
    root.dataset.ready = "1";
    var track = root.querySelector(".os-carousel-track");
    var tabs = Array.prototype.slice.call(root.querySelectorAll("[data-slide]"));
    var slides = track.querySelectorAll(".os-slide");
    var current = 0;
    var timer = null;
    var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    function mark(i) {
      current = i;
      tabs.forEach(function (t, j) {
        t.setAttribute("aria-selected", j === i ? "true" : "false");
      });
    }
    function go(i) {
      i = (i + slides.length) % slides.length;
      track.scrollTo({ left: slides[i].offsetLeft - track.offsetLeft, behavior: reduced ? "auto" : "smooth" });
      mark(i);
    }
    function stop() {
      if (timer) clearInterval(timer);
      timer = null;
    }
    function start() {
      if (reduced || timer) return;
      timer = setInterval(function () { go(current + 1); }, 5000);
    }

    tabs.forEach(function (t) {
      t.addEventListener("click", function () { stop(); go(Number(t.dataset.slide)); });
    });
    var raf = 0;
    track.addEventListener("scroll", function () {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(function () {
        var i = Math.round(track.scrollLeft / track.clientWidth);
        if (i !== current && i >= 0 && i < slides.length) mark(i);
      });
    });
    track.addEventListener("keydown", function (e) {
      if (e.key === "ArrowRight") { stop(); go(current + 1); e.preventDefault(); }
      if (e.key === "ArrowLeft") { stop(); go(current - 1); e.preventDefault(); }
    });
    ["pointerdown", "touchstart", "wheel"].forEach(function (ev) {
      track.addEventListener(ev, stop, { passive: true });
    });
    root.addEventListener("mouseenter", stop);
    root.addEventListener("focusin", stop);
    start();
  }

  function init() {
    document.querySelectorAll(".os-carousel").forEach(setup);
  }
  // Material's instant navigation swaps pages without a reload.
  if (window.document$ && window.document$.subscribe) {
    window.document$.subscribe(init);
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
