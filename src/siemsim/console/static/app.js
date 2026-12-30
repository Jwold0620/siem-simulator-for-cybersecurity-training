// The console works without JavaScript; this only enhances it: it reports the browser's time zone once (so
// Splunk Web shows times the trainee expects) and ticks the shift countdown in the top bar.
(function () {
  function captureTimezone() {
    try {
      if (localStorage.getItem("siemsim.tz.sent")) return;
      var tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if (!tz) return;
      fetch("/settings/timezone", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tz: tz, explicit: "false" })
      }).then(function () { localStorage.setItem("siemsim.tz.sent", "1"); }).catch(function () {});
    } catch (e) { /* no Intl or storage available: skip */ }
  }

  function tickCountdown() {
    var el = document.querySelector("[data-shift-ends]");
    if (!el) return;
    var ends = parseFloat(el.getAttribute("data-shift-ends")) * 1000;
    var handle;
    function render() {
      var left = Math.max(0, Math.round((ends - Date.now()) / 1000));
      var m = Math.floor(left / 60), s = left % 60;
      el.textContent = left <= 0 ? "shift over" : m + "m " + (s < 10 ? "0" : "") + s + "s left";
      if (left <= 0 && handle) { clearInterval(handle); }
    }
    render();
    handle = setInterval(render, 1000);
  }

  document.addEventListener("DOMContentLoaded", function () { captureTimezone(); tickCountdown(); });
})();
