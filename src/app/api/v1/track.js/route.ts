const TRACKER_SCRIPT = `(function () {
  if (typeof window === "undefined" || window.__tracewardTrackerLoaded) return;
  var script = document.currentScript;
  if (!script) return;
  var key = script.getAttribute("data-key") || "";
  if (!key || key.indexOf("tw_trk_") !== 0) return;
  window.__tracewardTrackerLoaded = true;

  var endpoint = new URL("/api/v1/track", script.src).toString();
  var sid = "";
  try {
    sid = sessionStorage.getItem("_tw_sid") || "";
    if (!sid) {
      sid = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2) + Date.now());
      sessionStorage.setItem("_tw_sid", sid);
    }
  } catch (e) {
    sid = String(Math.random()).slice(2) + Date.now();
  }

  var currentVisitId = "";
  var currentPath = "";
  var pageStartMs = Date.now();

  function send(action, pathVal, durationMs, useBeacon) {
    var payload = JSON.stringify({
      key: key,
      visitId: currentVisitId,
      sessionId: sid,
      action: action,
      path: pathVal,
      referrer: document.referrer || "",
      durationMs: Math.max(0, Math.round(durationMs || 0)),
    });
    if (useBeacon && navigator.sendBeacon) {
      try {
        navigator.sendBeacon(endpoint, new Blob([payload], { type: "application/json" }));
        return;
      } catch (e) {}
    }
    try {
      fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: payload,
        keepalive: true,
        mode: "cors",
      }).catch(function () {});
    } catch (e) {}
  }

  function enterPage() {
    var nextPath = window.location.pathname || "/";
    if (currentVisitId && currentPath && currentPath !== nextPath) {
      send("leave", currentPath, Date.now() - pageStartMs, true);
    }
    currentPath = nextPath;
    currentVisitId = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2) + Date.now());
    pageStartMs = Date.now();
    send("enter", currentPath, 0, false);
  }

  enterPage();

  setInterval(function () {
    if (document.visibilityState === "visible" && currentVisitId) {
      send("heartbeat", currentPath, Date.now() - pageStartMs, false);
    }
  }, 15000);

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden" && currentVisitId) {
      send("leave", currentPath, Date.now() - pageStartMs, true);
    }
  });
  window.addEventListener("pagehide", function () {
    if (currentVisitId) send("leave", currentPath, Date.now() - pageStartMs, true);
  });

  var origPush = history.pushState;
  history.pushState = function () {
    origPush.apply(this, arguments);
    setTimeout(enterPage, 0);
  };
  window.addEventListener("popstate", function () {
    setTimeout(enterPage, 0);
  });
})();`;

export function GET() {
  return new Response(TRACKER_SCRIPT, {
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
}
