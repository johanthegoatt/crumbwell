// Crumbwell page glue: read the box, run the engine in core.js, lay the cookie
// out field by field, show which on/off flags are set, and list the warnings.
// All the parsing and the rules live in core.js. The cookie never leaves the
// page; the page is served with a Content-Security-Policy that blocks every
// network connection, so there is nowhere for it to go.
(function () {
  "use strict";
  var C = window.Crumbwell;
  var $ = function (id) { return document.getElementById(id); };
  var box = $("line");
  var statusBox = $("status");
  var breakdown = $("breakdown");
  var warnBox = $("warnings");
  var allClear = $("allclear");

  function esc(s) {
    return String(s).replace(/[&<>]/g, function (c) {
      return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c];
    });
  }

  var STATUS = {
    persistent: { cls: "s-ok", text: "Persistent cookie", mood: "happy", ctx: "ok" },
    session: { cls: "s-info", text: "Session cookie", mood: "calm", ctx: "ok" },
    expired: { cls: "s-warn", text: "Deletes the cookie", mood: "worried", ctx: "warn" },
    unreadable: { cls: "s-bad", text: "Could not read it", mood: "puzzled", ctx: "bad" }
  };

  // The three on/off flags, shown as set or not so the important ones are visible
  // at a glance even when they are missing.
  function flagsRow(parsed) {
    var flags = [
      { key: "secure", label: "Secure" },
      { key: "httponly", label: "HttpOnly" },
      { key: "partitioned", label: "Partitioned" }
    ];
    return flags.map(function (f) {
      var on = Object.prototype.hasOwnProperty.call(parsed.attrMap, f.key);
      return '<span class="' + (on ? "tag-on" : "tag-off") + '">' + esc(f.label) + (on ? "" : " off") + "</span>";
    }).join("");
  }

  function lifeText(r) {
    var life = r.life;
    if (!life) return "";
    if (life.kind === "session") return "Session cookie, gone when the browser closes.";
    if (life.expired) {
      return "Already expired (" + (life.source === "Max-Age"
        ? "Max-Age " + life.maxAgeSeconds
        : C.formatUTC(life.atMs)) + "), so this line deletes the cookie.";
    }
    return "Expires " + C.formatUTC(life.atMs) + " (" + C.relTime(life.atMs - Date.now()) + "), set by " + life.source + ".";
  }

  function renderBreakdown(r) {
    var p = r.parsed;
    var rows = [];
    rows.push(["Name", "<code>" + esc(p.name) + "</code>" + (r.prefix ? ' <span class="tag-off">' + esc(r.prefix) + " prefix</span>" : "")]);
    rows.push(["Value", p.value === "" ? "<em>(empty)</em>" : "<code>" + esc(p.value) + "</code>"]);
    rows.push(["Flags", '<span class="flags-on">' + flagsRow(p) + "</span>"]);
    rows.push(["SameSite", esc(r.sameSite.value) + (r.sameSite.explicit ? "" : " (default)")]);
    var domain = p.attrMap.domain ? p.attrMap.domain.value : null;
    rows.push(["Scope", domain ? "<code>" + esc(domain) + "</code> and its subdomains" : "this exact host (no Domain)"]);
    rows.push(["Path", p.attrMap.path ? "<code>" + esc(p.attrMap.path.value) + "</code>" : "/ (default)"]);
    rows.push(["Lifetime", esc(lifeText(r))]);
    rows.push(["Size", r.nameValueBytes + " bytes (name + value)"]);

    breakdown.innerHTML = rows.map(function (row) {
      return "<dt>" + esc(row[0]) + "</dt><dd>" + row[1] + "</dd>";
    }).join("");
    breakdown.hidden = false;
  }

  function renderWarnings(warnings) {
    var real = warnings.filter(function (w) { return w.level !== "info"; });
    var order = { high: 0, warn: 1, info: 2 };
    var sorted = warnings.slice().sort(function (a, b) { return order[a.level] - order[b.level]; });
    if (!warnings.length) { warnBox.hidden = true; allClear.hidden = false; return; }
    // The all-clear line shows when nothing above a neutral note was raised.
    allClear.hidden = real.length > 0;
    warnBox.innerHTML = sorted.map(function (w) {
      var label = w.level === "high" ? "Risk" : (w.level === "warn" ? "Heads up" : "Note");
      return '<li class="w w-' + w.level + '"><span class="wtag">' + label + "</span>" + esc(w.text) + "</li>";
    }).join("");
    warnBox.hidden = false;
  }

  function clearOut() {
    statusBox.hidden = true;
    breakdown.hidden = true; breakdown.innerHTML = "";
    warnBox.hidden = true; warnBox.innerHTML = "";
    allClear.hidden = true;
  }

  function run() {
    var raw = box.value.trim();
    if (raw === "") { clearOut(); if (window.Crumb) window.Crumb.context("start"); return; }

    var r = C.inspect(raw);
    var st = STATUS[r.status] || STATUS.unreadable;
    statusBox.className = "status " + st.cls;
    statusBox.textContent = st.text;
    statusBox.hidden = false;

    if (r.ok) {
      renderBreakdown(r);
    } else {
      breakdown.hidden = true;
    }
    renderWarnings(r.warnings);

    if (window.Crumb) {
      // A high-risk flag pulls the mood to worried even on a readable cookie.
      var worst = r.warnings.some(function (w) { return w.level === "high"; }) ? "worried" : st.mood;
      window.Crumb.context(st.ctx === "ok" && worst === "worried" ? "warn" : st.ctx);
      window.Crumb.react(worst);
    }
  }

  box.addEventListener("input", run);

  $("sample").addEventListener("click", function () {
    box.value = "__Host-session=7f3a9c2e; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=86400";
    run(); box.focus();
  });
  $("sample-bad").addEventListener("click", function () {
    box.value = "Set-Cookie: track=u123; Domain=.example.com; SameSite=None; Partitioned; Expires=Wed, 09 Jun 2021 10:18:14 GMT";
    run(); box.focus();
  });
  $("clear").addEventListener("click", function () { box.value = ""; clearOut(); box.focus(); if (window.Crumb) window.Crumb.context("start"); });

  clearOut();
})();
