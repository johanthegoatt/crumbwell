// Crumbwell page glue: read the box, run the engine in core.js on each
// Set-Cookie line, and lay every cookie out in its own card: a field-by-field
// breakdown and the flags. All the parsing and the rules live in core.js. The
// cookie never leaves the page; the page is served with a Content-Security-Policy
// that blocks every network connection, so there is nowhere for it to go.
(function () {
  "use strict";
  var C = window.Crumbwell;
  var $ = function (id) { return document.getElementById(id); };
  var box = $("line");
  var results = $("results");
  var count = $("count");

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

  function breakdownRows(r) {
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
    return rows.map(function (row) {
      return "<dt>" + esc(row[0]) + "</dt><dd>" + row[1] + "</dd>";
    }).join("");
  }

  function warningsHtml(warnings) {
    var real = warnings.filter(function (w) { return w.level !== "info"; });
    var order = { high: 0, warn: 1, info: 2 };
    var sorted = warnings.slice().sort(function (a, b) { return order[a.level] - order[b.level]; });
    var clear = real.length === 0
      ? '<p class="allclear">Nothing to flag. This cookie is set about as tightly as it gets.</p>' : "";
    var items = sorted.map(function (w) {
      var label = w.level === "high" ? "Risk" : (w.level === "warn" ? "Heads up" : "Note");
      return '<li class="w w-' + w.level + '"><span class="wtag">' + label + "</span>" + esc(w.text) + "</li>";
    }).join("");
    return clear + (items ? '<ul class="warnings">' + items + "</ul>" : "");
  }

  // One card for one cookie: a header row with the name and verdict, the
  // breakdown, and the flags.
  function buildCard(r) {
    var st = STATUS[r.status] || STATUS.unreadable;
    var title = r.ok ? esc(r.name) : "Unreadable line";
    var head = '<div class="card-head"><span class="card-name"><code>' + title + "</code></span>" +
      '<span class="status ' + st.cls + '">' + esc(st.text) + "</span></div>";
    var body = r.ok
      ? '<div class="two"><div class="half"><h2>The cookie</h2><dl class="breakdown">' + breakdownRows(r) +
        '</dl></div><div class="half"><h2>Flags</h2>' + warningsHtml(r.warnings) + "</div></div>"
      : '<div class="half"><h2>Flags</h2>' + warningsHtml(r.warnings) + "</div>";
    return '<section class="panel card">' + head + body + "</section>";
  }

  function run() {
    var list = C.inspectAll(box.value);
    if (!list.length) {
      results.innerHTML = "";
      count.hidden = true;
      if (window.Crumb) window.Crumb.context("start");
      return;
    }
    results.innerHTML = list.map(buildCard).join("");
    count.hidden = list.length < 2;
    if (list.length >= 2) count.textContent = list.length + " cookies";

    if (window.Crumb) {
      var anyHigh = list.some(function (r) { return r.warnings.some(function (w) { return w.level === "high"; }); });
      var anyBad = list.some(function (r) { return !r.ok; });
      var mood = anyBad ? "puzzled" : (anyHigh ? "worried" : "happy");
      window.Crumb.context(anyBad ? "bad" : (anyHigh ? "warn" : "ok"));
      window.Crumb.react(mood);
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
  $("sample-many").addEventListener("click", function () {
    box.value = [
      "__Host-session=7f3a9c2e; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=86400",
      "csrf=9a1b2c; Path=/; Secure; SameSite=Strict",
      "theme=dark; Path=/; Max-Age=31536000",
      "track=u123; Domain=.example.com; SameSite=None"
    ].join("\n");
    run(); box.focus();
  });
  $("clear").addEventListener("click", function () { box.value = ""; run(); box.focus(); });

  run();
})();
