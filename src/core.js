// Crumbwell core: take a Set-Cookie header line, pull it apart into the cookie's
// name, value and attributes, work out when (and whether) it expires, and flag
// the settings that bite. No DOM and no network in here, so the same file runs in
// the page and under `node --test`.
//
// A Set-Cookie line looks like this:
//
//     Set-Cookie: sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600
//
// The first pair (sid=abc123) is the cookie itself. Everything after a semicolon
// is an attribute: some carry a value (Path, Domain, Expires, Max-Age, SameSite,
// Priority), some are on/off flags (Secure, HttpOnly, Partitioned). Attribute
// names are matched without case. The rules Crumbwell checks come from RFC 6265,
// the cookie-prefixes and layered-cookies drafts, and the browsers' own
// behaviour (SameSite=None needs Secure; __Host-/__Secure- prefixes; CHIPS).
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Crumbwell = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // Attributes that stand on their own with no value.
  var FLAG_ATTRS = { secure: "Secure", httponly: "HttpOnly", partitioned: "Partitioned" };
  // Attributes that carry a value, mapped to their tidy spelling.
  var VALUE_ATTRS = {
    domain: "Domain", path: "Path", expires: "Expires",
    "max-age": "Max-Age", samesite: "SameSite", priority: "Priority"
  };

  function byteLength(str) {
    // UTF-8 byte count without needing TextEncoder, so it is the same in Node and
    // the page. Cookies are nearly always ASCII, but a value can hold more.
    var n = 0;
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
      else n += 3;
    }
    return n;
  }

  // RFC 6265 is strict about which characters a cookie name and value may hold,
  // and browsers enforce it quietly: a cookie whose name has an illegal character
  // is dropped, and a value is cut off or dropped. So a line that looks fine can
  // simply never set the cookie. These helpers find the first offending character.

  // Characters a cookie name may not contain: the RFC 2616 separators, plus space
  // and tab. A name is otherwise any visible ASCII character.
  var NAME_SEPARATORS = "()<>@,;:\\\"/[]?={} \t";

  function describeChar(ch) {
    var code = ch.charCodeAt(0);
    if (ch === " ") return "a space";
    if (ch === "\t") return "a tab";
    if (code < 0x20 || code === 0x7f) return "a control character (0x" + code.toString(16) + ")";
    if (code > 0x7f) return "a non-ASCII character (" + ch + ")";
    return "a '" + ch + "'";
  }

  function badNameChar(name) {
    for (var i = 0; i < name.length; i++) {
      var ch = name[i], code = ch.charCodeAt(0);
      if (code < 0x21 || code > 0x7e || NAME_SEPARATORS.indexOf(ch) !== -1) return ch;
    }
    return null;
  }

  function badValueChar(value) {
    // A value may optionally be wrapped in one pair of double quotes; the quotes
    // themselves are allowed there, so strip a matching pair before checking.
    var v = value;
    if (v.length >= 2 && v.charAt(0) === "\"" && v.charAt(v.length - 1) === "\"") v = v.slice(1, -1);
    for (var i = 0; i < v.length; i++) {
      var code = v.charCodeAt(i);
      // cookie-octet: 0x21, 0x23-0x2B, 0x2D-0x3A, 0x3C-0x5B, 0x5D-0x7E. That rules
      // out space, double quote, comma, semicolon, backslash, control and DEL.
      var okChar = code === 0x21 || (code >= 0x23 && code <= 0x2b) || (code >= 0x2d && code <= 0x3a) ||
        (code >= 0x3c && code <= 0x5b) || (code >= 0x5d && code <= 0x7e);
      if (!okChar) return v.charAt(i);
    }
    return null;
  }

  // Split one Set-Cookie line into name, value and a list of attributes. Always
  // returns an object; a line with no "=" in its first pair is still parsed so the
  // page can say what is wrong instead of throwing.
  function parse(line) {
    var res = { ok: false, name: "", value: "", attrs: [], attrMap: {}, raw: "", errors: [] };
    if (typeof line !== "string" || line.trim() === "") {
      res.errors.push("Paste a Set-Cookie line to inspect.");
      return res;
    }
    // Allow the whole header ("Set-Cookie: ...") or just the value.
    var raw = line.trim().replace(/^set-cookie\s*:\s*/i, "");
    res.raw = raw;

    var parts = raw.split(";");
    var first = parts.shift();
    var eq = first.indexOf("=");
    if (eq === -1) {
      res.errors.push("The first part should be name=value. This one has no \"=\" in it.");
      res.name = first.trim();
    } else {
      res.name = first.slice(0, eq).trim();
      res.value = first.slice(eq + 1).trim();
    }

    parts.forEach(function (chunk) {
      var c = chunk.trim();
      if (c === "") return;
      var e = c.indexOf("=");
      var key = (e === -1 ? c : c.slice(0, e)).trim().toLowerCase();
      var val = e === -1 ? "" : c.slice(e + 1).trim();
      var attr;
      if (FLAG_ATTRS[key]) attr = { name: FLAG_ATTRS[key], key: key, value: "", flag: true };
      else if (VALUE_ATTRS[key]) attr = { name: VALUE_ATTRS[key], key: key, value: val, flag: false };
      else attr = { name: c.split("=")[0].trim(), key: key, value: val, flag: e === -1, unknown: true };
      res.attrs.push(attr);
      res.attrMap[key] = attr;
    });

    res.ok = res.name !== "" && eq !== -1;
    return res;
  }

  function has(parsed, key) { return Object.prototype.hasOwnProperty.call(parsed.attrMap, key); }
  function attrVal(parsed, key) { return has(parsed, key) ? parsed.attrMap[key].value : null; }

  var pad2 = function (n) { return (n < 10 ? "0" : "") + n; };
  var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function formatUTC(ms) {
    var d = new Date(ms);
    return pad2(d.getUTCDate()) + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() +
      ", " + pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes()) + " UTC";
  }

  // A rough, friendly gap. deltaMs > 0 is in the future, < 0 is in the past.
  function relTime(deltaMs) {
    var past = deltaMs < 0;
    var s = Math.abs(Math.round(deltaMs / 1000));
    if (s < 45) return past ? "just now" : "in a few seconds";
    var units = [["year", 31536000], ["month", 2592000], ["day", 86400], ["hour", 3600], ["minute", 60]];
    for (var i = 0; i < units.length; i++) {
      if (s >= units[i][1]) {
        var n = Math.round(s / units[i][1]);
        var phrase = n + " " + units[i][0] + (n === 1 ? "" : "s");
        return past ? phrase + " ago" : "in " + phrase;
      }
    }
    return past ? "just now" : "in a few seconds";
  }

  // Work out when the cookie dies. Max-Age wins over Expires when both are set
  // (RFC 6265 section 5.3). Neither one means a session cookie: it lives until the
  // browser closes. Returns the kind, the moment in ms where there is one, and
  // whether it is already in the past.
  function lifetime(parsed, nowMs) {
    var now = nowMs == null ? Date.now() : nowMs;
    var out = { kind: "session", atMs: null, source: null, expired: false, badExpires: false, badMaxAge: false };
    if (has(parsed, "max-age")) {
      var rawMax = attrVal(parsed, "max-age");
      if (/^-?\d+$/.test(rawMax)) {
        var secs = parseInt(rawMax, 10);
        out.kind = "max-age"; out.source = "Max-Age";
        out.atMs = now + secs * 1000;
        out.expired = secs <= 0;
        out.maxAgeSeconds = secs;
        return out;
      }
      out.badMaxAge = true;
    }
    if (has(parsed, "expires")) {
      var t = Date.parse(attrVal(parsed, "expires"));
      if (!isNaN(t)) {
        out.kind = "expires"; out.source = "Expires";
        out.atMs = t;
        out.expired = t <= now;
        return out;
      }
      out.badExpires = true;
    }
    return out;
  }

  // SameSite as the browser will treat it. Left off, a modern browser defaults to
  // Lax. An unrecognised value is also treated as the default.
  function effectiveSameSite(parsed) {
    if (!has(parsed, "samesite")) return { value: "Lax", explicit: false, invalid: false };
    var v = String(attrVal(parsed, "samesite")).toLowerCase();
    if (v === "strict") return { value: "Strict", explicit: true, invalid: false };
    if (v === "lax") return { value: "Lax", explicit: true, invalid: false };
    if (v === "none") return { value: "None", explicit: true, invalid: false };
    return { value: "Lax", explicit: true, invalid: true, raw: attrVal(parsed, "samesite") };
  }

  // The verdict and the flags. All of it is derived, so the page can render it
  // straight. nowMs is injectable for the tests.
  function inspect(line, nowMs) {
    var parsed = parse(line);
    var now = nowMs == null ? Date.now() : nowMs;
    var out = {
      parsed: parsed, ok: parsed.ok, name: parsed.name, value: parsed.value,
      status: "unreadable", life: null, sameSite: null, warnings: [],
      nameValueBytes: 0, host: false, prefix: null
    };
    function warn(level, text) { out.warnings.push({ level: level, text: text }); }
    if (!parsed.ok) {
      parsed.errors.forEach(function (e) { warn("high", e); });
      return out;
    }

    var secure = has(parsed, "secure");
    var httpOnly = has(parsed, "httponly");
    var partitioned = has(parsed, "partitioned");
    var domain = attrVal(parsed, "domain");
    var path = attrVal(parsed, "path");
    var ss = effectiveSameSite(parsed);
    out.sameSite = ss;

    var life = lifetime(parsed, now);
    out.life = life;
    out.status = life.expired ? "expired" : (life.kind === "session" ? "session" : "persistent");

    out.nameValueBytes = byteLength(parsed.name + "=" + parsed.value);

    // Illegal characters in the name or value make the browser drop the cookie
    // quietly, so check them before anything else (RFC 6265 section 4.1.1).
    var badName = badNameChar(parsed.name);
    if (parsed.name === "") {
      warn("high", "There is no name before the =. A cookie needs a name=value pair, and the browser drops one with an empty name.");
    } else if (badName != null) {
      warn("high", "The cookie name contains " + describeChar(badName) + ", which a cookie name may not hold (RFC 6265). The browser drops a cookie whose name has an illegal character, so the cookie is never set.");
    }
    var badVal = badValueChar(parsed.value);
    if (badVal != null) {
      warn("warn", "The cookie value contains " + describeChar(badVal) + ", which is outside the characters a cookie value may hold (RFC 6265). The browser may drop the cookie or cut the value off there; wrap it in double quotes or percent-encode it.");
    }

    // Name prefixes carry rules the browser enforces (cookie-prefixes draft).
    if (/^__Host-/.test(parsed.name)) {
      out.prefix = "__Host-";
      if (!secure) warn("high", "A __Host- cookie must carry Secure, or the browser drops it.");
      if (domain != null) warn("high", "A __Host- cookie must not set Domain. Having one makes the browser reject it.");
      if (path !== "/") warn("high", "A __Host- cookie must set Path=/ exactly. This one is " + (path == null ? "missing Path" : "Path=" + path) + ".");
      if (secure && domain == null && path === "/") warn("info", "The __Host- prefix is doing its job: Secure, no Domain, Path=/. This is the tightest a cookie can be locked to one host.");
    } else if (/^__Secure-/.test(parsed.name)) {
      out.prefix = "__Secure-";
      if (!secure) warn("high", "A __Secure- cookie must carry Secure, or the browser drops it.");
    }

    // SameSite=None has to be paired with Secure or the browser refuses it.
    if (ss.value === "None" && ss.explicit && !secure) {
      warn("high", "SameSite=None without Secure is rejected by browsers. A cross-site cookie must also be Secure.");
    }
    if (ss.invalid) {
      warn("warn", "SameSite=" + ss.raw + " is not a value the browser knows (Strict, Lax or None), so it falls back to Lax.");
    }
    if (!ss.explicit) {
      warn("info", "No SameSite set, so the browser treats it as Lax: sent on top-level navigations to your site, held back on cross-site requests like images and iframes.");
    } else if (ss.value === "None") {
      warn("info", "SameSite=None means the cookie rides on cross-site requests too. That is what third-party and embedded use needs, and what tracking uses, so set it on purpose.");
    } else if (ss.value === "Strict") {
      warn("info", "SameSite=Strict holds the cookie back even when someone follows a link into your site, so a freshly-arrived visitor can look logged out until the next click.");
    }

    // Secure and HttpOnly: the two that matter most for a login cookie.
    if (!secure) {
      warn("warn", "No Secure, so the cookie is sent over plain http too, where anyone on the network can read it. Set Secure for anything that matters.");
    }
    if (!httpOnly) {
      warn("warn", "No HttpOnly, so page JavaScript can read this cookie with document.cookie. For a session or login cookie that turns any XSS bug into a stolen session; set HttpOnly.");
    }

    // Partitioned (CHIPS) needs Secure, same as SameSite=None.
    if (partitioned && !secure) {
      warn("high", "Partitioned (CHIPS) needs Secure as well, or the browser ignores the partitioning.");
    } else if (partitioned) {
      warn("info", "Partitioned (CHIPS) gives this cookie a separate jar per top-level site, so an embedded third party can keep state without a shared cross-site cookie.");
    }

    // Domain scope.
    if (domain != null && domain !== "") {
      if (/^\./.test(domain)) warn("info", "The leading dot on Domain=" + domain + " is ignored; the cookie goes to that domain and its subdomains either way.");
      warn("info", "Domain=" + domain.replace(/^\./, "") + " shares the cookie with every subdomain. Leaving Domain off keeps it to this exact host, which is tighter.");
    } else if (out.prefix !== "__Host-") {
      warn("info", "No Domain, so this is a host-only cookie: it goes back only to the exact host that set it. That is the safer default.");
    }

    // Lifetime notes.
    if (life.badMaxAge) warn("warn", "Max-Age should be a whole number of seconds. \"" + attrVal(parsed, "max-age") + "\" is not, so the browser ignores it.");
    if (life.badExpires) warn("warn", "Expires isn't a date the browser can read. It wants the form \"Wed, 09 Jun 2027 10:18:14 GMT\".");
    if (life.expired) {
      if (life.source === "Max-Age") warn("warn", "Max-Age is " + life.maxAgeSeconds + ", which is zero or less, so this line deletes the cookie rather than setting it.");
      else warn("warn", "Expires is in the past (" + formatUTC(life.atMs) + "), so this line deletes the cookie rather than setting it.");
    } else if (life.kind === "session") {
      warn("info", "No Max-Age and no Expires, so this is a session cookie: it lasts until the browser is closed.");
    } else if (life.atMs != null) {
      var yearMs = 31536000000;
      if (life.atMs - now > yearMs) {
        warn("info", "This cookie lasts over a year (" + formatUTC(life.atMs) + "). A shorter life limits the damage if it leaks.");
      }
    }
    if (has(parsed, "max-age") && has(parsed, "expires") && !life.badMaxAge) {
      warn("info", "Both Max-Age and Expires are set. Browsers follow Max-Age and ignore Expires when both are there.");
    }

    // Size. RFC 6265 asks browsers to keep at least 4096 bytes per cookie across
    // the name, value and attributes together.
    var totalBytes = byteLength(parsed.raw);
    out.totalBytes = totalBytes;
    if (out.nameValueBytes > 4096 || totalBytes > 4096) {
      warn("warn", "This cookie is " + totalBytes + " bytes. Browsers only promise to keep about 4096 per cookie, so a bigger one can be dropped.");
    }

    // Priority is Chrome's own, not in the standard.
    if (has(parsed, "priority")) {
      warn("info", "Priority is a Chrome-only hint for which cookies to evict first; other browsers ignore it.");
    }

    // Anything the parser didn't recognise.
    parsed.attrs.forEach(function (a) {
      if (a.unknown) warn("warn", "\"" + a.name + "\" isn't a Set-Cookie attribute the browser knows, so it is ignored.");
    });

    return out;
  }

  // A real HTTP response often sets several cookies, one Set-Cookie line each.
  // Split a pasted block into those lines (ignoring blanks and anything that is
  // plainly not a cookie) and inspect each. A single line comes back as a list of
  // one, so the page has one path to render.
  function splitLines(text) {
    return String(text == null ? "" : text).split(/\r?\n/)
      .map(function (s) { return s.trim(); })
      .filter(function (s) {
        if (s === "") return false;
        return /^set-cookie\s*:/i.test(s) || s.indexOf("=") !== -1;
      });
  }
  function inspectAll(text, nowMs) {
    var lines = splitLines(text);
    if (!lines.length) return [];
    return lines.map(function (line) { return inspect(line, nowMs); });
  }

  return {
    parse: parse,
    inspect: inspect,
    inspectAll: inspectAll,
    splitLines: splitLines,
    lifetime: lifetime,
    effectiveSameSite: effectiveSameSite,
    byteLength: byteLength,
    relTime: relTime,
    formatUTC: formatUTC
  };
});
