"use strict";
var test = require("node:test");
var assert = require("node:assert");
var C = require("../src/core.js");

// A fixed "now": 1 Jan 2024, 00:00 UTC, so the lifetime tests read the same on
// any machine.
var NOW = Date.UTC(2024, 0, 1, 0, 0, 0);

function hasWarn(r, re) {
  return r.warnings.some(function (w) { return re.test(w.text); });
}
function warnLevel(r, re) {
  var w = r.warnings.find(function (x) { return re.test(x.text); });
  return w && w.level;
}

test("parse splits name, value and attributes", function () {
  var p = C.parse("sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax");
  assert.strictEqual(p.ok, true);
  assert.strictEqual(p.name, "sid");
  assert.strictEqual(p.value, "abc123");
  assert.strictEqual(p.attrMap.path.value, "/");
  assert.strictEqual(p.attrMap.secure.flag, true);
  assert.strictEqual(p.attrMap.samesite.value, "Lax");
});

test("parse strips a leading Set-Cookie: header name", function () {
  var p = C.parse("Set-Cookie: a=1; Secure");
  assert.strictEqual(p.name, "a");
  assert.strictEqual(p.value, "1");
  assert.ok(p.attrMap.secure);
});

test("parse keeps an = inside the value", function () {
  var p = C.parse("token=aGVsbG8=; Path=/");
  assert.strictEqual(p.value, "aGVsbG8=");
});

test("parse reports a first part with no = ", function () {
  var p = C.parse("justaflag; Path=/");
  assert.strictEqual(p.ok, false);
  assert.ok(p.errors.some(function (e) { return /name=value/.test(e); }));
});

test("empty input asks for a line instead of throwing", function () {
  var p = C.parse("   ");
  assert.strictEqual(p.ok, false);
  assert.ok(p.errors.length >= 1);
});

test("byteLength counts UTF-8 bytes", function () {
  assert.strictEqual(C.byteLength("abc"), 3);
  assert.strictEqual(C.byteLength("é"), 2);
  assert.strictEqual(C.byteLength("🍪"), 4);
});

test("Max-Age sets a persistent expiry from now", function () {
  var life = C.lifetime(C.parse("a=1; Max-Age=3600"), NOW);
  assert.strictEqual(life.source, "Max-Age");
  assert.strictEqual(life.atMs, NOW + 3600000);
  assert.strictEqual(life.expired, false);
});

test("Max-Age of zero or less deletes the cookie", function () {
  var life = C.lifetime(C.parse("a=1; Max-Age=0"), NOW);
  assert.strictEqual(life.expired, true);
});

test("Max-Age wins over Expires when both are set", function () {
  var line = "a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Max-Age=60";
  var life = C.lifetime(C.parse(line), NOW);
  assert.strictEqual(life.source, "Max-Age");
  assert.strictEqual(life.expired, false);
});

test("a past Expires is read as expired", function () {
  var life = C.lifetime(C.parse("a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT"), NOW);
  assert.strictEqual(life.source, "Expires");
  assert.strictEqual(life.expired, true);
});

test("no Max-Age and no Expires is a session cookie", function () {
  var life = C.lifetime(C.parse("a=1; Path=/"), NOW);
  assert.strictEqual(life.kind, "session");
  assert.strictEqual(life.atMs, null);
});

test("a non-numeric Max-Age is flagged and ignored", function () {
  var life = C.lifetime(C.parse("a=1; Max-Age=later"), NOW);
  assert.strictEqual(life.badMaxAge, true);
  assert.strictEqual(life.kind, "session");
});

test("SameSite defaults to Lax when left off", function () {
  var ss = C.effectiveSameSite(C.parse("a=1"));
  assert.strictEqual(ss.value, "Lax");
  assert.strictEqual(ss.explicit, false);
});

test("an unknown SameSite value falls back to Lax", function () {
  var ss = C.effectiveSameSite(C.parse("a=1; SameSite=sorta"));
  assert.strictEqual(ss.value, "Lax");
  assert.strictEqual(ss.invalid, true);
});

test("SameSite=None without Secure is a high warning", function () {
  var r = C.inspect("a=1; SameSite=None", NOW);
  assert.strictEqual(warnLevel(r, /SameSite=None without Secure/), "high");
});

test("SameSite=None with Secure does not raise the None/Secure flag", function () {
  var r = C.inspect("a=1; SameSite=None; Secure", NOW);
  assert.ok(!hasWarn(r, /None without Secure/));
});

test("no HttpOnly warns about document.cookie / XSS", function () {
  var r = C.inspect("sid=1; Secure; SameSite=Lax", NOW);
  assert.ok(hasWarn(r, /HttpOnly/));
});

test("no Secure warns about plain http", function () {
  var r = C.inspect("sid=1; HttpOnly; SameSite=Lax", NOW);
  assert.ok(hasWarn(r, /No Secure/));
});

test("__Host- prefix requires Secure, no Domain and Path=/", function () {
  var bad = C.inspect("__Host-sid=1; Domain=example.com; Path=/app", NOW);
  assert.ok(hasWarn(bad, /must carry Secure/));
  assert.ok(hasWarn(bad, /must not set Domain/));
  assert.ok(hasWarn(bad, /Path=\/ exactly/));
  var good = C.inspect("__Host-sid=1; Secure; Path=/", NOW);
  assert.strictEqual(good.prefix, "__Host-");
  assert.ok(hasWarn(good, /doing its job/));
});

test("__Secure- prefix requires Secure", function () {
  var r = C.inspect("__Secure-sid=1; Path=/", NOW);
  assert.strictEqual(r.prefix, "__Secure-");
  assert.ok(hasWarn(r, /must carry Secure/));
});

test("Partitioned without Secure is a high warning", function () {
  var r = C.inspect("a=1; Partitioned; SameSite=None; Secure", NOW);
  assert.ok(!hasWarn(r, /Partitioned .*needs Secure/));
  var bad = C.inspect("a=1; Partitioned", NOW);
  assert.strictEqual(warnLevel(bad, /Partitioned .*needs Secure/), "high");
});

test("Domain is noted as shared with subdomains", function () {
  var r = C.inspect("a=1; Domain=example.com; Secure; HttpOnly", NOW);
  assert.ok(hasWarn(r, /every subdomain/));
});

test("an oversized cookie is flagged", function () {
  var big = "a=" + "x".repeat(5000) + "; Secure; HttpOnly";
  var r = C.inspect(big, NOW);
  assert.ok(hasWarn(r, /bytes/));
});

test("an unknown attribute is flagged as ignored", function () {
  var r = C.inspect("a=1; Secure; HttpOnly; Wobble=yes", NOW);
  assert.ok(hasWarn(r, /isn't a Set-Cookie attribute/));
});

test("inspect sets the status from the lifetime", function () {
  assert.strictEqual(C.inspect("a=1; Secure; HttpOnly", NOW).status, "session");
  assert.strictEqual(C.inspect("a=1; Max-Age=60; Secure; HttpOnly", NOW).status, "persistent");
  assert.strictEqual(C.inspect("a=1; Max-Age=0; Secure; HttpOnly", NOW).status, "expired");
});

test("formatUTC prints a readable UTC date", function () {
  assert.strictEqual(C.formatUTC(NOW), "01 Jan 2024, 00:00 UTC");
});

test("splitLines keeps cookie lines and drops noise", function () {
  var text = "Set-Cookie: a=1; Secure\n\nb=2; Path=/\nHTTP/1.1 200 OK\nContent-Type: text/html";
  var lines = C.splitLines(text);
  assert.deepStrictEqual(lines, ["Set-Cookie: a=1; Secure", "b=2; Path=/"]);
});

test("inspectAll inspects several cookies, one per line", function () {
  var text = "a=1; Secure; HttpOnly\nb=2; SameSite=None";
  var all = C.inspectAll(text, NOW);
  assert.strictEqual(all.length, 2);
  assert.strictEqual(all[0].name, "a");
  assert.strictEqual(all[1].name, "b");
  // the second one trips the SameSite=None/Secure rule
  assert.ok(all[1].warnings.some(function (w) { return /None without Secure/.test(w.text); }));
});

test("inspectAll on one line returns a list of one", function () {
  var all = C.inspectAll("a=1; Secure; HttpOnly", NOW);
  assert.strictEqual(all.length, 1);
  assert.strictEqual(all[0].name, "a");
});

test("inspectAll on empty text returns an empty list", function () {
  assert.deepStrictEqual(C.inspectAll("   \n  "), []);
});

test("inspect flags an illegal character in the cookie name", function () {
  var r = C.inspect("sid name=abc; Path=/", NOW); // a space in the name
  assert.ok(hasWarn(r, /name contains a space/));
  assert.strictEqual(warnLevel(r, /name contains/), "high");
});

test("inspect flags a control character in the name", function () {
  var r = C.inspect("si\td=abc", NOW); // a tab in the name
  assert.ok(hasWarn(r, /name contains a tab/));
});

test("inspect flags an illegal character in the cookie value", function () {
  var r = C.inspect("sid=a b c; Path=/", NOW); // spaces in the value
  assert.ok(hasWarn(r, /value contains a space/));
  assert.strictEqual(warnLevel(r, /value contains/), "warn");
});

test("inspect allows the double-quote wrapper around a value", function () {
  // RFC 6265 lets a value be wrapped in double quotes; the quote characters
  // themselves are then fine, while the content must still be cookie-octets.
  var r = C.inspect('sid="abc123"; Path=/', NOW);
  assert.ok(!hasWarn(r, /value contains/));
});

test("inspect accepts a normal name and value without complaint", function () {
  var r = C.inspect("sid=abc123; Path=/; Secure", NOW);
  assert.ok(!hasWarn(r, /name contains/));
  assert.ok(!hasWarn(r, /value contains/));
});
