# Crumbwell

[![test](https://github.com/johanthegoatt/crumbwell/actions/workflows/test.yml/badge.svg)](https://github.com/johanthegoatt/crumbwell/actions/workflows/test.yml)

Paste a `Set-Cookie` header and Crumbwell pulls it apart, works out when it
really expires, and flags the settings that bite. It runs entirely in the
browser.

A `Set-Cookie` line is one `name=value` pair followed by attributes, each after
a semicolon:

```
Set-Cookie: sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600
```

The first pair is the cookie. The rest tell the browser how to treat it: when it
dies, which requests carry it, whether page scripts can read it. Crumbwell reads
all of that the way a browser does and tells you where a line is weaker than it
looks.

Paste one `Set-Cookie` line or several (one per line, the way a real response
lists them) and Crumbwell reads each cookie into its own card.

## What it shows

- The cookie field by field: name (with any `__Host-`/`__Secure-` prefix),
  value, the on/off flags (`Secure`, `HttpOnly`, `Partitioned`), the effective
  `SameSite`, the scope, the path and the real lifetime.
- The lifetime worked out properly: `Max-Age` wins over `Expires` when both are
  set, a past date means the line *deletes* the cookie, and neither one means a
  session cookie.
- Flags for the settings that cost people:
  - `SameSite=None` without `Secure` (the browser drops it),
  - a cookie with no `HttpOnly` that page JavaScript could read (an XSS then
    reads a session straight out of `document.cookie`),
  - no `Secure`, so it rides over plain http too,
  - a `__Host-` name that isn't `Secure`, sets a `Domain`, or isn't `Path=/`,
  - a `__Secure-` name that isn't `Secure`,
  - `Partitioned` (CHIPS) without `Secure`,
  - an expiry in the past, an oversized cookie, and unknown attributes,
  - an illegal character in the name (which makes the browser drop the cookie)
    or in the value (which can drop it or cut it short), per the character rules
    in [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) section 4.1.1.

## Where the rules come from

- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) for the syntax, the
  `Max-Age`-over-`Expires` rule, host-only vs `Domain` scope, and the ~4096-byte
  size browsers promise to keep.
- The cookie-prefixes and layered-cookies drafts for `__Host-` and `__Secure-`.
- Browser behaviour for `SameSite` (missing defaults to `Lax`; `None` must be
  `Secure`) and for CHIPS `Partitioned` (must be `Secure`).

## How the parse works

The parser, the expiry logic and all the rules live in
[`src/core.js`](src/core.js) with no DOM and no network, so the same file runs
in the page and under `node --test`. `Max-Age` and `Expires` are read against a
"now" the caller passes in, which is what keeps the tests the same on every
machine.

Worked example:

```js
const C = require("./src/core.js");
const r = C.inspect("a=1; SameSite=None", Date.UTC(2024, 0, 1));
r.status;                               // "session"
r.warnings[0];                          // { level: "high", text: "SameSite=None without Secure is rejected..." }
```

## Privacy

Everything happens in your browser. The page is served with a
Content-Security-Policy whose `connect-src 'none'` blocks every network
connection, so a pasted cookie cannot leave the page even by accident.

## Run the tests

```
npm test
```

## Licence

MIT.
