// Crumb, the biscuit who reads cookies. Crumb offers a tip when tapped, grins
// when a cookie is set tightly, frowns at a risky flag, and looks puzzled when
// the line won't parse. Moods come from the app after it inspects a line, never
// from a timer. What Crumb says goes through the bubble's live region so a screen
// reader hears it too.
(function () {
  "use strict";
  var btn = document.getElementById("crumb");
  var bubble = document.getElementById("crumb-bubble");
  var dock = document.getElementById("crumb-dock");
  var hide = document.getElementById("crumb-hide");
  if (!btn) { window.Crumb = { react: function () {}, context: function () {}, say: function () {} }; return; }

  var baseMood = "calm", tipKey = "start", bubbleTimer = null, flashTimer = null, taps = [], tipAt = {};

  var TIPS = {
    start: [
      "Hi, I'm Crumb. Paste a Set-Cookie line and I'll pull it apart and point out the weak spots.",
      "The first name=value is the cookie. Everything after a semicolon is an attribute telling the browser how to treat it.",
      "No cookie handy? Try one of the samples below."
    ],
    ok: [
      "Secure plus HttpOnly is the pair I like to see on a login cookie: not sent over plain http, and hidden from page scripts.",
      "SameSite=Lax is a sensible default. Strict is tighter but can make a visitor who follows a link look logged out.",
      "A short Max-Age limits the damage if the cookie ever leaks."
    ],
    warn: [
      "Have a look at the flags. Something here is worth a second thought.",
      "SameSite=None has to come with Secure, or the browser just drops the cookie.",
      "No HttpOnly on a session cookie means any cross-site-scripting bug can read it straight out of document.cookie."
    ],
    bad: [
      "I couldn't read that one. A Set-Cookie line starts with name=value before the first semicolon.",
      "You can paste the whole header including 'Set-Cookie:' or just the part after it, either works.",
      "Check the first chunk has an = in it. That pair is the cookie itself."
    ]
  };

  function setMood(m) { btn.setAttribute("data-mood", m); }
  function say(text, ms) {
    if (dock.classList.contains("tucked")) return;
    bubble.textContent = text;
    bubble.classList.remove("pop"); void bubble.offsetWidth; bubble.classList.add("pop");
    clearTimeout(bubbleTimer);
    bubbleTimer = setTimeout(function () { bubble.textContent = ""; }, ms || 7000);
  }
  function flash(m, ms) {
    setMood(m);
    clearTimeout(flashTimer);
    flashTimer = setTimeout(function () { setMood(baseMood); }, ms || 1800);
  }
  function tip() {
    var list = TIPS[tipKey] || TIPS.start;
    var i = (tipAt[tipKey] || 0) % list.length;
    tipAt[tipKey] = i + 1;
    say(list[i]);
  }

  btn.addEventListener("click", function () {
    tip();
    var now = Date.now();
    taps = taps.filter(function (t) { return now - t < 1200; });
    taps.push(now);
    if (taps.length >= 5) { taps = []; flash("happy", 1400); say("alright, alright, I'm a biscuit, not a snack. Mind the crumbs.", 2600); }
  });
  hide.addEventListener("click", function () { dock.classList.add("tucked"); bubble.textContent = ""; });

  window.Crumb = {
    react: function (m) { flash(m); },
    context: function (k) { tipKey = k; },
    say: say
  };
})();
