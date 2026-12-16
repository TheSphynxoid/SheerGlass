// The tests' side in the page (browser_test.go), served by the tests' own
// proxy and never by SheerGlass. It is the first script of every page, so it
// sees what the page's own scripts do. A test's script is an async function
// that writes what it found to out; when it returns, the proxy gets out and
// the browser is ended. Nothing here waits for a span of time: until() waits
// for a condition, and the test's ceiling ends what never happens.
(function () {
  "use strict";
  var violations = [];
  document.addEventListener("securitypolicyviolation", function (e) {
    violations.push(e.effectiveDirective + " " + e.blockedURI);
  });

  function send(path, body) {
    return fetch("/__test/" + path, { method: "POST", body: body || "" }).then(function (r) {
      if (!r.ok) throw new Error(path + ": " + r.status);
    });
  }
  // waiting says what a script waits for, so that a test that never gets it can
  // name it. A page that is left meanwhile no longer says it.
  function waiting(what) { send("waiting", what).catch(function () {}); }
  function failed(err) {
    return send("out", JSON.stringify({ error: String((err && err.stack) || err) }));
  }
  window.addEventListener("error", function (e) { failed(e.error || e.message); });

  // What the scripts of one test found, kept from page to page.
  function kept() { return JSON.parse(sessionStorage.getItem("__test") || "{}"); }

  var t = window.__test = {
    violations: violations,
    // until resolves once cond() is true.
    until: function (cond) {
      return new Promise(function (done, fail) {
        var said = false;
        (function look() {
          try { if (cond()) return done(); } catch (err) { return fail(err); }
          if (!said) { said = true; waiting(String(cond)); }
          setTimeout(look, 10);
        })();
      });
    },
    // leaves is for a script whose last act loads another page: the script
    // runs again there, with visit one higher.
    leaves: function () { waiting("another page to load"); return new Promise(function () {}); },
    // server runs the function the test named, and returns when it is done.
    server: function (name) { return send("do/" + name); },
    // network("cut") ends every request to SheerGlass without an answer,
    // network("silent") keeps it waiting for one, network("up") ends both.
    network: function (state) { return send("network/" + state); },
    // run starts script once the page is loaded and as wide as the test asked.
    run: function (visit, width, script) {
      window.addEventListener("load", function () {
        var out = kept();
        send("loaded", location.pathname + ", " + innerWidth + " px wide, want " + width).then(function () {
          return t.until(function () { return innerWidth === width; });
        }).then(function () {
          return document.fonts.ready;
        }).then(function () {
          return script(out, visit, t);
        }).then(function () {
          var texts = {};
          Object.keys(out).forEach(function (k) { texts[k] = String(out[k]); });
          return send("out", JSON.stringify({ out: texts, dom: document.documentElement.outerHTML }));
        }).catch(failed);
        window.addEventListener("pagehide", function () { sessionStorage.setItem("__test", JSON.stringify(out)); });
      });
    }
  };
})();
