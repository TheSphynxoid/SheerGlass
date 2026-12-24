// SheerGlass UI: the little plain JS the pages need. No inline handlers;
// behaviour is wired through data- attributes.
(function () {
  "use strict";

  // Menus are <details data-menu>: close them on Escape or a click outside.
  function closeMenus(except) {
    document.querySelectorAll("details[data-menu][open]").forEach(function (d) {
      if (d !== except) d.removeAttribute("open");
    });
  }
  document.addEventListener("click", function (e) {
    closeMenus(e.target.closest("details[data-menu]"));
  });
  // Escape gives the focus back to the menu's button, unless it has moved on
  // to something outside the menu.
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape" || e.isComposing) return;
    var a = document.activeElement;
    var open = document.querySelector("details[data-menu][open]");
    closeMenus(null);
    if (open && (!a || a === document.body || open.contains(a))) open.querySelector("summary").focus();
  });

  // A table too wide for its panel is marked before a row's menu opens in it:
  // it then goes on scrolling (data-wide in input.css). Any other lets the
  // menu out over its edge. The keys that open a menu click its button too.
  document.addEventListener("click", function (e) {
    var button = e.target.closest(".tbl .row-menu > summary");
    var box = button && button.closest(".table-wrap, .panel");
    if (box && !button.parentElement.open) box.toggleAttribute("data-wide", box.scrollWidth > box.clientWidth);
  });

  // Modals are <dialog>: data-open-dialog="id" opens one, data-close-dialog
  // closes the dialog it sits in.
  document.addEventListener("click", function (e) {
    var opener = e.target.closest("[data-open-dialog]");
    if (opener) {
      var d = document.getElementById(opener.getAttribute("data-open-dialog"));
      if (!d || typeof d.showModal !== "function") return;
      e.preventDefault(); // a link, for a browser without scripts
      // An item of a row's Actions menu: the menu closes, and focus goes
      // back to its button when the dialog closes (the item is hidden).
      var menu = opener.closest("details[data-menu]");
      if (menu) {
        menu.removeAttribute("open");
        var back = menu.querySelector("summary");
        d.addEventListener("close", function () {
          if (back && document.contains(back)) back.focus();
        }, { once: true });
      }
      d.showModal();
      return;
    }
    var closer = e.target.closest("[data-close-dialog]");
    if (closer) {
      var dlg = closer.closest("dialog");
      e.preventDefault();
      if (dlg) dlg.close();
    }
  });

  // The element that sent the last htmx request from outside a dialog, so a
  // dialog its answer opens can hand focus back when it closes (hx-disabled-elt
  // blurs the button, so the native return target is lost).
  var submitter = null;
  document.addEventListener("htmx:beforeRequest", function (e) {
    var el = e.detail && e.detail.elt;
    if (!el || (el.closest && el.closest("dialog"))) return;
    // An item of a row's Actions menu: the menu closes, and its button gets
    // the focus back, as for a dialog that is on the page already.
    var menu = el.matches && el.matches(".menu-item") && el.closest("details[data-menu]");
    if (menu) {
      menu.removeAttribute("open");
      submitter = menu.querySelector("summary");
      return;
    }
    var a = document.activeElement;
    submitter = a && a !== document.body && el.contains(a) ? a : (el.querySelector ? el.querySelector("button") : null) || el;
  });

  // Focus after an action: htmx gives focus back to the element with the
  // focused one's id after a swap, but hx-disabled-elt disables (and so
  // blurs) the button while the request runs. Remember the focused
  // element's id when the request starts, and once the answer has settled,
  // give focus back to the element with that id if focus fell to the page.
  // Every action button in a swapped panel has a stable id.
  var refocusID = null;
  document.addEventListener("htmx:beforeRequest", function () {
    var a = document.activeElement;
    refocusID = a && a !== document.body && a.id ? a.id : null;
  });
  document.addEventListener("htmx:afterSettle", function (e) {
    // Only the answer to a request: a live (stream) swap may land while
    // the request runs.
    if (!e.detail || !e.detail.xhr) return;
    var id = refocusID;
    refocusID = null;
    if (!id) return;
    var a = document.activeElement;
    if (a && a !== document.body) return;
    var el = document.getElementById(id);
    if (el && !el.disabled && !el.closest("dialog:not([open])")) el.focus();
  });

  // A <details data-keep-open id> (the checklist's Dismissed list) keeps
  // its open state when a live refresh or an action swaps it for a new,
  // closed one.
  // One that is also data-remember (the first-run checklist) keeps it
  // across page loads too, in this browser.
  var keepOpen = {};
  function remembered(id) {
    try {
      var v = localStorage.getItem("sg-open:" + id);
      return v === null ? null : v === "1";
    } catch (_) {
      return null;
    }
  }
  document.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d || !d.matches || !d.matches("details[data-keep-open][id]")) return;
    keepOpen[d.id] = d.open;
    if (d.hasAttribute("data-remember")) {
      try {
        localStorage.setItem("sg-open:" + d.id, d.open ? "1" : "0");
      } catch (_) {}
    }
  }, true);
  function restoreOpen() {
    document.querySelectorAll("details[data-keep-open][id]").forEach(function (d) {
      var want = Object.prototype.hasOwnProperty.call(keepOpen, d.id) ? keepOpen[d.id] : null;
      if (want === null && d.hasAttribute("data-remember")) want = remembered(d.id);
      if (want !== null && d.open !== want) d.open = want;
    });
  }
  restoreOpen();
  document.addEventListener("htmx:load", restoreOpen);
  document.addEventListener("htmx:afterSettle", restoreOpen);
  document.addEventListener("htmx:sseMessage", restoreOpen);

  // Event streams hold a connection each, and a browser allows about six
  // per server over plain HTTP, shared by every tab: a few open tabs would
  // leave none for page loads and actions. A hidden tab closes its streams
  // and reopens them when it is shown again (the server sends the current
  // state at once; a log tail is cleared first, as its stream replays the
  // window). Streams that ended on their own (sse-close) stay closed.
  var streams = new Map(); // the sse-connect element -> its EventSource
  var paused = [];
  function pause(el, src) {
    if (src.readyState !== EventSource.CLOSED) {
      src.close();
      if (paused.indexOf(el) < 0) paused.push(el);
    }
    streams.delete(el);
  }
  function track(e) {
    var src = e.detail && e.detail.source;
    if (!src || !e.target) return;
    if (document.hidden) pause(e.target, src); // a reconnect while hidden
    else streams.set(e.target, src);
  }
  document.addEventListener("htmx:sseOpen", track);

  // An error while hidden is left alone: closing that source here would
  // let the extension's own retry open a second, untracked stream when
  // the tab is shown. The retry's sseOpen pauses it instead.
  document.addEventListener("htmx:sseError", function (e) {
    if (!document.hidden) track(e);
  });
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      streams.forEach(function (src, el) { pause(el, src); });
      return;
    }
    var els = paused;
    paused = [];
    els.forEach(function (el) {
      if (!document.contains(el)) return;
      el.querySelectorAll("[data-log]").forEach(logWaiting);
      if (el.matches("[data-log]")) logWaiting(el);
      // A changed attribute makes htmx initialise the element again, and
      // the sse extension opens a new stream for it.
      el.setAttribute("data-sse-resumed", String(Date.now()));
      htmx.process(el);
    });
  });

  // A dialog marked data-auto-open (the redeploy preview) opens as modal
  // when it is swapped in or the page loads with it.
  function openDialogs(root) {
    if (!root || !root.querySelectorAll) return;
    var list = Array.prototype.slice.call(root.querySelectorAll("dialog[data-auto-open]"));
    if (root.matches && root.matches("dialog[data-auto-open]")) list.push(root);
    list.forEach(function (d) {
      if (typeof d.showModal !== "function") return;
      if (d.open) d.close();
      var back = submitter;
      d.addEventListener("close", function () {
        if (back && document.contains(back)) back.focus();
      }, { once: true });
      d.showModal();
    });
  }
  document.addEventListener("htmx:load", function (e) { openDialogs(e.detail && e.detail.elt); });

  // htmx requests carry the session's CSRF token as X-CSRF-Token. The page
  // hands it over in <meta name="csrf-token">: the CSP forbids inline
  // script, and htmx only sends requests to this origin.
  document.addEventListener("htmx:configRequest", function (e) {
    var m = document.querySelector('meta[name="csrf-token"]');
    if (m && e.detail && e.detail.headers) {
      e.detail.headers["X-CSRF-Token"] = m.getAttribute("content");
    }
  });

  // A refused action answers with its status and HX-Retarget, and htmx
  // swaps an error answer only when told: swap the ones that name where. One
  // for a place behind an open dialog isn't put there, where nobody sees it:
  // its words become a message in the dialog (settled).
  document.addEventListener("htmx:beforeSwap", function (e) {
    var x = e.detail && e.detail.xhr;
    if (!x || !x.getResponseHeader("HX-Retarget")) return;
    var dialog = openDialog();
    x._placed = !dialog || dialog.contains(e.detail.target);
    if (!x._placed) e.detail.shouldSwap = false;
    else if (x.status >= 400) e.detail.shouldSwap = true;
    e.detail.isError = false;
  });

  // Messages: toast(text, kind) shows text in #toasts until it is dismissed or
  // another page loads. kind names the template toast-<kind>; from, if known,
  // is the control that asked, which the message must not cover.
  var toasts = document.getElementById("toasts");
  var toastHome = toasts && toasts.parentNode;
  var toastsMost = 3;
  var roomIn = null;
  // What takes the focus is scrolled clear of the messages, and then of the
  // top bar too: on a phone little is left between the two.
  function makeRoom() {
    var box = toasts.closest("dialog") || document.documentElement;
    if (roomIn && roomIn !== box) roomIn.style.scrollPadding = "";
    roomIn = box;
    var bar = box === document.documentElement && document.querySelector(".topbar");
    var top = bar ? bar.offsetHeight + 8 : 0;
    box.style.scrollPadding = toasts.offsetHeight ? top + "px 0 " + (toasts.offsetHeight + 8) + "px" : "";
  }
  // While a modal dialog is open nothing outside it can be reached or is
  // announced, so the messages are in it. An answer may take the dialog away.
  function openDialog() {
    var open = document.querySelectorAll("dialog:modal");
    return open.length ? open[open.length - 1] : null;
  }
  function placeToasts() {
    if (!toasts) return;
    var to = openDialog() || toastHome;
    if (toasts.parentNode === to) return;
    to.appendChild(toasts);
    makeRoom();
  }
  if (toasts) {
    new MutationObserver(placeToasts).observe(document.body, { subtree: true, attributeFilter: ["open"] });
    new ResizeObserver(makeRoom).observe(toasts);
    document.addEventListener("htmx:afterSettle", placeToasts);
    document.addEventListener("htmx:sseMessage", placeToasts);
  }
  function toastText(el) { return el.querySelector("[data-toast-text]"); }
  function toast(text, kind, from) {
    if (!toasts) return;
    placeToasts();
    // The same message again takes the old one's place, as the newest, and is
    // announced again. One whose Dismiss has the focus stays where it is.
    var same = Array.prototype.find.call(toasts.children, function (el) { return toastText(el).textContent === text; });
    if (!same || !same.contains(document.activeElement)) {
      if (same) same.remove();
      var el = document.getElementById("toast-" + kind).content.firstElementChild.cloneNode(true);
      toastText(el).textContent = text;
      el._from = from;
      toasts.appendChild(el);
      while (toasts.childElementCount > toastsMost) toasts.firstElementChild.remove();
      toasts.scrollTop = toasts.scrollHeight;
    }
    makeRoom();
    // hx-disabled-elt took the focus from the button.
    from = onPage(from);
    if (!from) return;
    var a = document.activeElement;
    if (!a || a === document.body) from.focus({ preventScroll: true });
    var r = from.getBoundingClientRect(), t = toasts.getBoundingClientRect();
    if (r.bottom > t.top && r.top < t.bottom) from.scrollIntoView({ block: "nearest" });
  }
  // onPage is el, or what replaced it: action buttons have stable ids.
  function onPage(el) {
    if (!el || document.contains(el)) return el;
    return el.id ? document.getElementById(el.id) : null;
  }
  // A mouse's press on Dismiss leaves the focus where the person is. With the
  // focus in the message, Dismiss gives it to the next one, else to what had
  // asked.
  document.addEventListener("mousedown", function (e) {
    if (e.target.closest("[data-dismiss]")) e.preventDefault();
  });
  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-dismiss]");
    if (!btn) return;
    var el = btn.closest(".toast"), had = el.contains(document.activeElement);
    el.remove();
    if (had) (toasts.querySelector("[data-dismiss]") || onPage(el._from) || document.getElementById("main")).focus();
  });

  // repeatsSecret is whether text holds something typed in a field of el's
  // form that may be a secret. The server doesn't repeat one; should it ever,
  // the message is not shown. Of KEY=value the value counts.
  function repeatsSecret(text, el) {
    var form = el.closest("form");
    if (!form) return false;
    var fields = form.querySelectorAll('input[type="password"], input[autocomplete="one-time-code"], input[name="value"], textarea');
    return Array.prototype.some.call(fields, function (f) {
      return f.value.split("\n").some(function (line) {
        var v = line.slice(line.indexOf("=") + 1).trim();
        return v.length > 3 && text.indexOf(v) >= 0;
      });
    });
  }
  var wentWrong = "Something went wrong. Reload to see whether it was saved.";
  // refusal is what an error answer tells the person: the server's own words
  // when it refused with a short plain text. The text of an address that is
  // not there is Go's, not SheerGlass's.
  function refusal(xhr, el) {
    if (xhr.status === 401 || xhr.status === 403) return "You can't do that, or your session changed. Reload the page.";
    var text = (xhr.responseText || "").trim();
    var plain = /^text\/plain\b/i.test(xhr.getResponseHeader("Content-Type") || "");
    if (xhr.status < 500 && plain && text && text !== "404 page not found" && text.length <= 300 && !repeatsSecret(text, el)) return text;
    return wentWrong;
  }
  // noticeText is the words of an answer that is a notice (NoticeLine and the
  // like), without its badge. The parsed copy never joins the page.
  function noticeText(xhr, el) {
    var doc = new DOMParser().parseFromString(xhr.responseText || "", "text/html");
    var parts = doc.querySelectorAll(".banner-text");
    if (!parts.length) parts = doc.querySelectorAll(".panel-note");
    var raw = Array.prototype.map.call(parts, function (p) { return p.textContent; }).join(" ");
    var text = raw.replace(/\s+/g, " ").trim();
    // Compared as it came: a secret may have two spaces in a row.
    if (!text || repeatsSecret(raw, el)) return wentWrong;
    return text.length <= 300 ? text : text.slice(0, 299) + "…";
  }
  // settled looks at a request that is over, and says what the page does not
  // show. It hears it from the request itself: htmx tells the element that
  // sent it, which a live swap may have taken off the page meanwhile.
  function settled(xhr, sent) {
    setLive(xhr.status > 0);
    // Only what a person did gets a message. A request the page sends by
    // itself has no event behind it: the Updates page asks every 2 seconds,
    // also while the box restarts, and the live badge tells of that.
    var by = sent.triggeringEvent;
    if (!by) return;
    var from = by.submitter || sent.elt;
    if (!xhr.status) {
      toast("SheerGlass didn't answer. It may still have done it: check the connection, then reload.", "err", from);
      return;
    }
    if (["HX-Redirect", "HX-Location", "HX-Refresh"].some(function (h) { return xhr.getResponseHeader(h); })) return;
    if (xhr.getResponseHeader("HX-Retarget")) {
      if (!xhr._placed) toast(noticeText(xhr, sent.elt), xhr.status >= 400 ? "err" : "done", from);
    } else if (xhr.status >= 400) {
      toast(refusal(xhr, sent.elt), "err", from);
    }
  }
  // An answer for a place that is not on the page: htmx would stop with an
  // error and leave the button disabled.
  function checkPlace(e) {
    var to = e.detail.xhr.getResponseHeader("HX-Retarget");
    if (to && to !== "this" && !document.querySelector(to)) e.preventDefault();
  }
  document.addEventListener("htmx:beforeRequest", function (e) {
    var xhr = e.detail.xhr, sent = e.detail.requestConfig, aborted = false;
    xhr.addEventListener("abort", function () { aborted = true; });
    xhr.addEventListener("loadend", function () { if (!aborted) settled(xhr, sent); });
    sent.elt.addEventListener("htmx:beforeOnLoad", checkPlace);
  });

  // After htmx swaps something in, a block marked data-autofocus (a
  // preview to confirm, a saved notice) takes focus, so a keyboard or
  // screen reader user lands on it.
  document.addEventListener("htmx:afterSwap", function (e) {
    var t = e.detail && e.detail.target;
    var el = t && t.querySelector("[data-autofocus]");
    if (el) el.focus();
  });

  // Editing a settings form makes its preview stale: clear it, so Confirm
  // always matches what is in the fields.
  document.addEventListener("input", function (e) {
    var form = e.target.closest && e.target.closest("form.settings-form");
    var slot = form && form.querySelector(".settings-preview");
    if (slot && slot.firstChild) slot.replaceChildren();
  });

  // A form marked data-clears="id" (the Move dialog's) empties that
  // element when edited: a plan shown is always the plan of the fields.
  document.addEventListener("input", function (e) {
    var form = e.target.closest && e.target.closest("form[data-clears]");
    var slot = form && document.getElementById(form.getAttribute("data-clears"));
    if (slot && slot.firstChild) slot.replaceChildren();
  });

  // Copy box: a button with data-copy="text" copies the text and says
  // Copied for a moment. The Clipboard API needs a secure context, which
  // plain HTTP on the tailnet is not, so fall back to a hidden textarea.
  function copyText(text, btn) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "copy-scratch";
      // Inside a modal <dialog> everything outside it is inert, so select and
      // copy fail on a textarea in the body: put it in the open dialog.
      var host = (btn && btn.closest("dialog")) || document.body;
      host.appendChild(ta);
      ta.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (err) {
        ok = false;
      }
      host.removeChild(ta);
      if (btn) btn.focus();
      if (ok) resolve();
      else reject(new Error("copy failed"));
    });
  }
  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-copy]");
    if (!btn) return;
    var label = btn.querySelector("[data-copy-label]") || btn;
    var was = label.textContent;
    copyText(btn.getAttribute("data-copy"), btn).then(
      function () { label.textContent = "Copied"; },
      function () { label.textContent = "Copy failed"; }
    ).then(function () {
      setTimeout(function () { label.textContent = was; }, 1500);
    });
  });

  // A secret's value shown on request leaves with the page: Back (the
  // back-forward cache) and htmx's history find none.
  function dropShown() {
    document.querySelectorAll("[data-shown-secret]").forEach(function (el) { el.remove(); });
  }
  window.addEventListener("pagehide", dropShown);
  document.addEventListener("htmx:beforeHistorySave", dropShown);

  // Live indicator: Live while the server answers, Offline (cross, filled
  // error colours) when the browser is offline or a request fails.
  function setLive(on) {
    document.querySelectorAll("[data-live]").forEach(function (el) {
      el.classList.toggle("badge-ok", on);
      el.classList.toggle("badge-err", !on);
      var dot = el.querySelector("[data-live-on]");
      var off = el.querySelector("[data-live-off]");
      var word = el.querySelector("[data-live-word]");
      if (dot) dot.hidden = !on;
      if (off) off.hidden = on;
      if (word) word.textContent = on ? "Live" : "Offline";
    });
  }
  window.addEventListener("online", function () { setLive(true); });
  window.addEventListener("offline", function () { setLive(false); });
  document.addEventListener("htmx:sseError", function () { setLive(false); });
  document.addEventListener("htmx:sseOpen", function () { setLive(true); });

  // Bars: <i data-width="41.5"> gets that percentage as its width. Set
  // through the CSSOM, which the CSP allows (style attributes it does not).
  function sizeBar(el) {
    var v = parseFloat(el.getAttribute("data-width"));
    if (isFinite(v)) el.style.width = Math.max(0, Math.min(100, v)) + "%";
  }
  function sizeBars(root) {
    root = root || document;
    if (root.matches && root.matches("[data-width]")) sizeBar(root);
    root.querySelectorAll("[data-width]").forEach(sizeBar);
  }
  document.addEventListener("htmx:load", function (e) { sizeBars(e.detail && e.detail.elt); });

  // Charts: <div data-metrics="/apps/x/metrics.json?range=1h"> is drawn
  // with uPlot from that URL's [times, series...] columns. uPlot styles
  // its own elements through the CSSOM, which the CSP allows. CPU (percent)
  // takes the left axis and memory (bytes) the right; gaps are null.
  // The chart takes its colours, grid and fonts from the design tokens
  // (CSS custom properties), read when it is drawn.
  var chartTokens = ["--color-accent", "--color-series-blue", "--color-series-violet", "--color-ok", "--color-warn", "--color-err"];
  function token(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#a3a3a3";
  }
  function bytesText(v) {
    var units = ["B", "KB", "MB", "GB", "TB"];
    var i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (v >= 10 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + " " + units[i];
  }
  function chartNote(el, text) {
    var p = document.createElement("p");
    p.className = "chart-empty";
    p.textContent = text;
    el.replaceChildren(p);
  }
  function drawChart(el, doc) {
    var cols = doc.data || [];
    var has = cols.slice(1).some(function (c) { return c.some(function (v) { return v !== null; }); });
    if (!has) { chartNote(el, "No samples in this window yet."); return; }
    var kinds = doc.kinds || [];
    var hasCPU = kinds.indexOf("cpu") >= 0, hasMem = kinds.indexOf("memory") >= 0;
    var muted = token("--color-muted"), grid = token("--color-edge"), mono = token("--font-mono");
    var colors = chartTokens.map(token);
    var series = [{}];
    (doc.labels || []).forEach(function (label, i) {
      var mem = kinds[i] === "memory";
      series.push({
        label: label, scale: mem ? "mem" : "cpu", stroke: colors[i % colors.length],
        width: 1.5, dash: mem ? [5, 4] : undefined, spanGaps: false,
        value: function (u, v) { return v == null ? "—" : mem ? bytesText(v) : v.toFixed(1) + "%"; }
      });
    });
    var axis = { stroke: muted, font: "11px " + mono, grid: { stroke: grid, width: 1 }, ticks: { stroke: grid, width: 1 } };
    var width = function () { return Math.max(240, el.clientWidth - 32); };
    el.replaceChildren();
    var u = new uPlot({
      width: width(), height: 220, series: series,
      scales: {
        x: { time: true },
        cpu: { range: function (u, min, max) { return [0, Math.max(max || 0, 5)]; } },
        mem: { range: function (u, min, max) { return [0, Math.max(max || 0, 1)]; } }
      },
      axes: [
        Object.assign({}, axis),
        Object.assign({ scale: "cpu", show: hasCPU, size: 56, values: function (u, t) { return t.map(function (v) { return v + "%"; }); } }, axis),
        Object.assign({ scale: "mem", show: hasMem, side: 1, size: 70, values: function (u, t) { return t.map(bytesText); } }, axis, { grid: { show: false } })
      ]
    }, cols, el);
    el._plot = u;
    el._doc = doc;
    if (typeof ResizeObserver === "function") {
      el._resize = new ResizeObserver(function () { u.setSize({ width: width(), height: 220 }); });
      el._resize.observe(el);
    }
  }
  function initCharts(root) {
    root = root || document;
    var els = [];
    if (root.matches && root.matches("[data-metrics]")) els.push(root);
    root.querySelectorAll("[data-metrics]").forEach(function (e) { els.push(e); });
    els.forEach(function (el) {
      if (el.hasAttribute("data-drawn") || typeof uPlot === "undefined") return;
      el.setAttribute("data-drawn", "");
      fetch(el.getAttribute("data-metrics"), { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { if (!r.ok) throw new Error("metrics " + r.status); return r.json(); })
        .then(function (doc) { drawChart(el, doc); })
        .catch(function () { chartNote(el, "The metrics could not be loaded."); });
    });
  }
  document.addEventListener("htmx:load", function (e) { initCharts(e.detail && e.detail.elt); });
  function dropChart(el) {
    if (el._resize) { el._resize.disconnect(); el._resize = null; }
    if (el._plot) { el._plot.destroy(); el._plot = null; }
  }
  // A chart leaving the page releases its plot and observer.
  document.addEventListener("htmx:beforeCleanupElement", function (e) {
    var el = e.detail && e.detail.elt;
    if (!el || !el.hasAttribute || !el.hasAttribute("data-metrics")) return;
    dropChart(el);
  });
  // When the theme changes under a page, CSS changes the rest; the charts,
  // drawn on a canvas, are drawn again. It changes with the computer's, with
  // data-theme on <html>, and for print, which is always light. What the
  // person changed on a chart stays: its zoom, and the series hidden.
  function redrawCharts() {
    document.querySelectorAll("[data-metrics]").forEach(function (el) {
      if (!el._plot) return;
      var x = el._plot.scales.x, from = x.min, to = x.max;
      var shown = el._plot.series.map(function (s) { return s.show; });
      dropChart(el);
      drawChart(el, el._doc);
      if (from != null && to != null) el._plot.setScale("x", { min: from, max: to });
      shown.forEach(function (show, i) { if (i > 0 && !show) el._plot.setSeries(i, { show: false }); });
    });
  }
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", redrawCharts);
  window.matchMedia("print").addEventListener("change", redrawCharts);
  new MutationObserver(redrawCharts).observe(document.documentElement, { attributeFilter: ["data-theme"] });

  // The theme switch changes the theme in place: loading the page again would
  // lose a token it shows once, what was typed, and the query. The header
  // makes a kept choice a 200 and a lost session a 401. Any answer but a 200
  // sends the form as without JavaScript. With no answer within 10 seconds
  // the theme stays, as leaving the page would lose just as much. One at a
  // time, so the last choice is the one kept; the limit keeps one that gets
  // no answer from holding up the next.
  var themeTurn = Promise.resolve();
  document.addEventListener("submit", function (e) {
    var form = e.target, btn = e.submitter;
    if (!form.matches('form[action="/theme"]') || !btn || form.hasAttribute("data-reload")) return;
    e.preventDefault();
    var body = new URLSearchParams(new FormData(form));
    body.set("theme", btn.value);
    themeTurn = themeTurn.then(function () {
      return fetch("/theme", {
        method: "POST", credentials: "same-origin", headers: { "HX-Request": "true" }, body: body,
        signal: AbortSignal.timeout(10000)
      });
    }).then(function (r) {
      setLive(true);
      if (r.status !== 200) {
        form.setAttribute("data-reload", "");
        form.requestSubmit(btn);
        return;
      }
      if (btn.value === "system") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", btn.value);
      form.querySelectorAll("button[aria-pressed]").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === btn));
      });
    }, function () { setLive(false); });
  });

  // Relative times: <time datetime data-ago="1080"> was 1080 seconds old by
  // the server's clock when it came, and its words are kept right as time goes
  // by. Only the time since then is the browser's, so a wrong clock does no
  // harm; of its two clocks the one further on counts, as one may stand still
  // while the computer sleeps and the other may be set back.
  // The rules are Ago's, in components/time.templ.
  function agoText(s, iso) {
    var minute = 60, hour = 60 * minute, day = 24 * hour;
    if (s <= -minute || s >= 30 * day) return iso.slice(0, 10) + " " + iso.slice(11, 16) + " UTC";
    if (s < minute) return "just now";
    if (s < hour) return Math.floor(s / minute) + " min ago";
    if (s < day) return Math.floor(s / hour) + " h ago";
    if (s < 2 * day) return "yesterday";
    return Math.floor(s / day) + " days ago";
  }
  function refreshTimes() {
    document.querySelectorAll("time[data-ago]").forEach(function (el) {
      if (!el._came) el._came = { ago: Number(el.getAttribute("data-ago")), date: Date.now(), run: performance.now() };
      var since = Math.max(Date.now() - el._came.date, performance.now() - el._came.run);
      var text = agoText(el._came.ago + Math.floor(since / 1000), el.getAttribute("datetime"));
      if (el.textContent !== text) el.textContent = text;
      // Grown so old that it is exact by itself: it is said once.
      var exact = el.nextElementSibling;
      if (exact && exact.matches(".time-exact") && exact.textContent === text) {
        exact.remove();
        el.removeAttribute("data-ago");
      }
    });
  }
  document.addEventListener("htmx:load", refreshTimes);
  // A hidden tab's timers may be held back.
  document.addEventListener("visibilitychange", function () { if (!document.hidden) refreshTimes(); });
  setInterval(refreshTimes, 60000);

  // The sign for unread notifications (components.UnreadMark), on the bell, in
  // the sidebar and before the tab's title. While the page is looked at it is
  // asked again every 30 seconds, and at once when the page is looked at or
  // gone back to. A hidden tab, of which only the title shows, asks every 2
  // minutes. An answer that is none, or not the count, changes nothing and says nothing.
  // Once nobody is signed in any more (401) it isn't asked again: the page's
  // next click leads to the sign-in page.
  var titleNow = document.title.replace(/^\(\d+\+?\) /, "");
  var asking = false, signedOut = false;
  function askUnread() {
    if (asking || signedOut || !document.querySelector("[data-unread]")) return;
    asking = true;
    var stop = new AbortController(), limit = setTimeout(function () { stop.abort(); }, 20000);
    fetch("/notifications/unread", { credentials: "same-origin", redirect: "error", headers: { "HX-Request": "true" }, signal: stop.signal })
      .then(function (r) {
        if (r.status === 401) signedOut = true;
        if (!r.ok) throw new Error("unread " + r.status);
        return r.json();
      })
      .then(showUnread)
      .catch(function () {})
      .then(function () { clearTimeout(limit); asking = false; });
  }
  function showUnread(n) {
    document.querySelectorAll("[data-unread]").forEach(function (el) {
      el.hidden = !n.count;
      el.classList.toggle("unread-critical", n.critical);
      el.querySelector("[data-unread-sign]").hidden = !n.critical;
      var count = el.querySelector("[data-unread-count]"), said = el.querySelector("[data-unread-said]");
      if (count.textContent !== n.count) count.textContent = n.count;
      if (said.textContent !== n.said) said.textContent = n.said;
    });
    var title = (n.count ? "(" + n.count + ") " : "") + titleNow;
    if (document.title !== title) document.title = title;
  }
  setInterval(function () { if (!document.hidden) askUnread(); }, 30000);
  setInterval(function () { if (document.hidden) askUnread(); }, 120000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden) askUnread(); });
  window.addEventListener("pageshow", function (e) { if (e.persisted) askUnread(); });

  // Figures that are read again: <div data-refresh="/platform"> holds parts
  // (data-part, each with an id), and once a minute the address answers with
  // the same parts. One that says something new takes the old one's place. It
  // is a help, not an action: nothing is announced, the focus and what is on
  // the screen stay where they are, and no answer, or one that isn't the parts
  // (the session is over), changes nothing: the page goes on saying when its
  // figures were read. It waits a turn while a menu or a dialog is open, text
  // is selected or a button is held.
  var refreshing = false;
  function refreshWaits(box) {
    var marked = window.getSelection();
    return document.hidden || document.querySelector("details[data-menu][open], dialog[open]") !== null || box.matches(":active") ||
      marked && !marked.isCollapsed && marked.containsNode(box, true);
  }
  // saying is a part as the server made it, without what changes by itself:
  // the ages, which refreshTimes keeps, and what the person opened.
  function saying(part) {
    var copy = part.cloneNode(true);
    copy.querySelectorAll("time[data-ago]").forEach(function (el) {
      el.removeAttribute("data-ago");
      el.textContent = "";
    });
    copy.querySelectorAll("details[open]").forEach(function (el) { el.removeAttribute("open"); });
    return copy.innerHTML;
  }
  function replacePart(old, part) {
    var a = document.activeElement, had = old.contains(a), id = had && a.id;
    var wrap = old.querySelector(".table-wrap"), left = wrap ? wrap.scrollLeft : 0;
    old.replaceWith(part);
    restoreOpen();
    wrap = part.querySelector(".table-wrap");
    if (wrap) wrap.scrollLeft = left;
    if (!had) return;
    // What had the focus may be gone: then its part takes it.
    var to = id && document.getElementById(id);
    if (!to || !part.contains(to)) {
      to = part;
      part.tabIndex = -1;
    }
    to.focus({ preventScroll: true });
  }
  function refreshFigures() {
    var box = document.querySelector("[data-refresh]");
    if (!box || refreshing || refreshWaits(box)) return;
    refreshing = true;
    var stop = new AbortController(), limit = setTimeout(function () { stop.abort(); }, 20000);
    fetch(box.getAttribute("data-refresh"), { credentials: "same-origin", redirect: "error", headers: { "HX-Request": "true" }, signal: stop.signal })
      .then(function (r) {
        // Signed out, no operator any more, or no such node: asking again
        // is of no use.
        if (r.status === 401 || r.status === 404) box.removeAttribute("data-refresh");
        if (!r.ok) throw new Error("figures " + r.status);
        return r.text();
      })
      .then(function (text) {
        if (refreshWaits(box)) return;
        var doc = new DOMParser().parseFromString(text, "text/html");
        var olds = Array.prototype.slice.call(box.querySelectorAll("[data-part]"));
        var parts = olds.map(function (old) { return doc.getElementById(old.id); });
        if (parts.some(function (part) { return !part; })) return;
        // The topmost thing in sight stays at its height.
        var mark = olds.find(function (old) { return old.getBoundingClientRect().bottom > 0; });
        var id = mark && mark.id, top = mark && mark.getBoundingClientRect().top;
        olds.forEach(function (old, i) {
          if (saying(old) !== saying(parts[i])) replacePart(old, document.importNode(parts[i], true));
        });
        refreshTimes();
        if (window.scrollY > 0 && id) window.scrollBy({ top: document.getElementById(id).getBoundingClientRect().top - top, behavior: "instant" });
      })
      .catch(function () {})
      .then(function () { clearTimeout(limit); refreshing = false; });
  }
  setInterval(refreshFigures, 60000);

  // Log tail: <div data-log> receives one line per event (htmx-ext-sse
  // appends it). Keep the last 500 lines, and follow the tail unless the
  // reader scrolled up.
  var logMax = 500;
  // logWaiting empties a log panel down to its waiting line, which the
  // first line or the stream's end replaces (watchLog).
  function logWaiting(el) {
    var w = document.createElement("div");
    w.className = "sg-log-line sg-log-marker";
    w.setAttribute("data-log-wait", "");
    w.textContent = "Waiting for log lines…";
    el.replaceChildren(w);
    el.setAttribute("aria-busy", "true");
  }
  function watchLog(el) {
    if (el._watched) return;
    el._watched = true;
    // follow is whether the reader is at the bottom, kept from scroll
    // events: measuring after a line is appended would see the new line's
    // height as "scrolled up".
    var follow = true;
    el.addEventListener("scroll", function () {
      follow = el.scrollHeight - el.scrollTop - el.clientHeight < 4;
    });
    new MutationObserver(function (muts) {
      // A line starting with "# " is a note from the server (a node that
      // did not answer, a cut), not the app's output: dim it.
      // Anything else arriving (a line, the end note) ends the wait.
      var arrived = false;
      muts.forEach(function (m) {
        m.addedNodes.forEach(function (n) {
          if (n.nodeType !== 1 || n.hasAttribute("data-log-wait")) return;
          arrived = true;
          if (n.classList.contains("sg-log-line") &&
              n.textContent.indexOf("# ") === 0) n.classList.add("sg-log-marker");
        });
      });
      if (arrived) {
        var wait = el.querySelector("[data-log-wait]");
        if (wait) wait.remove();
        el.removeAttribute("aria-busy");
      }
      while (el.childElementCount > logMax) el.removeChild(el.firstElementChild);
      if (follow) el.scrollTop = el.scrollHeight;
    }).observe(el, { childList: true });
  }
  function initLogs(root) {
    root = root || document;
    if (root.matches && root.matches("[data-log]")) watchLog(root);
    root.querySelectorAll("[data-log]").forEach(watchLog);
  }
  document.addEventListener("htmx:load", function (e) { initLogs(e.detail && e.detail.elt); });

  // On a short window the entry of this page may be below the sidebar's edge:
  // the list alone is scrolled to it, never the page.
  function showActiveEntry() {
    var nav = document.querySelector(".nav");
    var entry = nav && nav.querySelector('[aria-current="page"]');
    if (!entry) return;
    var n = nav.getBoundingClientRect(), r = entry.getBoundingClientRect();
    if (r.top < n.top || r.bottom > n.bottom) nav.scrollTop += r.top - n.top - (nav.clientHeight - r.height) / 2;
  }

  function ready() {
    showActiveEntry();
    sizeBars(document);
    initCharts(document);
    initLogs(document);
    refreshTimes();
    if (navigator.onLine === false) setLive(false);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", ready);
  } else {
    ready();
  }
})();
