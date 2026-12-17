//go:build browser

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// setDisk makes node's data disk full to used of its 500 GB, as of now. The
// report is encrypted (v0.20.0): it is opened, changed and sealed again.
func setDisk(t *testing.T, f *uiFixture, node string, used int64) func() {
	return func() {
		ctx := context.Background()
		var id string
		if err := store.Unscoped(f.st, "test: another figure").QueryRowContext(ctx, `SELECT id FROM nodes WHERE name=?`, node).Scan(&id); err != nil {
			t.Error(err)
			return
		}
		bodies, err := storetest.Plain(ctx, f.st, "node_reports", "body", "node_id=?", id)
		if err != nil || len(bodies) != 1 {
			t.Errorf("the report of %s: %v, %v", node, bodies, err)
			return
		}
		var rep map[string]any
		if err := json.Unmarshal([]byte(bodies[0]), &rep); err != nil {
			t.Error(err)
			return
		}
		rep["disks"].([]any)[1].(map[string]any)["used_bytes"] = used * gb
		b, err := json.Marshal(rep)
		if err == nil {
			err = storetest.Exec(ctx, f.st, `UPDATE node_reports SET body=? WHERE node_id=?`, string(b), id)
		}
		if err != nil {
			t.Error(err)
		}
	}
}

// holdTimers keeps the page's own repeated work for the test to run.
const holdTimers = `
	window.repeated = [];
	const realInterval = window.setInterval;
	window.setInterval = (run, ms) => { window.repeated.push({ run, ms }); return realInterval(() => {}, 1e9); };`

// ticks is the script's start: tick runs what the page does each minute, and
// returns once the figures' answer, if it asked, has been dealt with.
const ticks = `
	let asks = [];
	const real = window.fetch;
	window.fetch = (to, o) => {
		let p = real(to, o);
		if (!String(to).startsWith("/platform")) return p;
		if (window.mangle) p = p.then(async (r) => new Response(window.mangle(await r.text()), { status: r.status }));
		asks.push(p.then((r) => r.clone().text(), () => {}).catch(() => {}));
		return p;
	};
	const tick = async () => {
		asks = [];
		repeated.filter((r) => r.ms === 60000).forEach((r) => r.run());
		await Promise.all(asks);
		for (let i = 0; i < 10; i++) await new Promise((done) => setTimeout(done));
		return asks.length;
	};
	const cell = (node) => document.querySelector("#node-row-" + node + ' [data-label="Data disk"] b').textContent;
	const read = () => document.querySelector("#platform-read");`

// Once a minute the figures are read again. The focus, the place on the page
// and an opened list stay; a menu, a dialog or a selected text holds it off; a
// failure and a session that is over say and change nothing.
func TestBrowserFiguresRefresh(t *testing.T) {
	t.Parallel()
	var nodes []boxNode
	for i := range 12 {
		n := fiveNodes()[2] // an older agent: each is an item of the list
		n.name = fmt.Sprintf("west-%d", i+1)
		nodes = append(nodes, n)
	}
	f := newBox(t, append(nodes, fiveNodes()[4]))
	// Each look at the figures is a minute after the one before.
	start, looks := time.Now(), atomic.Int64{}
	f.ui.now = func() time.Time { return start.Add(time.Duration(looks.Add(1)) * time.Minute) }
	got := browse(t, f, f.client, "/platform", browseOpts{Early: holdTimers, Height: 500,
		Do: map[string]func(){
			"97": setDisk(t, f, "north-2", 486), "98": setDisk(t, f, "north-2", 491), "99": setDisk(t, f, "north-2", 496), "50": setDisk(t, f, "north-2", 250),
			"end": func() {
				if err := f.sessions.End(context.Background(), f.cookie); err != nil {
					t.Error(err)
				}
			},
		},
		Script: ticks + `
			const first = read(), counts = document.querySelector("#platform-counts");
			out.before = cell("north-2");
			// The focus, the place and what is open.
			document.querySelector("#attention-more").open = true;
			const link = document.querySelector("#node-link-north-2");
			link.focus();
			const at = link.getBoundingClientRect().top;
			out.scrolled = scrollY > 0;
			await t.server("97");
			out.asked = await tick();
			out.after = cell("north-2");
			const now = document.querySelector("#node-link-north-2");
			out.replaced = now !== link;
			out.focus = document.activeElement === now;
			out.moved = Math.round(now.getBoundingClientRect().top - at);
			out.open = document.querySelector("#attention-more").open;
			out.readAgain = read() !== first;
			out.sameStays = document.querySelector("#platform-counts") === counts;
			// What is in the way.
			await t.server("98");
			const menu = document.querySelector('details[data-menu]');
			menu.open = true;
			out.menu = await tick() + " " + cell("north-2");
			menu.open = false;
			const dialog = document.querySelector("#box-secret-set");
			dialog.showModal();
			out.dialog = await tick() + " " + cell("north-2");
			dialog.close();
			getSelection().selectAllChildren(document.querySelector("#platform-self"));
			out.selected = await tick() + " " + cell("north-2");
			getSelection().removeAllRanges();
			Object.defineProperty(document, "hidden", { configurable: true, value: true });
			out.hidden = await tick() + " " + cell("north-2");
			delete document.hidden;
			// Without one of the parts the answer changes nothing: figures of
			// two reads never stand side by side.
			window.mangle = (html) => html.replace('id="platform-self"', 'id="another"');
			out.partMissing = await tick() + " " + cell("north-2");
			window.mangle = null;
			out.free = await tick() + " " + cell("north-2");
			// Opened while the answer is under way.
			await t.server("99");
			const asking = tick();
			menu.open = true;
			await asking;
			out.meanwhile = cell("north-2") + " " + menu.open;
			menu.open = false;
			// What had the focus is gone: its part has it.
			document.querySelector("#attention-disk-north-2-data").focus();
			await t.server("50");
			await tick();
			out.gone = document.activeElement.id;
			// No answer, and a session that is over.
			const last = read();
			await t.network("cut");
			out.cut = await tick() + " " + cell("north-2");
			await t.network("up");
			await t.server("end");
			out.ended = await tick() + " " + cell("north-2") + " " + location.pathname;
			out.stopped = await tick();
			out.stillRead = read() === last;
			out.messages = document.querySelectorAll("#toasts > *").length;
			out.live = document.querySelector("[data-live-word]").textContent;
			out.violations = t.violations.join("; ");`})
	wantOut(t, got, map[string]string{"before": "96%", "scrolled": "true", "asked": "1", "after": "97%", "replaced": "true", "focus": "true", "moved": "0", "open": "true",
		"readAgain": "true", "sameStays": "true", "menu": "0 97%", "dialog": "0 97%", "selected": "0 97%", "hidden": "0 97%", "partMissing": "1 97%", "free": "1 98%", "meanwhile": "98% true",
		"gone": "platform-attention", "cut": "1 50%", "ended": "1 50% /platform", "stopped": "0", "stillRead": "true", "messages": "0", "live": "Live", "violations": ""})
}

// opPages are the operator's pages with figures, of a box in every state.
func opPages(t *testing.T) (*secretsFixture, []string) {
	t.Helper()
	long := fiveNodes()[2]
	long.name = "a-quite-long-name-in-the-cellar"
	silent := fiveNodes()[1]
	silent.name, silent.dockerSilent = "south-2", true
	nodes := append(fiveNodes(), long, silent)
	pages := []string{"/platform", "/platform/nodes"}
	for _, n := range nodes {
		pages = append(pages, "/platform/nodes/"+n.name)
	}
	return &secretsFixture{uiFixture: newBox(t, nodes)}, pages
}

// The operator's pages fit every width, and every disk of every node is in
// sight on a phone: none is out of the window in a table that scrolls.
func TestBrowserPlatformFits(t *testing.T) {
	t.Parallel()
	f, pages := opPages(t)
	for _, width := range []int{1280, 900, 600, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, pages, browseOpts{Width: width}, `
				const bad = [], content = document.querySelector(".content");
				if (document.documentElement.scrollWidth > innerWidth) bad.push("is " + document.documentElement.scrollWidth + " px wide");
				if (content.scrollWidth > content.clientWidth) bad.push("has content " + content.scrollWidth + " px wide in " + content.clientWidth);
				for (const p of document.querySelectorAll(".panel")) if (p.scrollWidth > p.clientWidth + 1) bad.push("a panel scrolls: " + p.textContent.trim().slice(0, 20));
				for (const c of document.querySelectorAll('[data-label="Docker disk"], [data-label="Data disk"]')) {
					out.disks = Number(out.disks || 0) + 1;
					if (c.getBoundingClientRect().right > innerWidth) bad.push("a disk is out of sight");
				}
				for (const m of document.querySelectorAll(".meter")) {
					const r = m.getBoundingClientRect(), l = m.querySelector("line").getBoundingClientRect();
					if (r.width < 60 || Math.abs(l.width / r.width * 100 - Number(m.getAttribute("aria-valuenow"))) > 1.5) bad.push(m.getAttribute("aria-label") + "'s bar is " + l.width + " of " + r.width);
				}
				return bad;`)
			if got.Out["disks"] != "14" {
				t.Errorf("looked at %s disks, want 14", got.Out["disks"])
			}
		})
	}
}

// What an operator must tell apart can be told apart where the computer
// forces its colours, and every text can be read in both themes.
func TestBrowserPlatformReadable(t *testing.T) {
	t.Parallel()
	f, pages := opPages(t)
	for _, o := range []browseOpts{{}, {Light: true}, {ForcedColours: true}, {Light: true, ForcedColours: true}} {
		t.Run(fmt.Sprintf("light %t forced %t", o.Light, o.ForcedColours), func(t *testing.T) {
			t.Parallel()
			got := eachPage(t, f, pages, o, `
				const bad = new Set();
				const rgb = (c) => { const x = document.createElement("canvas").getContext("2d", { willReadFrequently: true }); x.fillStyle = c; x.fillRect(0, 0, 1, 1); return [...x.getImageData(0, 0, 1, 1).data]; };
				const lum = (c) => c.slice(0, 3).map((v) => v / 255).map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);
				const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
				const panel = rgb(getComputedStyle(document.querySelector(".panel")).backgroundColor);
				for (const e of document.querySelectorAll(".panel .cell-note, .panel .time-exact, .panel .node-link, .panel .need-text p, .panel .stat-sub, .panel dt, .panel .link")) {
					out.texts = Number(out.texts || 0) + 1;
					if (ratio(rgb(getComputedStyle(e).color), panel) < 4.5) bad.add(e.className + " " + getComputedStyle(e).color);
				}
				for (const m of document.querySelectorAll(".meter line")) {
					out.bars = Number(out.bars || 0) + 1;
					if (ratio(rgb(getComputedStyle(m).stroke), panel) < 3) bad.add("a bar " + getComputedStyle(m).stroke);
					if (m.closest(".meter-old") && getComputedStyle(m).strokeDasharray === "none") bad.add("an old bar looks like a fresh one");
				}
				return [...bad];`)
			if len(got.Out["texts"]) < 2 || len(got.Out["bars"]) < 2 {
				t.Errorf("looked at %s texts and %s bars: too few", got.Out["texts"], got.Out["bars"])
			}
		})
	}
}
