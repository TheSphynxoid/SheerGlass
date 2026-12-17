//go:build browser

package ui

import (
	"fmt"
	"strings"
	"testing"
)

// The sidebar scrolls on its own in a short window, the folded icon rail of
// a narrow one too: its last item and its foot can be reached and clicked,
// and scrolling the page leaves it where it is. The operator's platform pages
// have the longest. With SG_SHOTS set, a picture of each, scrolled down.
func TestBrowserSidebarScrolls(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	pages := []string{"/platform", "/platform/nodes", "/"}
	for _, size := range [][2]int{{1280, 600}, {1280, 480}, {390, 600}} {
		for _, light := range []bool{false, true} {
			theme := map[bool]string{false: "dark", true: "light"}[light]
			t.Run(fmt.Sprintf("%dx%d-%s", size[0], size[1], theme), func(t *testing.T) {
				t.Parallel()
				shots := newPageShots()
				do := map[string]func(){}
				for i, p := range pages {
					name := fmt.Sprintf("sidebar-%s-%s-%dx%d", strings.Trim(strings.ReplaceAll(p, "/", "-"), "-"), theme, size[0], size[1])
					if p == "/" {
						name = fmt.Sprintf("sidebar-overview-%s-%dx%d", theme, size[0], size[1])
					}
					do[fmt.Sprint("shot", i+1)] = func() {
						if err := shots.take(name); err != nil {
							t.Errorf("picture %s: %v", name, err)
						}
					}
				}
				got := eachPage(t, f, pages, browseOpts{Width: size[0], Height: size[1], Light: light, Shots: shots, Do: do}, `
					const bad = [];
					const side = document.querySelector(".sidebar"), nav = side.querySelector(".nav");
					const items = [...nav.querySelectorAll(".nav-item")], last = items[items.length - 1];
					if (!/auto|scroll/.test(getComputedStyle(nav).overflowY)) bad.push("the list does not scroll: " + getComputedStyle(nav).overflowY);
					if (nav.scrollHeight > nav.clientHeight + 1) out.overflows = "yes";
					// clickable reports whether e is in the window and on top where it is.
					const clickable = (e, what) => {
						const r = e.getBoundingClientRect();
						if (!r.width || !r.height) return bad.push(what + " has no box");
						const x = r.left + r.width / 2, y = r.top + r.height / 2;
						if (y < 0 || y > innerHeight || x < 0 || x > innerWidth) return bad.push(what + " is at " + Math.round(x) + "," + Math.round(y) + ", outside the window");
						const hit = document.elementFromPoint(x, y);
						if (!hit || !(hit === e || e.contains(hit))) bad.push(what + " is under " + (hit ? hit.tagName + "." + hit.className : "nothing"));
					};
					// The page scrolled to its end first: the sidebar stays.
					scrollTo(0, document.documentElement.scrollHeight);
					await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
					const s = side.getBoundingClientRect();
					if (Math.abs(s.top) > 0.5 || s.bottom > innerHeight + 0.5) bad.push("with the page scrolled the sidebar is at " + s.top + " to " + s.bottom + " of " + innerHeight);
					nav.scrollTop = nav.scrollHeight;
					await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
					if (out.overflows === "yes" && nav.scrollTop === 0) bad.push("the list did not scroll");
					clickable(last, "the last item, " + last.textContent.trim());
					const foot = side.querySelector(".sidebar-docs");
					if (innerWidth > 900) clickable(foot, "Docs at the sidebar's foot");
					const account = [...document.querySelectorAll("summary")].find((e) => e.textContent.includes("Account"));
					if (!account) bad.push("no account menu");
					else clickable(account, "the account menu");
					await t.server("shot" + visit);
					return bad;`)
				if size[1] <= 600 && got.Out["overflows"] != "yes" {
					t.Error("no sidebar was taller than the window: the test looked at nothing")
				}
			})
		}
	}
}
