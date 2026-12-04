# Vendored UI assets

Third-party files embedded in the binary and served from `/assets/` under
content-hashed names. Nothing is loaded from a third-party origin at runtime.
`TestVendoredChecksums` checks every file under `vendor/` and `fonts/`
against this table. To upgrade one, fetch it from its official source,
replace the file and update its row.

| File | Version | Source | sha256 | Licence |
|---|---|---|---|---|
| `vendor/htmx.min.js` | htmx 2.0.11 | https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/dist/htmx.min.js | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717` | 0BSD |
| `vendor/htmx.LICENSE.txt` | htmx 2.0.11 | https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/LICENSE | `d3d2456f76414f2456104660ebd65aff1c04cd7966b942bdabd63f3cdb316a38` | 0BSD |
| `vendor/sse.js` | htmx-ext-sse 2.2.4 | https://cdn.jsdelivr.net/npm/htmx-ext-sse@2.2.4/dist/sse.min.js | `98a46496de0c3605fbffdce9167ba427bdd9553184f83f149c261891a92c0136` | 0BSD |
| `vendor/sse.LICENSE.txt` | htmx-ext-sse 2.2.4 | https://cdn.jsdelivr.net/npm/htmx-ext-sse@2.2.4/LICENSE | `a17d224ce9afdc21ec9491b76a2f5d036d19aa641ac4f85ca29c21f9f7e54fdf` | 0BSD |
| `vendor/uPlot.iife.min.js` | uPlot 1.6.32 | https://cdn.jsdelivr.net/npm/uplot@1.6.32/dist/uPlot.iife.min.js | `19c8d4c6ad88929a79f4ae49d6f7161566dfd0ba3d15cc495e974f787eb78f1f` | MIT |
| `vendor/uPlot.min.css` | uPlot 1.6.32 | https://cdn.jsdelivr.net/npm/uplot@1.6.32/dist/uPlot.min.css | `df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04` | MIT |
| `vendor/uPlot.LICENSE.txt` | uPlot 1.6.32 | https://cdn.jsdelivr.net/npm/uplot@1.6.32/LICENSE | `8f989229699b4fe2f1a0432d0e9edc338a8a911e250e2d1b01ecd770a5f5b1bd` | MIT |
| `fonts/InterVariable.woff2` | Inter 4.1 | https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip (`web/InterVariable.woff2`) | `693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3` | OFL-1.1 |
| `fonts/Inter.OFL.txt` | Inter 4.1 | https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip (`LICENSE.txt`) | `262481e844521b326f5ecd053e59b98c8b2da78c8ee1bdbb6e8174305e54935a` | OFL-1.1 |
| `fonts/GeistMono-Variable.woff2` | Geist Mono 1.9.2 | https://github.com/vercel/geist-font/releases/download/v1.9.2/geist-font-v1.9.2.zip (`geist-font/GeistMono/webfonts/GeistMono[wght].woff2`) | `5d93ee62680bbec1abc5405c2658311f9396f6f9a821ef8551ec463887e600d4` | OFL-1.1 |
| `fonts/GeistMono.OFL.txt` | Geist Mono 1.9.2 | https://github.com/vercel/geist-font/releases/download/v1.9.2/geist-font-v1.9.2.zip (`geist-font/OFL.txt`) | `021caa749f89fecd7c2e40a50499de29e84d2bc19251659b47d499c2fbfffc17` | OFL-1.1 |

## Not embedded as files

- **Icons:** Lucide (https://lucide.dev, ISC licence). Pages copy the SVG
  markup of the icons they use inline into their templ components; no icon
  file or font is shipped. Each component that adds an icon names it.
- **Tailwind CSS** v4.3.5 (MIT) is a build tool, not an asset: the
  standalone binary is downloaded by `build.sh gen` from
  https://github.com/tailwindlabs/tailwindcss/releases/tag/v4.3.5 and
  verified against `internal/ui/tools/tailwind.sha256`, whose lines are
  copied from that release's `sha256sums.txt`.
- **templ** v0.3.1118 (MIT) is a Go tool pinned in `go.mod`.
