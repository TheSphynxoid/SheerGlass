// Package sheerglass holds the documentation that ships inside the binaries:
// llms.txt and the operating docs it links to, so a box serves the docs of
// the release it runs and the CLI prints them offline (see internal/docs).
package sheerglass

import "embed"

// Docs is the shipped documentation, at its paths in the repository.
//
//go:embed llms.txt README.md AGENTS.md LICENSE NOTICE
//go:embed docs/agents.md docs/api.md docs/openapi.json docs/sheerglass.schema.json docs/install.md docs/releasing.md docs/follow-ups.md
//go:embed docs/runbooks/*.md
//go:embed docs/brand/banner.svg
//go:embed internal/spec/testdata/galerie.yaml
var Docs embed.FS
