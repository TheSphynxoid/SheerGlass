// Package sheerglass holds the documentation that ships inside the binaries:
// llms.txt and the operating docs it links to, so a box serves the docs of
// the release it runs and the CLI has its own copy (see internal/docs).
package sheerglass

import "embed"

// Docs is the shipped documentation, at its paths in the repository.
//
//go:embed llms.txt README.md AGENTS.md LICENSE NOTICE
//go:embed docs/agents.md docs/api.md docs/changes.md docs/openapi.json docs/sheerglass.schema.json docs/install.md docs/releasing.md docs/follow-ups.md
//go:embed docs/runbooks/*.md
//go:embed docs/brand/banner.svg
//go:embed internal/spec/testdata/galerie.yaml docs/example.sheerglass.yaml
var Docs embed.FS

// SecurityNotice is the list of security fixes this build was made with
// (see release.ParseNotice), so that a server that never reached the
// internet still knows every flaw published before its own release.
//
//go:embed release/security.json
var SecurityNotice []byte
