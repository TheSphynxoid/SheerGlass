// Command compat checks that a release can be fetched and verified by the
// internal/release it is built with. scripts/compat-release.sh builds it
// with that of older releases, so it uses only what v0.17.4 has. It serves
// the release on a loopback address, as GitHub's API does.
//
//	compat <release directory> <root public key file> [<text a refusal must have>]
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "compat:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: compat <release directory> <root public key file> [<text a refusal must have>]")
	}
	dir := args[0]
	kb, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	roots, err := release.ParsePublicKeys(kb)
	if err != nil {
		return err
	}
	// Not through ParseManifest: the control's release.json is one it refuses.
	var want struct {
		Version string
		Schema  int
	}
	mb, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(mb, &want); err != nil {
		return err
	}
	srv, err := serve(dir, want.Version)
	if err != nil {
		return err
	}
	defer srv.Close()
	stage, err := os.MkdirTemp("", "compat-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	src := release.Source{APIURL: srv.URL, Repo: "test/compat", Roots: roots}
	if v, err := src.Latest(ctx); err != nil || v != want.Version {
		return fmt.Errorf("the newest release is %q, %v; want %s", v, err, want.Version)
	}
	// What the root side of an upgrade asks for, on either architecture.
	names := []string{"sheerglassd-linux-amd64", "sheerglass-agent-linux-amd64", "sheerglassd-linux-arm64", "sheerglass-agent-linux-arm64"}
	m, err := src.Fetch(ctx, want.Version, names, stage)
	if len(args) == 3 {
		if err == nil || !strings.Contains(err.Error(), args[2]) {
			return fmt.Errorf("fetching gave %v; want a refusal with %q", err, args[2])
		}
		fmt.Printf("%s refused: %v\n", want.Version, err)
		return nil
	}
	if err != nil {
		return err
	}
	if m.Version != want.Version || m.Schema != want.Schema {
		return fmt.Errorf("got %s with schema %d, want %s with %d", m.Version, m.Schema, want.Version, want.Schema)
	}
	for _, n := range names {
		a, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(stage, n))
		if err != nil {
			return err
		}
		if !bytes.Equal(a, b) {
			return fmt.Errorf("%s arrived changed", n)
		}
	}
	fmt.Printf("%s fetched and verified\n", want.Version)
	return nil
}

// serve answers like GitHub's API for a repository with one release, whose
// assets are the files in dir.
func serve(dir, version string) (*httptest.Server, error) {
	type asset struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var assets []asset
	for i, e := range entries {
		fi, err := e.Info()
		if err != nil {
			return nil, err
		}
		assets = append(assets, asset{i, e.Name(), fi.Size()})
	}
	rel := map[string]any{"tag_name": version, "draft": false, "prerelease": false, "assets": assets}
	answer := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) }
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/test/compat/releases", answer([]any{rel}))
	mux.HandleFunc("GET /repos/test/compat/releases/tags/"+version, answer(rel))
	mux.HandleFunc("GET /repos/test/compat/releases/assets/{id}", func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || i < 0 || i >= len(assets) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(dir, assets[i].Name))
	})
	return httptest.NewServer(mux), nil
}
