//go:build !docker

package docker

import "context"

// The unit tests' fake engines serve no image: every image has no labels,
// so the containers they list as managed are SheerGlass's
// (madeBySheerGlass). TestManagedOnlyWhenSheerGlassSaidSo sets its own.
func init() {
	fakeImageLabels = func(context.Context, string) (map[string]string, error) { return map[string]string{}, nil }
}
