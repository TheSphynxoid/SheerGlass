package docker

import "context"

// The unit tests' fake engines serve no image: every image has no labels,
// so the containers they list as managed are SheerGlass's (owns).
// TestManagedOnlyWhenSheerGlassSaidSo sets its own, and the tests against
// a real engine (newEnv) read the engine's.
func init() {
	fakeImageLabels = func(context.Context, string) (map[string]string, error) { return map[string]string{}, nil }
}
