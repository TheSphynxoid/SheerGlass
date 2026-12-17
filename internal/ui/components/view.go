package components

import "context"

// DefaultTheme is the theme of a browser that has not chosen one: "system"
// follows the computer's setting.
const DefaultTheme = "system"

// View is what the templates know of the request besides their props: the
// browser's own preferences and the page it is on. The server puts it in
// the context of every request, so Document and LayoutProps need not carry
// it.
type View struct {
	Theme        string // "system", "dark" or "light"
	Path         string // the signed-in page's path, without its query; "/" for any other request
	NavCollapsed bool   // the sidebar shows its icons alone
}

type viewKey struct{}

// WithView returns ctx carrying v.
func WithView(ctx context.Context, v View) context.Context {
	return context.WithValue(ctx, viewKey{}, v)
}

// ViewOf is ctx's View. Without one, or without a theme in it, the theme is
// DefaultTheme.
func ViewOf(ctx context.Context) View {
	v, _ := ctx.Value(viewKey{}).(View)
	if v.Theme == "" {
		v.Theme = DefaultTheme
	}
	return v
}
