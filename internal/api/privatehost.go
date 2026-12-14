package api

import (
	"net"
	"net/http"
	"strings"
)

// RequirePrivateHost is next, but a request from a browser (it carries
// Origin or a Sec-Fetch-* header) whose Host is neither listen nor an IP
// address is refused with 421 Misdirected Request. A page whose name was
// rebound to the private listener's address sends its own name as Host:
// without this it could sign in (and use up the private sign-in counter)
// or call the API from the visitor's tailnet browser. An IP address cannot
// be rebound, and the CLI and the agents send no browser headers, so a
// name they use for the box keeps working. An empty listen checks nothing.
func RequirePrivateHost(listen string, next http.Handler) http.Handler {
	if listen == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fromBrowser(r) && !strings.EqualFold(r.Host, listen) && !ipHost(r.Host) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.Error(w, "this server does not answer a browser by that name: open it at its listen address", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// fromBrowser reports whether r carries a header only a browser sends.
func fromBrowser(r *http.Request) bool {
	return r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != ""
}

// ipHost reports whether host (with or without a port) is an IP address.
func ipHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return net.ParseIP(host) != nil
}
