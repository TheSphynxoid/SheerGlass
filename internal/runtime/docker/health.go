package docker

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// probeTimeout bounds one HTTP health probe.
const probeTimeout = 3 * time.Second

// probeClient is the HTTP client for health probes: short timeout, no
// redirects followed (a 3xx already counts as healthy), no proxy.
func probeClient() *http.Client {
	return &http.Client{
		Timeout:   probeTimeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// probeHTTP GETs url: 2xx and 3xx are healthy, anything else unhealthy.
func probeHTTP(ctx context.Context, hc *http.Client, url string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "unhealthy"
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "unhealthy"
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return runtime.HealthOK
	}
	return "unhealthy"
}
