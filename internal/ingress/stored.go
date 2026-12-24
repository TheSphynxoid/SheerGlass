package ingress

import (
	"encoding/json"
	"errors"
	"net"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// StoredRoutes reads back the routes that CaddyConfig wrote in c, a stored
// sg-caddy. The public entry's route is among them, without its HTTPSOnly.
func StoredRoutes(c model.Container) ([]Route, error) {
	i := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Path == CaddyConfigPath })
	if i < 0 {
		return nil, errors.New("ingress: sg-caddy has no configuration")
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Logs struct {
						Names map[string]any `json:"logger_names"`
					} `json:"logs"`
					Routes []struct {
						Match []struct {
							Host []string `json:"host"`
						} `json:"match"`
						Handle []struct {
							Handler   string `json:"handler"`
							Upstreams []struct {
								Dial string `json:"dial"`
							} `json:"upstreams"`
						} `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(c.Files[i].Content, &cfg); err != nil {
		return nil, err
	}
	srv, ok := cfg.Apps.HTTP.Servers[serverName]
	if !ok {
		return nil, errors.New("ingress: sg-caddy's configuration has no server")
	}
	var out []Route
	for _, r := range srv.Routes {
		if len(r.Handle) != 1 || r.Handle[0].Handler != "reverse_proxy" {
			continue
		}
		up := r.Handle[0].Upstreams
		if len(r.Match) != 1 || len(r.Match[0].Host) != 1 || len(up) < 1 || len(up) > 2 {
			return nil, errors.New("ingress: a route of sg-caddy's configuration is not one SheerGlass writes")
		}
		_, loud := srv.Logs.Names[r.Match[0].Host[0]]
		rt := Route{Domain: r.Match[0].Host[0], Upstream: up[0].Dial, LogPaths: loud}
		if len(up) == 2 {
			rt.Fallback = up[1].Dial
		}
		out = append(out, rt)
	}
	return out, nil
}

// Dials reports whether r sends requests to container.
func (r Route) Dials(container string) bool {
	for _, up := range []string{r.Upstream, r.Fallback} {
		if h, _, err := net.SplitHostPort(up); err == nil && h == container {
			return true
		}
	}
	return false
}
