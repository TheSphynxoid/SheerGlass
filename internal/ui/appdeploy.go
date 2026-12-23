package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The app's own actions beyond rename and move: deploying a new spec,
// running a command, importing into a resource and copying files out of a
// volume. Each is offered to whoever the service would let do it (Admit,
// on the app); the service checks again.

// secResources is the notice place of the Resources section.
const secResources = pages.SecResources

// admits reports whether q's actor holds perm on app, as the service's
// check of a method on it would ask.
func (u *UI) admits(r *http.Request, q *request, perm authz.Permission, app string) bool {
	return u.svc.Admit(r.Context(), q.actor, api.Check{Kind: api.CheckApp, Perm: perm}, app) == nil
}

// nodeSources reports whether q's actor may import from a node's
// container or path: an operator, or a member of the box's own (default)
// organisation (#15: a node's containers and paths are the box owner's).
func (u *UI) nodeSources(q *request) bool {
	if q.actor.Operator {
		return true
	}
	o, ok := u.orgReads(q.actor)
	return ok && o.isDefault()
}

// deployDigest is what a deploy's confirmation carries: the digest of the
// spec and images posted and of every row of the preview made from them
// (what runs now included), so an edit after the preview, or a deploy
// that changed what runs, is previewed again rather than deployed unseen.
func deployDigest(f deployForm, rows []pages.DeployChangeRow) string {
	h := sha256.New()
	for _, part := range []string{f.spec, f.images} {
		fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	fmt.Fprintf(h, "|%t", f.newApp)
	for _, c := range rows {
		fmt.Fprintf(h, "|%q %q %q %q %q", c.Service, c.From, c.To, c.Change, strings.Join(c.Domains, ","))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// parseImages reads the images field: one "service=image" per line, blank
// lines skipped.
func parseImages(text string) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		svc, ref, ok := strings.Cut(line, "=")
		svc, ref = strings.TrimSpace(svc), strings.TrimSpace(ref)
		if !ok || svc == "" || ref == "" {
			return nil, fmt.Errorf("images: %q is not service=image", line)
		}
		out[svc] = ref
	}
	return out, nil
}

// deployForm is a deploy form's input: the spec, the images, the spec's
// app name ("" when it has none or does not parse), and whether a new app is
// wanted under another's former name.
type deployForm struct {
	spec, images string
	app          string
	newApp       bool
}

func readDeployForm(r *http.Request) deployForm {
	f := deployForm{spec: strings.ReplaceAll(r.PostFormValue("spec"), "\r\n", "\n"), images: strings.ReplaceAll(r.PostFormValue("images"), "\r\n", "\n"),
		newApp: formValue(r, "new_app") == "yes"}
	if sp, err := spec.Parse([]byte(f.spec)); err == nil {
		f.app = sp.Name
	}
	return f
}

// liveApp is what runs of an app now, as the service's own preview reads
// it (liveImages): per service, the image of its latest finished
// deployment, a built one or else its spec's image line; and the domains
// each exposed service answers on. unknown names the services whose image
// cannot be told here (their image line is in a spec older than the
// latest, which the UI does not read). A new app has none of these (fresh);
// renamed says what its name is the former name of, "" for nothing.
type liveApp struct {
	fresh   bool
	renamed string
	images  map[string]string
	unknown map[string]bool
	domains map[string][]string
}

// liveOf reads app's liveApp; a new app (not found) is the empty one.
func (u *UI) liveOf(r *http.Request, q *request, app string) (liveApp, error) {
	l := liveApp{images: map[string]string{}, unknown: map[string]bool{}, domains: map[string][]string{}}
	d, err := u.svc.App(r.Context(), q.actor, app)
	if err != nil {
		var se *api.ServiceError
		if errors.As(err, &se) && (se.Kind == api.KindNotFound || se.Kind == api.KindInvalid) {
			// A new app (or a name the deploy refuses).
			l.fresh = se.Kind == api.KindNotFound
			if err := u.svc.Admit(r.Context(), q.actor, api.Check{Kind: api.CheckApp, Perm: authz.AppRead}, app); api.IsOldName(err) {
				_, l.renamed = api.ErrorStatus(err)
			}
			return l, nil
		}
		return l, err
	}
	for _, x := range d.Exposed {
		if x.Domain != "" {
			l.domains[x.Service] = append(l.domains[x.Service], x.Domain)
		}
	}
	i := slices.IndexFunc(d.Deployments, func(dep api.Deployment) bool { return dep.State == api.DeployDone })
	if i < 0 {
		return l, nil
	}
	done := d.Deployments[i]
	maps.Copy(l.images, done.Images)
	// The spec's image lines: those of the latest spec, when it is the
	// one the finished deployment deployed.
	lines := map[string]string{}
	for _, f := range d.Spec {
		rest, ok := strings.CutPrefix(f.Path, "services.")
		if !ok {
			continue
		}
		if sn, ok := strings.CutSuffix(rest, ".image"); ok && !strings.Contains(sn, ".") {
			lines[sn] = f.Value
		}
	}
	for sn, img := range lines {
		if l.images[sn] != "" {
			continue
		}
		if done.SpecVersion == d.SpecVersion {
			l.images[sn] = img
		} else {
			l.unknown[sn] = true
		}
	}
	return l, nil
}

// deployPreview is what deploying f would change for app, by the
// service's rule (deployImages): per service, its image now and after,
// "changed", "added", "same" or "removed" (the spec drops it, with the
// domains it stops serving); and what stands in its way that can be told
// here (the service validates the rest when it deploys).
func deployPreview(app string, f deployForm, now liveApp) *pages.DeployPreview {
	pv := &pages.DeployPreview{App: app, NewApp: now.fresh, Renamed: now.renamed != ""}
	if pv.Renamed && !f.newApp {
		pv.Problems = append(pv.Problems, now.renamed)
	}
	sp, err := spec.Parse([]byte(f.spec))
	if err != nil {
		pv.Problems = append(pv.Problems, err.Error())
		return pv
	}
	if sp.Name != app {
		pv.Problems = append(pv.Problems, fmt.Sprintf("the spec's name is %q, not %q", sp.Name, app))
	}
	images, err := parseImages(f.images)
	if err != nil {
		pv.Problems = append(pv.Problems, err.Error())
	}
	names := map[string]bool{}
	for sn := range now.images {
		names[sn] = true
	}
	for sn := range now.unknown {
		names[sn] = true
	}
	for sn := range sp.Services {
		names[sn] = true
	}
	for _, sn := range slices.Sorted(maps.Keys(names)) {
		c := pages.DeployChangeRow{Service: sn, From: now.images[sn]}
		if now.unknown[sn] {
			c.From = "not known"
		}
		svc, in := sp.Services[sn]
		if in {
			if c.To = images[sn]; c.To == "" {
				c.To = svc.Image
			}
		}
		switch {
		case !in:
			c.Change, c.Domains = "removed", now.domains[sn]
		case c.To == "":
			c.Change = "unset"
			pv.Problems = append(pv.Problems, fmt.Sprintf("%s builds its image: give the image it runs (service=image, by digest), or deploy it with `sheerglass deploy`, which builds and pushes it", sn))
		case c.From == "":
			c.Change = "added"
		case c.To == c.From:
			c.Change = "same"
		default:
			c.Change = "changed"
		}
		if in && c.To != "" && c.To != c.From && !now.unknown[sn] && !spec.IsImage(c.To) {
			pv.Problems = append(pv.Problems, fmt.Sprintf("the image of %s is not an image reference: give one like ghcr.io/acme/web:1.2", sn))
		}
		pv.Changes = append(pv.Changes, c)
	}
	for svc := range images {
		if _, ok := sp.Services[svc]; !ok {
			pv.Problems = append(pv.Problems, fmt.Sprintf("images: %s is not a service of the spec", svc))
		}
	}
	slices.Sort(pv.Problems)
	return pv
}

// deployView is the Deploy dialog for f posted to action, with its preview
// (or why there is none) and open.
func (u *UI) deployView(r *http.Request, q *request, action, app string, f deployForm, n *pages.Notice) *pages.DeployDialogView {
	v := &pages.DeployDialogView{App: app, CSRF: q.csrf(), Action: action, Spec: f.spec, Images: f.images, NewApp: f.newApp, Notice: n, Open: true}
	if app != "" {
		now, err := u.liveOf(r, q, app)
		if err != nil {
			// What runs cannot be told: no preview to confirm.
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
			v.Preview = &pages.DeployPreview{App: app, Problems: []string{"what runs now could not be read, so there is no preview to confirm; try again"}}
			return v
		}
		v.Preview = deployPreview(app, f, now)
		if len(v.Preview.Problems) == 0 {
			v.Preview.Digest = deployDigest(f, v.Preview.Changes)
		}
	}
	return v
}

// previewDigest is the digest deployView would offer for f: "" when its
// preview has problems or cannot be made.
func (u *UI) previewDigest(r *http.Request, q *request, app string, f deployForm) string {
	if app == "" {
		return ""
	}
	now, err := u.liveOf(r, q, app)
	if err != nil {
		return ""
	}
	pv := deployPreview(app, f, now)
	if len(pv.Problems) > 0 {
		return ""
	}
	return deployDigest(f, pv.Changes)
}

// deployApp deploys a new spec of the app (form: spec, images). A post
// without the preview's digest (confirm) answers with the preview; the
// confirmation deploys the spec and images the preview showed, and answers
// with the Deployments section. The spec's name must be the app's.
func (u *UI) deployApp(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	f := readDeployForm(r) // the form is bounded (maxForm)
	action := pages.AppDeployPath(app)
	confirm := formValue(r, "confirm")
	if confirm == "" || confirm != u.previewDigest(r, q, app, f) {
		var n *pages.Notice
		if confirm != "" {
			n = &pages.Notice{Section: pages.SecDeploy, Error: true, Word: "Changed", Message: "The spec, the images or what runs changed since the preview, so nothing was deployed. Check the new preview."}
		}
		p, err := u.appProps(r, q, app, pages.SecDeployments)
		if err != nil {
			appFailed(w, err)
			return
		}
		p.Actions.Deploy = u.deployView(r, q, action, app, f, n)
		render(w, r, http.StatusOK, pages.App(p))
		return
	}
	images, _ := parseImages(f.images) // the preview read them
	res, err := u.svc.Deploy(r.Context(), u.actor(q), app, api.DeployRequest{Spec: f.spec, Images: images})
	if err != nil {
		code, _ := api.ErrorStatus(err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		n := appNotice(pages.SecDeploy, err)
		p, perr := u.appProps(r, q, app, pages.SecDeployments)
		if perr != nil {
			appFailed(w, perr)
			return
		}
		p.Actions.Deploy = u.deployView(r, q, action, app, f, &n)
		render(w, r, code, pages.App(p))
		return
	}
	u.appAnswer(w, r, q, app, answered{section: secDeployments, stay: true,
		note: fmt.Sprintf("Deploying as %s.", res.DeploymentID), details: res.Warnings}, nil)
}

// deployNew deploys a spec from the Apps page (form: spec, images), the
// app named by the spec: a new app, or a new spec of one. Preview and
// confirmation as deployApp's; a deploy lands on the app's Deployments
// section.
func (u *UI) deployNew(w http.ResponseWriter, r *http.Request, q *request) {
	f := readDeployForm(r)
	confirm := formValue(r, "confirm")
	again := func(code int, n *pages.Notice) {
		v := u.deployView(r, q, pages.NewDeployPath, f.app, f, n)
		if f.app == "" {
			// No name to preview against: why goes in the dialog.
			if _, err := spec.Parse([]byte(f.spec)); err != nil {
				v.Preview = &pages.DeployPreview{Problems: []string{err.Error()}}
			} else {
				v.Preview = &pages.DeployPreview{Problems: []string{"the spec has no name: give it one (name: …), the app's name"}}
			}
		}
		u.appsPageWith(w, r, q, code, v, nil)
	}
	if f.app == "" || confirm == "" || confirm != u.previewDigest(r, q, f.app, f) {
		var n *pages.Notice
		if confirm != "" && f.app != "" {
			n = &pages.Notice{Section: pages.SecDeploy, Error: true, Word: "Changed", Message: "The spec, the images or what runs changed since the preview, so nothing was deployed. Check the new preview."}
		}
		again(http.StatusOK, n)
		return
	}
	images, _ := parseImages(f.images)
	res, err := u.svc.Deploy(r.Context(), u.actor(q), f.app, api.DeployRequest{Spec: f.spec, Images: images, NewApp: f.newApp})
	if err != nil {
		code, _ := api.ErrorStatus(err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		n := appNotice(pages.SecDeploy, err)
		again(code, &n)
		return
	}
	u.appAnswer(w, r, q, f.app, answered{section: secDeployments, stay: true,
		note: fmt.Sprintf("Deploying as %s.", res.DeploymentID), details: res.Warnings}, nil)
}

// runEnvRe is the start of an environment line: NAME=.
var runEnvRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// startRun runs a one-off command in a service of the app (form: service,
// command one argument per line, env NAME=value lines, secret (repeated),
// timeout, image). A plain post lands on the run's page: its id and its
// output, followed live; a refusal is the app page with it under the
// title.
func (u *UI) startRun(w http.ResponseWriter, r *http.Request, q *request) {
	app := r.PathValue("app")
	req := api.RunRequest{Service: formValue(r, "service"), Image: formValue(r, "image"), Timeout: formValue(r, "timeout")}
	for _, line := range strings.Split(strings.ReplaceAll(r.PostFormValue("command"), "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			req.Command = append(req.Command, line)
		}
	}
	var err error
	for _, line := range strings.Split(strings.ReplaceAll(r.PostFormValue("env"), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !runEnvRe.MatchString(line) {
			err = &api.ServiceError{Kind: api.KindInvalid, Message: "each environment line is NAME=value. Nothing was run."}
			break
		}
		name, value, _ := strings.Cut(line, "=")
		if req.Env == nil {
			req.Env = map[string]string{}
		}
		req.Env[name] = value
	}
	for _, s := range r.PostForm["secret"] {
		if s = strings.TrimSpace(s); s != "" {
			req.Secrets = append(req.Secrets, s)
		}
	}
	var info api.RunInfo
	if err == nil {
		err = u.proveTyped(r, q)
	}
	if err == nil {
		info, err = u.svc.StartRun(r.Context(), u.actor(q), app, req)
	}
	if err != nil {
		u.appRefused(w, r, q, app, "#app-run-notice", err)
		return
	}
	redirect(w, r, pages.SectionPath(app, secRuns)+"/"+url.PathEscape(info.ID))
}

// importResource queues an import into one of the app's resources (path:
// resource; form: source backup, container or path with its fields, and
// replace). The answer is the Resources section with the request's id.
func (u *UI) importResource(w http.ResponseWriter, r *http.Request, q *request) {
	app, res := r.PathValue("app"), r.PathValue("resource")
	var req api.ImportRequest
	switch formValue(r, "source") {
	case "backup":
		req = api.ImportRequest{FromBackup: formValue(r, "from_backup"), Snapshot: formValue(r, "snapshot")}
	case "container":
		req = api.ImportRequest{Kind: backup.ImportPostgres, FromContainer: formValue(r, "from_container"),
			Database: formValue(r, "database"), User: formValue(r, "user")}
	case "path":
		req = api.ImportRequest{Kind: backup.ImportVolume, FromPath: formValue(r, "from_path")}
	}
	req.Replace = formValue(r, "replace") == "yes"
	var err error
	var out api.ImportResponse
	switch {
	case formValue(r, "source") == "":
		err = &api.ServiceError{Kind: api.KindInvalid, Message: "Choose where the data comes from. Nothing was imported."}
	case formValue(r, "confirm") != "yes":
		err = confirmRefusal("import into " + res)
	default:
		out, err = u.svc.Import(r.Context(), u.actor(q), app, res, req)
	}
	u.appAnswer(w, r, q, app, answered{section: secResources, stay: true,
		note: fmt.Sprintf("Import %s into %s queued: the node runs it with its next backup request. The audit log records how it ended.", out.RequestID, res),
		href: pages.SectionPath(app, pages.SecAudit), hrefText: "The app's audit"}, err)
}

// copyIdle bounds how long the browser may take no bytes of a copy before
// the write fails (and the node's upload with it).
const copyIdle = 2 * time.Minute

// copyName is the download's file name: the path's last element for a
// file, the volume (and path) with .tar for a directory, kept to safe
// characters.
func copyName(volume, p, kind string) string {
	name := volume
	if p != "" {
		if kind == api.CopyFile {
			name = path.Base(p)
		} else {
			name = volume + "-" + strings.ReplaceAll(strings.Trim(p, "/"), "/", "-")
		}
	}
	if kind == api.CopyTar {
		name += ".tar"
	}
	safe := strings.Map(func(c rune) rune {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
			return c
		}
		return '_'
	}, name)
	if strings.Trim(safe, "._") == "" {
		safe = "volume"
	}
	return safe
}

// copyOut copies a file, or a directory as a tar, out of one of the app's
// volumes (path: volume; form: path) to the browser as a download. The
// service audits volume.read and waits for the node holding the volume. A
// refusal before the first byte is the Resources section with it; a
// stream cut after it aborts the response, so the browser sees a failed
// download, not a short file that looks whole.
func (u *UI) copyOut(w http.ResponseWriter, r *http.Request, q *request) {
	app, volume, p := r.PathValue("app"), r.PathValue("volume"), formValue(r, "path")
	rc := http.NewResponseController(w)
	defer rc.SetWriteDeadline(time.Time{})
	started := false
	setKind := func(kind string) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+copyName(volume, p, kind)+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_ = rc.Flush()
		started = true
	}
	err := u.proveTyped(r, q)
	if err == nil {
		err = u.svc.CopyOut(r.Context(), u.actor(q), app, volume, p, 0, api.FlushWriter(w, copyIdle), setKind)
	}
	switch {
	case err == nil:
	case started:
		panic(http.ErrAbortHandler)
	case r.Context().Err() != nil:
		// The browser left.
	default:
		u.appAnswer(w, r, q, app, answered{section: secResources}, err)
	}
}
