package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// What a node had of a deployment's images. After an apply the agent reports
// each container's image as it had it: the registry's digest, and whether
// the image carries sheerglass.* labels. The first report of each service
// (or resource) of a deployment records its image there, as
// "<reference>@<digest>" (store's NoteDeploymentDigest), for app and ps to
// show. A tag that the registry now serves as another image than at the
// app's last deployment that had it is not refused: the deploy goes on, says
// so in its warnings, and the audit log records it (deploy.image_changed).
// An image with sheerglass.* labels gets a warning too: SheerGlass sets its
// own on every container, and the image's are not taken.

// reportedImage is one image a report tells of, with the container of the
// node's stored assignment it is for.
type reportedImage struct {
	c   model.Container
	rep ImageReport
}

// reportedImages are rep's images, each with its container in node nodeID's
// stored assignment, when that is the generation rep tells of: of any other,
// what the node had may have been for other containers. None when the
// assignment can't be read.
func reportedImages(ctx context.Context, tx *store.Store, nodeID string, rep Report) []reportedImage {
	if len(rep.Images) == 0 {
		return nil
	}
	body, gen, err := tx.Assignment(ctx, nodeID)
	if err != nil || gen != rep.Generation {
		return nil
	}
	var a model.Assignment
	if json.Unmarshal(body, &a) != nil {
		return nil
	}
	var out []reportedImage
	for _, im := range rep.Images {
		if i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == im.Container }); i >= 0 {
			out = append(out, reportedImage{c: a.Containers[i], rep: im})
		}
	}
	return out
}

// noteImages records, for sc's organisation, what images tells of its
// deployments' images (see above); actor is the node's audit name.
func (s *Server) noteImages(ctx context.Context, tx *store.Store, sc *store.Scoped, actor string, images []reportedImage) error {
	for _, im := range images {
		l := im.c.Labels
		app, dep := l[resolve.LabelApp], l[resolve.LabelDeployment]
		name := l[resolve.LabelService]
		if name == "" {
			name = l[resolve.LabelResource]
		}
		if l[resolve.LabelOrg] != sc.Org() || app == "" || app == resolve.PlatformApp || dep == "" || name == "" {
			continue
		}
		image := im.c.Image
		if im.rep.Digest != "" {
			image += "@" + im.rep.Digest
		}
		recorded, err := sc.NoteDeploymentDigest(ctx, app, dep, name, image)
		if err != nil {
			return err
		}
		if !recorded {
			continue // told before, by this node or another
		}
		d, err := deploymentByID(ctx, sc, app, dep)
		if err != nil || d == nil {
			return err
		}
		var warnings []string
		if im.rep.Labelled {
			warnings = append(warnings, fmt.Sprintf("The image of %s carries sheerglass.* labels of its own. "+
				"SheerGlass sets its own labels on every container it makes, so the image's have no effect.", name))
		}
		if was := s.lastDigest(ctx, sc, app, *d, name, im.c.Image); was != "" && im.rep.Digest != "" && was != im.rep.Digest {
			warnings = append(warnings, fmt.Sprintf("The image of %s, %s, is not the one the app's last deployment had under that reference: "+
				"its registry served %s then and %s now. The deploy went on with the new one. "+
				"Name the image by its digest to deploy only the one you checked.", name, im.c.Image, shortDigest(was), shortDigest(im.rep.Digest)))
			if _, err := s.log.In(tx).With(sc).Append(ctx, audit.Entry{OrgID: sc.Org(), Actor: actor, Action: "deploy.image_changed",
				Target: app, App: app, Data: map[string]any{"deployment": dep, "service": name, "image": im.c.Image,
					"was": was, "now": im.rep.Digest}}); err != nil {
				return err
			}
		}
		if len(warnings) > 0 && !slices.Equal(d.Warnings, []string{store.Unreadable}) {
			if err := sc.SetDeploymentWarnings(ctx, dep, append(slices.Clone(d.Warnings), warnings...)); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	return nil
}

// lastDigest is the digest the newest deployment of app before d recorded
// for name, when it recorded it for ref, the same reference: "" when it
// recorded none, or one of another reference (the image was changed on
// purpose), or ref names a digest itself.
func (s *Server) lastDigest(ctx context.Context, sc *store.Scoped, app string, d store.Deployment, name, ref string) string {
	if strings.Contains(ref, "@") {
		return ""
	}
	ds, err := sc.Deployments(ctx, app)
	if err != nil {
		return ""
	}
	for _, o := range ds {
		if o.ID == d.ID || o.StartedAt.After(d.StartedAt) {
			continue
		}
		rec, ok := o.Digests[name]
		if !ok {
			continue
		}
		was, digest, ok := strings.Cut(rec, "@")
		if !ok || was != ref {
			return ""
		}
		return digest
	}
	return ""
}

// shortDigest is a digest as it is shown: its algorithm and first 12 hex.
func shortDigest(d string) string {
	if alg, hex, ok := strings.Cut(d, ":"); ok && len(hex) > 12 {
		return alg + ":" + hex[:12]
	}
	return d
}
