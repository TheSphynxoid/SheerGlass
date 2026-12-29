// Package postgres runs a managed PostgreSQL resource: one container per
// resource with its data in a SheerGlass volume and a password generated
// once and kept in the secret store. Errors never contain the password.
package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Port is the port PostgreSQL listens on inside the app's network.
const Port = "5432"

// passwordBytes is the random length of a generated password.
const passwordBytes = 32

// owner is the postgres user's uid:gid in the alpine images.
const owner = "70:70"

var (
	versionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	secretRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// Secrets stores the generated passwords; secrets.Orgs satisfies it.
// Resolve returns an error wrapping store.ErrNotFound when a secret is absent.
type Secrets interface {
	Resolve(ctx context.Context, org, app, name string) (string, error)
	Generate(ctx context.Context, org, app, name string, n int) (string, error)
}

// Options are the driver's settings.
type Options struct {
	// Size returns the container limits for org (the "small" size of its
	// settings); a zero field means no limit. It is called at each
	// Containers call, so a saved size reaches the next deploy. nil means
	// no limits.
	Size func(ctx context.Context, org string) (config.Size, error)
}

// Driver is the PostgreSQL data.Driver.
type Driver struct {
	secrets Secrets
	opts    Options
}

var _ data.Driver = (*Driver)(nil)

// New returns a Driver keeping passwords in secrets.
func New(secrets Secrets, opts Options) *Driver {
	return &Driver{secrets: secrets, opts: opts}
}

// Containers returns the resource's container and its data volume, named
// through nm: the container is the resource's name, the volume its name
// with "-pgdata". The volume's path (<id.Org>/<id.Name>/<name>-pgdata), the
// role and the database (id.Name) are the app's data identity's; the
// password is the app's secret, read from the vault as (org, app).
func (d *Driver) Containers(ctx context.Context, nm *names.Table, id store.DataIdentity, org, app, name string, r spec.Resource) ([]model.Container, []model.VolumeSpec, error) {
	if nm == nil {
		return nil, nil, fmt.Errorf("postgres %s: no names", name)
	}
	if err := checkIdentity(name, id); err != nil {
		return nil, nil, err
	}
	dataDir, err := dataDir(name, r.Postgres)
	if err != nil {
		return nil, nil, err
	}
	var size config.Size
	if d.opts.Size != nil {
		if size, err = d.opts.Size(ctx, org); err != nil {
			return nil, nil, fmt.Errorf("postgres %s: size: %w", name, err)
		}
	}
	pw, err := d.password(ctx, org, app, name)
	if err != nil {
		return nil, nil, err
	}
	vol := model.VolumeSpec{
		Name: nm.Name(names.Volume, VolumeRef(name)), Path: id.Org + "/" + id.Name + "/" + name + "-pgdata", Owner: owner,
	}
	c := model.Container{
		Name:  nm.Name(names.Container, name),
		Image: Image(r.Postgres),
		Env: map[string]string{
			"POSTGRES_USER":     id.Name,
			"POSTGRES_DB":       id.Name,
			"POSTGRES_PASSWORD": pw,
		},
		// The password is a secret from the moment it is made: it is sealed
		// to the node's key on its way (package seal).
		SecretEnv: []string{"POSTGRES_PASSWORD"},
		Mounts:    []model.Mount{{Volume: vol.Name, ContainerPath: dataDir}},
		CPUs:      size.CPUs,
		MemoryMB:  size.MemoryMB,
		Health: &model.Health{
			Cmd:      []string{"pg_isready", "-U", id.Name, "-d", id.Name},
			Interval: 5 * time.Second, Timeout: 3 * time.Second, Retries: 10,
		},
	}
	return []model.Container{c}, []model.VolumeSpec{vol}, nil
}

// Outputs returns url (secret: it embeds the password), host, port, user
// and database. host is the resource's name, its container's alias on
// every network of the services using it: never the container's name,
// which a rename changes. user and database are id.Name, as in Containers.
func (d *Driver) Outputs(ctx context.Context, _ *names.Table, id store.DataIdentity, org, app, name string, r spec.Resource) (map[string]data.Output, error) {
	if _, err := dataDir(name, r.Postgres); err != nil {
		return nil, err
	}
	if err := checkIdentity(name, id); err != nil {
		return nil, err
	}
	pw, err := d.password(ctx, org, app, name)
	if err != nil {
		return nil, err
	}
	u := url.URL{
		Scheme: "postgres", User: url.UserPassword(id.Name, pw), Host: name + ":" + Port,
		Path: "/" + id.Name, RawQuery: "sslmode=disable",
	}
	return map[string]data.Output{
		"url":      {Value: u.String(), Secret: true},
		"host":     {Value: name},
		"port":     {Value: Port},
		"user":     {Value: id.Name},
		"database": {Value: id.Name},
	}, nil
}

// checkIdentity refuses an empty data identity: its path would be another
// app's, or none.
func checkIdentity(name string, id store.DataIdentity) error {
	if id.Org == "" || id.Name == "" {
		return fmt.Errorf("resource %q: the app has no data identity", name)
	}
	return nil
}

// dataDir is where the image keeps its data: the 18+ images declare
// /var/lib/postgresql as the volume and use a versioned PGDATA under it.
func dataDir(name, version string) (string, error) {
	if !versionRe.MatchString(version) {
		return "", fmt.Errorf("resource %q: postgres version %q must be a number like 17 or 17.2", name, version)
	}
	major, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return "", fmt.Errorf("resource %q: postgres version %q must be a number like 17 or 17.2", name, version)
	}
	if n >= 18 {
		return "/var/lib/postgresql", nil
	}
	return "/var/lib/postgresql/data", nil
}

// password returns the resource's stored password, generating it the first
// time. Only a missing secret leads to Generate; other errors are returned.
func (d *Driver) password(ctx context.Context, org, app, name string) (string, error) {
	sn := PasswordSecret(name)
	if !secretRe.MatchString(sn) {
		return "", fmt.Errorf("resource %q: password secret name %q must match %s", name, sn, secretRe)
	}
	pw, err := d.secrets.Resolve(ctx, org, app, sn)
	if errors.Is(err, store.ErrNotFound) {
		if !data.CreateAllowed(ctx) {
			return "", fmt.Errorf("resource %q: password %s: %w", name, sn, data.ErrNotCreated)
		}
		pw, err = d.secrets.Generate(ctx, org, app, sn, passwordBytes)
	}
	if err != nil {
		return "", fmt.Errorf("resource %q: password %s: %w", name, sn, err)
	}
	return pw, nil
}

// PasswordSecret is the name of the app secret that holds the password of
// resource name.
func PasswordSecret(name string) string {
	return strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_PASSWORD"
}

// ReaderApp is the vault's pseudo-app that keeps the passwords of the
// read-only roles (names.DBReader) that queries with db.read run as. They
// are SheerGlass's, not the app's: no secrets route reaches a pseudo-app, so
// a member never lists, reveals, exports, pipes or deletes one.
const ReaderApp = store.DBReaderApp

// ReaderSecret is the vault name, in ReaderApp, of the read-only role's
// password of resource name of the app whose data identity is id: the
// identity's prefix (store.DBReaderSecretPrefix), by which a removal or a
// move finds it, and the resource's part. It is no secret's name (lower
// case, dots), so no secrets route takes it either.
func ReaderSecret(id store.DataIdentity, name string) string {
	sum := sha256.Sum256([]byte(id.Org + "\x00" + id.Name + "\x00" + name))
	return store.DBReaderSecretPrefix(id) + hex.EncodeToString(sum[:8])
}

// ReaderPasswordBytes is the random length of a read-only role's password.
const ReaderPasswordBytes = passwordBytes

// scramIterations is the iteration count of a verifier, postgres's own.
const scramIterations = 4096

// SCRAMVerifier is password in the form postgres keeps it
// (SCRAM-SHA-256$<iterations>:<salt>$<stored key>:<server key>), with a
// fresh salt: a role's password is set with it, so the password itself
// never reaches the server's statements.
func SCRAMVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return scramVerifier(password, salt, scramIterations), nil
}

// scramVerifier is RFC 5802's derivation: the salted password, its client
// key's hash (the stored key) and its server key. The password is ASCII
// (the vault's generated values), which SASLprep leaves as it is.
func scramVerifier(password string, salt []byte, iter int) string {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		panic(err) // only for a length or count out of range, fixed here
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b64(salt), b64(stored[:]), b64(mac(salted, "Server Key")))
}

// VolumeRef is what the data volume of resource name is recorded under.
func VolumeRef(name string) string { return name + "-pgdata" }

// Image is the image a postgres resource of version runs (spec
// resources.<name>.postgres): image cleanup keeps it by this ref.
func Image(version string) string { return "postgres:" + version + "-alpine" }
