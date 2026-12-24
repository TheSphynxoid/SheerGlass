//go:build !linux

package masterkey

import (
	"context"
	"errors"
)

// SystemCreds refuses off Linux, where there is no systemd.
var SystemCreds Creds = noCreds{}

type noCreds struct{}

var errNoSystemd = errors.New("systemd credentials are Linux's")

func (noCreds) Version(context.Context) (int, error)                    { return 0, errNoSystemd }
func (noCreds) Encrypt(context.Context, string, []byte, string) error   { return errNoSystemd }
func (noCreds) Decrypt(context.Context, string, string) ([]byte, error) { return nil, errNoSystemd }
func (noCreds) HasTPM(context.Context) TPMSupport                       { return TPMSupport{} }
