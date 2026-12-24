package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// What a data key is for (data_keys.purpose). Vault keys seal app secrets,
// records keys an organisation's other rows, the box key the rows of nodes
// and of no organisation, and the hash key makes the keyed hashes.
const (
	purposeVault   = "vault"
	purposeRecords = "records"
	purposeBox     = "box"
	purposeHash    = "hash"
)

// platformLog is the organisation id of the platform's own audit log. No
// organisation has it, so its rows use the box's key.
const platformLog = "_platform"

// SealedColumn is a column whose values are encrypted.
type SealedColumn struct {
	Table string
	Old   string // the plain column migration 0024 replaced; "" for none
	New   string
	// Purpose is the key its values use: "records", "vault" or "box".
	Purpose string
	// Org is the column naming the organisation; "" for the box's rows.
	Org string
	// Row is the rest of the primary key.
	Row []string
	// Required: every row has a value, an empty text too, so NULL is an
	// error. In any other column an empty text is NULL.
	Required bool
}

// SealedColumns is the one list of encrypted columns. The migration, the key
// rotation, a rename or a move and the guards all read it.
var SealedColumns = []SealedColumn{
	{"secrets", "ciphertext", "value_enc", purposeVault, "org_id", []string{"app", "name"}, true},
	{"app_fragments", "fragment", "fragment_enc", purposeRecords, "org_id", []string{"app", "node_id"}, true},
	{"specs", "raw", "raw_enc", purposeRecords, "org_id", []string{"app", "version"}, true},
	{"overrides", "value", "value_enc", purposeRecords, "org_id", []string{"app", "path"}, true},
	{"settings", "value", "value_enc", purposeRecords, "org_id", []string{"key"}, true},
	{"runs", "pending_env", "pending_env_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"runs", "command", "command_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"runs", "output", "output_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"runs", "error", "error_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"approval_holds", "summary", "summary_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"approval_holds", "masked_request", "masked_request_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"deployments", "error", "error_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"deployments", "warnings", "warnings_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"backup_runs", "error", "error_enc", purposeRecords, "org_id", []string{"seq"}, false},
	{"imports", "spec", "spec_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"imports", "error", "error_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"imports", "result", "result_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"audit", "data", "data_enc", purposeRecords, "org_id", []string{"seq"}, true},
	{"audit", "", "old_hashes_enc", purposeRecords, "org_id", []string{"seq"}, false},
	{"notify_events", "title", "title_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"notify_events", "body", "body_enc", purposeRecords, "org_id", []string{"id"}, true},
	{"notify_deliveries", "last_error", "last_error_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"notify_channels", "disabled_reason", "disabled_reason_enc", purposeRecords, "org_id", []string{"id"}, false},
	{"notify_state", "data", "data_enc", purposeRecords, "org_id", []string{"key"}, false},
	{"assignments", "body", "body_enc", purposeBox, "", []string{"node_id"}, true},
	{"assignments", "", "applied_enc", purposeBox, "", []string{"node_id"}, false},
	{"node_reports", "body", "body_enc", purposeBox, "", []string{"node_id"}, true},
	{"cleanup_runs", "error", "error_enc", purposeBox, "", []string{"id"}, false},
}

// ErrNotInTx refuses to encrypt a value outside a write transaction: a
// rotation in another process could delete the key before the value is
// stored.
var ErrNotInTx = errors.New("store: a value is encrypted only inside a transaction")

// RowKey spells a row's key for atrest.Place.Row: text as it is, integers in
// decimal. Every caller uses it, so one row is never spelled two ways. Any
// other type fails the call, and panics in a test.
func RowKey(parts ...any) ([]string, error) {
	row := make([]string, 0, len(parts))
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			row = append(row, v)
		case int:
			row = append(row, strconv.Itoa(v))
		case int64:
			row = append(row, strconv.FormatInt(v, 10))
		default:
			err := fmt.Errorf("store: a row's key holds a %T, want text or an integer", p)
			if testing.Testing() {
				panic(err)
			}
			return nil, err
		}
	}
	return row, nil
}

func sealedColumn(table, column string) (SealedColumn, error) {
	for _, c := range SealedColumns {
		if c.Table == table && c.New == column {
			return c, nil
		}
	}
	return SealedColumn{}, fmt.Errorf("store: %s.%s is not an encrypted column (SealedColumns)", table, column)
}

// keyOf is the organisation and purpose of the key for c's values in org.
func (c SealedColumn) keyOf(org string) (keyOrg, purpose string) {
	if c.Purpose == purposeRecords && (org == "" || org == platformLog) {
		return "", purposeBox
	}
	return org, c.Purpose
}

// place is where c's value of org's row is.
func (c SealedColumn) place(org string, row []string) (atrest.Place, error) {
	p := atrest.Place{Table: c.Table, Column: c.New, Org: org, Row: row}
	if len(row) != len(c.Row) {
		return p, fmt.Errorf("store: %v: the row's key has %d parts, want %d", p, len(row), len(c.Row))
	}
	if c.Org == "" && org != "" || c.Purpose == purposeVault && org == "" {
		return p, fmt.Errorf("store: %v: the wrong kind of organisation", p)
	}
	return p, nil
}

// sealValue seals plain at p. An empty text is NULL where c allows it.
func (c SealedColumn) sealValue(k atrest.Key, p atrest.Place, plain []byte) (atrest.Sealed, error) {
	if len(plain) == 0 && !c.Required {
		return atrest.Sealed{}, nil
	}
	return k.Seal(p, plain)
}

func (s *Store) seal(ctx context.Context, table, column, org string, row []string, plain []byte) (atrest.Sealed, error) {
	c, err := sealedColumn(table, column)
	if err != nil {
		return atrest.Sealed{}, err
	}
	p, err := c.place(org, row)
	if err != nil {
		return atrest.Sealed{}, err
	}
	if !s.tx {
		return atrest.Sealed{}, fmt.Errorf("%w: %v", ErrNotInTx, p)
	}
	keyOrg, purpose := c.keyOf(org)
	k, err := s.activeKey(ctx, keyOrg, purpose)
	if err != nil {
		return atrest.Sealed{}, fmt.Errorf("store: encrypt %v: %w", p, err)
	}
	return c.sealValue(k, p, plain)
}

func (s *Store) unseal(ctx context.Context, table, column, org string, row []string, v atrest.Sealed) ([]byte, error) {
	b, err := s.unsealOnce(ctx, table, column, org, row, v)
	if !errors.Is(err, errKeyMissing) {
		return b, err
	}
	// Read outside a transaction, the value may have been sealed again by a
	// rotation, which then deleted its old key: the row has it anew.
	now, rerr := s.reread(ctx, table, column, org, row)
	if rerr != nil || now.IsZero() || sameSealed(now, v) {
		return nil, err
	}
	return s.unsealOnce(ctx, table, column, org, row, now)
}

func sameSealed(a, b atrest.Sealed) bool {
	x, _ := a.Value()
	y, _ := b.Value()
	xb, _ := x.([]byte)
	yb, _ := y.([]byte)
	return bytes.Equal(xb, yb)
}

// reread reads the value of column in org's row again.
func (s *Store) reread(ctx context.Context, table, column, org string, row []string) (atrest.Sealed, error) {
	c, err := sealedColumn(table, column)
	if err != nil {
		return atrest.Sealed{}, err
	}
	if len(row) != len(c.Row) {
		return atrest.Sealed{}, errors.New("store: the row's key has the wrong length")
	}
	var where []string
	var args []any
	if c.Org != "" {
		where, args = append(where, c.Org+"=?"), append(args, org)
	}
	for i, col := range c.Row {
		where, args = append(where, col+"=?"), append(args, row[i])
	}
	var v atrest.Sealed
	err = s.q.QueryRowContext(ctx, `SELECT `+c.New+` FROM `+c.Table+` WHERE `+strings.Join(where, " AND "), args...).Scan(&v)
	return v, err
}

func (s *Store) unsealOnce(ctx context.Context, table, column, org string, row []string, v atrest.Sealed) ([]byte, error) {
	c, err := sealedColumn(table, column)
	if err != nil {
		return nil, err
	}
	p, err := c.place(org, row)
	if err != nil {
		return nil, err
	}
	id, ok := v.KeyID()
	if !ok {
		if c.Required {
			return nil, fmt.Errorf("store: %w: %v: it is NULL", atrest.ErrCannotOpen, p)
		}
		return nil, nil
	}
	keyOrg, purpose := c.keyOf(org)
	k, err := s.keyByID(ctx, id, keyOrg, purpose)
	if err != nil {
		return nil, fmt.Errorf("store: %v: %w", p, err)
	}
	b, err := k.Open(p, v)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return b, nil
}

// Seal encrypts plain for column (its *_enc name) of the row of the handle's
// organisation that row names (RowKey of the rest of its primary key). It
// works only inside a transaction (ErrNotInTx), the one that stores the
// value. An empty text is NULL where the column allows it. A row of an app
// outside the handle's is ErrOutOfScope.
func (sc *Scoped) Seal(ctx context.Context, table, column string, row []string, plain []byte) (atrest.Sealed, error) {
	if err := sc.checkSealed(ctx, table, column, row); err != nil {
		return atrest.Sealed{}, err
	}
	return sc.st.seal(ctx, table, column, sc.scope.org, row, plain)
}

// Unseal opens what Seal made for the same place. NULL is empty (nil) where
// the column allows it. A value that doesn't open is an error that matches
// atrest.ErrCannotOpen, never an empty text.
func (sc *Scoped) Unseal(ctx context.Context, table, column string, row []string, v atrest.Sealed) ([]byte, error) {
	if err := sc.checkSealed(ctx, table, column, row); err != nil {
		return nil, err
	}
	return sc.st.unseal(ctx, table, column, sc.scope.org, row, v)
}

// checkSealed refuses a handle without an organisation, a box's column, and a
// row whose key names an app outside the handle's.
func (sc *Scoped) checkSealed(ctx context.Context, table, column string, row []string) error {
	c, err := sealedColumn(table, column)
	if err != nil {
		return err
	}
	if sc.scope.org == "" || c.Org == "" {
		return ErrOutOfScope
	}
	if i := slices.Index(c.Row, "app"); i >= 0 && i < len(row) {
		return sc.checkApp(ctx, row[i])
	}
	return nil
}

// Unseal is Scoped.Unseal for a row of org, one of the organisations the
// handle's node is granted to (ErrOutOfScope otherwise).
func (nc *NodeScoped) Unseal(ctx context.Context, org, table, column string, row []string, v atrest.Sealed) ([]byte, error) {
	if err := nc.checkOrg(ctx, org); err != nil {
		return nil, err
	}
	return nc.st.unseal(ctx, table, column, org, row, v)
}

// SealBox is Scoped.Seal for a row of the box's own (a node's).
func (s *Store) SealBox(ctx context.Context, table, column string, row []string, plain []byte) (atrest.Sealed, error) {
	return s.seal(ctx, table, column, "", row, plain)
}

// UnsealBox opens what SealBox made, as Scoped.Unseal does.
func (s *Store) UnsealBox(ctx context.Context, table, column string, row []string, v atrest.Sealed) ([]byte, error) {
	return s.unseal(ctx, table, column, "", row, v)
}

// sealText and openText are seal and unseal for the store's own code: key is
// the rest of the row's primary key, as RowKey takes it.
func (s *Store) sealText(ctx context.Context, table, column, org, plain string, key ...any) (atrest.Sealed, error) {
	row, err := RowKey(key...)
	if err != nil {
		return atrest.Sealed{}, err
	}
	return s.seal(ctx, table, column, org, row, []byte(plain))
}

func (s *Store) openText(ctx context.Context, table, column, org string, v atrest.Sealed, key ...any) (string, error) {
	row, err := RowKey(key...)
	if err != nil {
		return "", err
	}
	b, err := s.unseal(ctx, table, column, org, row, v)
	return string(b), err
}

// Unreadable is shown in place of a record's text that can't be opened. It is
// never stored: a write that has it leaves the column as it is.
const Unreadable = "(can't be opened)"

// IsUnreadable reports the error of a value that is stored and can't be
// opened, as against a database that can't be read now. A wrong master key is
// one organisation's damaged key: the box's own were opened with it.
func IsUnreadable(err error) bool {
	return errors.Is(err, atrest.ErrCannotOpen) || errors.Is(err, atrest.ErrNewerVersion) || errors.Is(err, ErrWrongMasterKey)
}

// IsDamaged reports the error of a value that will never open: it was altered
// or moved. Only that is a reason to give something up for good, or to write
// over it. Any other value that IsUnreadable may open again: its key is missing
// or wrapped by another master key just now, or it is of a later format.
func IsDamaged(err error) bool {
	return errors.Is(err, atrest.ErrCannotOpen) && !errors.Is(err, errKeyMissing) && !errors.Is(err, ErrWrongMasterKey)
}

var unreadableLogged sync.Map // by the value's place

// openRecord is openText for the text of a record that work goes on without
// (an error, an output, a notice): one that can't be opened stops nothing. ok
// is then false, the text Unreadable, and its place is logged once.
func (s *Store) openRecord(ctx context.Context, table, column, org string, v atrest.Sealed, key ...any) (text string, ok bool, err error) {
	text, why, err := s.openRecordWhy(ctx, table, column, org, v, key...)
	return text, err == nil && why == nil, err
}

// openRecordWhy is openRecord that tells why the text can't be opened, for
// IsDamaged.
func (s *Store) openRecordWhy(ctx context.Context, table, column, org string, v atrest.Sealed, key ...any) (text string, why, err error) {
	text, err = s.openText(ctx, table, column, org, v, key...)
	if !IsUnreadable(err) {
		return text, nil, err
	}
	if _, seen := unreadableLogged.LoadOrStore(fmt.Sprint(table, ".", column, "/", org, "/", key), true); !seen {
		log.Printf("sheerglassd: %s.%s of %v (organisation %q) can't be opened; it is left out", table, column, key, org)
	}
	return Unreadable, err, nil
}

// JoinHashes is the text audit.old_hashes_enc holds for an entry: its hash,
// a NUL, and its prev_hash.
func JoinHashes(hash, prev string) []byte { return []byte(hash + "\x00" + prev) }

// SplitHashes reads what JoinHashes wrote; both are "" without a NUL.
func SplitHashes(b []byte) (hash, prev string) {
	h, p, ok := bytes.Cut(b, []byte{0})
	if !ok {
		return "", ""
	}
	return string(h), string(p)
}
