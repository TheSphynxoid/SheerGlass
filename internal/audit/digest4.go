package audit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// DigestV4 is the digest of an entry written from v0.20.0 on. It is made in
// two steps:
//
//	content = SHA-256("sheerglass audit entry 4" 00 | salt | entry)
//	hash    = SHA-256("sheerglass audit link 4" 00 | previous hash | content)
//
// The entry is the JSON of digest v3 with its version. The salt is a keyed
// hash of the entry's place, so nothing more is stored, and whoever has the
// database alone can test no guess of an entry with the hash. Whoever may read
// an entry may have its salt and check the entry without any key. The content
// hash tells nothing of the entry, so a chain can be followed without reading
// one.
//
// One exception: the hash of the first such entry after older ones covers an
// old hash, which has no salt. With that entry's content hash (or its salt), a
// guess of a text that is no longer shown could be tested. So its content and
// its salt are given to nobody, and no head or proof starts before it.
const DigestV4 = 4

// What each hash and signature is of, so that none passes for another.
const (
	tagEntry      = "sheerglass audit entry 4\x00"
	tagLink       = "sheerglass audit link 4\x00"
	tagHead       = "sheerglass audit head 1\x00"
	tagLogID      = "sheerglass audit log id 1\x00"
	tagLogs       = "sheerglass audit logs 1\x00"
	tagPeriod     = "sheerglass audit period 1\x00"
	tagPeriodHash = "sheerglass audit period hash 1\x00"
	tagPeriods    = "sheerglass audit periods 1\x00"
	tagSnapshot   = "sheerglass audit snapshot 1\x00"
	tagKept       = "sheerglass audit kept heads 1\x00"
)

// parts is tag and then each part after its length (8 bytes, big endian), so
// that no two lists of parts give the same bytes.
func parts(tag string, ps ...string) []byte {
	b := []byte(tag)
	for _, p := range ps {
		b = binary.BigEndian.AppendUint64(b, uint64(len(p)))
		b = append(b, p...)
	}
	return b
}

func hexSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func decimal(n int64) string { return strconv.FormatInt(n, 10) }

// entryText is the JSON that an entry's digest covers.
func entryText(version int, seq int64, org, actor, source, action, target, appID, data string, at time.Time) ([]byte, error) {
	m := map[string]any{
		"seq": seq, "org_id": org, "actor": actor, "action": action,
		"target": target, "data": json.RawMessage(data), "at": atString(at),
	}
	if version >= DigestV2 {
		m["v"], m["source"] = version, source
	}
	if version >= DigestV3 {
		m["app_id"] = appID
	}
	return json.Marshal(m)
}

// salt is the salt a new entry seq of org's log gets: of the active hash key.
func (l *Log) salt(ctx context.Context, org string, seq int64) (string, error) {
	ss, err := l.salts(ctx, org, seq)
	if err != nil {
		return "", err
	}
	return ss[0], nil
}

// salts is what the salt of the entry seq of org's log may be: of each hash
// key, the active one first. An entry written before a rotation of the master
// key has the salt of a key it replaced, which the store keeps. The salt hides
// the entry from whoever has the database alone; it vouches for nothing, so
// the one that fits the entry's hash is its salt (saltOf).
func (l *Log) salts(ctx context.Context, org string, seq int64) ([]string, error) {
	ks, err := l.st.HashKeys(ctx)
	if err != nil {
		return nil, err
	}
	return ks.All("audit-salt", org+"/"+decimal(seq)), nil
}

// saltOf is the salt of the v4 entry seq of org's log whose text is text and
// whose hashes are prev and hash: the one of salts with which they fit, else
// the active key's (and the entry doesn't fit).
func (l *Log) saltOf(ctx context.Context, org string, seq int64, text []byte, prev, hash string) (salt string, fits bool, err error) {
	ss, err := l.salts(ctx, org, seq)
	if err != nil {
		return "", false, err
	}
	for _, s := range ss {
		if linkHash(prev, contentHash(s, text)) == hash {
			return s, true, nil
		}
	}
	// Another process may have rotated the master key, and written with the
	// new hash key since: read them again, once.
	if changed, err := l.st.ReloadHashKeys(ctx); err != nil || !changed {
		return ss[0], false, err
	}
	if ss, err = l.salts(ctx, org, seq); err != nil {
		return "", false, err
	}
	for _, s := range ss {
		if linkHash(prev, contentHash(s, text)) == hash {
			return s, true, nil
		}
	}
	return ss[0], false, nil
}

// contentHash is the first step of digest v4. A salt always has the same
// length.
func contentHash(salt string, entry []byte) string {
	return hexSum(append([]byte(tagEntry+salt), entry...))
}

// linkHash is the second step. Both hashes are 64 hex characters.
func linkHash(prev, content string) string { return hexSum([]byte(tagLink + prev + content)) }

// isHash reports whether s is a hash as this package writes one.
func isHash(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Head is where a log stood: its newest entry and that entry's hash, which
// covers every entry before it.
type Head struct {
	LogID, Org string
	Seq        int64
	Hash       string
}

const headWord = "sheerglass-audit-head"

// Line is h as the one line that a machine outside the server remembers. It
// holds nothing secret. at, when it was saved, only informs.
func (h Head) Line(at time.Time) string {
	return fmt.Sprintf("%s 1 %s %s %d %s %s", headWord, h.LogID, h.Org, h.Seq, h.Hash, at.UTC().Format(time.RFC3339))
}

// ParseHead reads what Line wrote, and nothing else.
func ParseHead(line string) (Head, time.Time, error) {
	bad := errors.New("audit: not a line of a saved audit log head")
	f := strings.Split(line, " ")
	if len(f) != 7 || f[0] != headWord || f[1] != "1" {
		return Head{}, time.Time{}, bad
	}
	h := Head{LogID: f[2], Org: f[3], Hash: f[5]}
	var err error
	if h.Seq, err = strconv.ParseInt(f[4], 10, 64); err != nil || h.Seq < 1 || !isHash(h.LogID) || !isHash(h.Hash) || h.Org == "" {
		return Head{}, time.Time{}, bad
	}
	at, err := time.Parse(time.RFC3339, f[6])
	if err != nil || h.Line(at) != line {
		return Head{}, time.Time{}, bad
	}
	return h, at.UTC(), nil
}

// Link is what a witness needs of one entry.
type Link struct {
	Seq     int64
	Content string // hex
}

// ErrConflict is entries that don't continue a head.
var ErrConflict = errors.New("audit: the entries don't continue the log that was seen before")

// Continues is the head after links, the entries that follow h, in order. One
// that is missing, repeated or malformed is ErrConflict. The caller compares
// the result with the head that the server names.
func Continues(h Head, links []Link) (Head, error) {
	if !isHash(h.Hash) {
		return Head{}, fmt.Errorf("%w: the hash of entry %d is malformed", ErrConflict, h.Seq)
	}
	for _, k := range links {
		if k.Seq != h.Seq+1 {
			return Head{}, fmt.Errorf("%w: entry %d follows entry %d", ErrConflict, k.Seq, h.Seq)
		}
		if !isHash(k.Content) {
			return Head{}, fmt.Errorf("%w: the content hash of entry %d is malformed", ErrConflict, k.Seq)
		}
		h.Seq, h.Hash = k.Seq, linkHash(h.Hash, k.Content)
	}
	return h, nil
}

// headText is what a signature of a head covers.
func headText(period int64, h Head) []byte {
	return parts(tagHead, h.LogID, decimal(period), h.Org, decimal(h.Seq), h.Hash)
}

// logID is the fingerprint of the first public key of a run of signing keys.
func logID(pub []byte) string { return hexSum([]byte(tagLogID + string(pub))) }

// logsHash is the hash of every log's head. hs are sorted by organisation.
func logsHash(hs []Head) []byte {
	ps := make([]string, 0, 3*len(hs))
	for _, h := range hs {
		ps = append(ps, h.Org, decimal(h.Seq), h.Hash)
	}
	sum := sha256.Sum256(parts(tagLogs, ps...))
	return sum[:]
}

// The kinds of a period (audit_epochs.kind).
const (
	kindFirst    = "first"    // the log's first key, which signs itself
	kindNext     = "next"     // signed by the key before it
	kindAccepted = "accepted" // an operator accepted a break: a new log id, and the key signs itself
)

// periodText is what a period's signature covers: every column but the
// signature.
func periodText(p store.AuditPeriod) []byte {
	return parts(tagPeriod, decimal(p.Number), p.Kind, string(p.PublicKey), string(p.PrevHash), string(p.LogsHash), p.Started)
}

// periodHash is what the next period's prev_hash holds.
func periodHash(p store.AuditPeriod) []byte {
	sum := sha256.Sum256(parts(tagPeriodHash, string(periodText(p)), string(p.Signature)))
	return sum[:]
}

// periodsHash is what an accepted period's prev_hash holds: every period
// before it, as it is stored, whether or not they still fit together.
func periodsHash(ps []store.AuditPeriod) []byte {
	hs := make([]string, 0, len(ps))
	for _, p := range ps {
		hs = append(hs, string(periodHash(p)))
	}
	sum := sha256.Sum256(parts(tagPeriods, hs...))
	return sum[:]
}

// ReadEntry reads an entry's number, organisation and time from its text.
func ReadEntry(text string) (seq int64, org string, at time.Time, err error) {
	var e struct {
		Seq int64     `json:"seq"`
		Org string    `json:"org_id"`
		At  time.Time `json:"at"`
	}
	err = json.Unmarshal([]byte(text), &e)
	return e.Seq, e.Org, e.At, err
}

// ReadEntryText reads the entry that text, an entry's hashed text (a proof's
// ProofLink.Entry), is: its number, organisation, actor, action, target, app
// id and data. What it says is only for deciding what a reader is shown of
// it; ProofLink.Check vouches for it.
func ReadEntryText(text string) (Entry, error) {
	var e struct {
		Seq    int64           `json:"seq"`
		Org    string          `json:"org_id"`
		Actor  string          `json:"actor"`
		Action string          `json:"action"`
		Target string          `json:"target"`
		AppID  string          `json:"app_id"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		return Entry{}, err
	}
	out := Entry{Seq: e.Seq, OrgID: e.Org, Actor: e.Actor, Action: e.Action, Target: e.Target, AppID: e.AppID}
	if len(e.Data) > 0 && string(e.Data) != "null" {
		if err := json.Unmarshal(e.Data, &out.Data); err != nil {
			return Entry{}, err
		}
	}
	return out, nil
}
