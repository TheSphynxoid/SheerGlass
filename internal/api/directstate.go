package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
)

// directLook is what the lookups learnt of one app domain (directroutes.go).
type directLook struct {
	// serve: the box serves the name, cap and weekly limit allowing.
	serve bool
	// box: the last look that told anything found the name at the box
	// alone; empty: it found no address at all.
	box, empty bool
	// misses counts the looks in a row that found a served name off the
	// box; offSince is when the first of them was.
	misses   int
	offSince time.Time
	// certKnown, cert: whether the box presented a valid certificate for
	// the name when last checked.
	certKnown, cert bool
	// at is when the name was last looked up.
	at time.Time
}

// directState is what direct mode learnt of the app domains: the looks, in
// memory (after a restart a name is served as the stored sg-caddypublic
// serves it until it is looked up again); the public hostname's addresses,
// last known for each family; whether SheerGlass could write each name's
// tunnel record and, kept in file with it, when each organisation's names
// were first served, for the weekly limit.
type directState struct {
	mu    sync.Mutex
	looks map[string]directLook
	// boxHost is the hostname box4 and box6 are of.
	boxHost    string
	box4, box6 []netip.Addr
	// notOurs: the name's record is not SheerGlass's (EnsureCNAME refused
	// it), as the last publish found.
	notOurs map[string]bool
	// served is, by organisation, when each name it has served was first
	// served (directWindow); file is where it is kept ("": memory only).
	served map[string]map[string]time.Time
	file   string
	quiet  bool
}

// directNamesFile is the file of the names first served, beside the
// gateways' (Options.EdgeGatewaysFile, in the state directory).
func directNamesFile(gateways string) string {
	if gateways == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(gateways), "direct-names.json")
}

// directNamesDoc is the form of the names file: the names first served,
// and the names whose record is not SheerGlass's (directState.notOurs).
type directNamesDoc struct {
	Orgs    map[string]map[string]time.Time `json:"orgs"`
	NotOurs map[string]bool                 `json:"not_ours,omitempty"`
}

// load reads the names first served from file, which then keeps them. A
// missing file is none; an unreadable one is logged and none.
func (d *directState) load(file string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.file = file
	if file == "" {
		return
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var doc directNamesDoc
	if err == nil {
		err = json.Unmarshal(b, &doc)
	}
	if err != nil {
		log.Printf("sheerglassd: %s is not usable, so the app domains served directly are counted afresh: %v", file, err)
		return
	}
	d.served, d.notOurs = doc.Orgs, doc.NotOurs
}

// save writes served to file. Called with mu held; a failure is logged.
func (d *directState) save() {
	if d.file == "" {
		return
	}
	b, err := json.MarshalIndent(directNamesDoc{Orgs: d.served, NotOurs: d.notOurs}, "", "  ")
	if err == nil {
		err = writeFileAtomic("direct names", d.file, append(b, '\n'))
	}
	if err != nil {
		log.Printf("sheerglassd: keep the app domains served directly: %v", err)
		return
	}
	chownLike(filepath.Dir(d.file), d.file)
}

// noteServed records that org's names are served at now: a name not yet
// recorded is first served now. A recorded name no longer served is
// forgotten once its window is over.
func (d *directState) noteServed(org string, names []string, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.served == nil {
		d.served = map[string]map[string]time.Time{}
	}
	m := d.served[org]
	if m == nil {
		m = map[string]time.Time{}
	}
	changed := false
	for _, n := range names {
		if _, ok := m[n]; !ok {
			m[n], changed = now, true
		}
	}
	for n, at := range m {
		if !slices.Contains(names, n) && now.Sub(at) >= directWindow {
			delete(m, n)
			changed = true
		}
	}
	d.served[org] = m
	if changed {
		d.save()
	}
}

// newlyServed is how many of org's names were first served in the window
// before now, counting each of served (the names served now) not yet
// recorded as served just now.
func (d *directState) newlyServed(org string, now time.Time, served []string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	m := d.served[org]
	for _, at := range m {
		if now.Sub(at) < directWindow {
			n++
		}
	}
	for _, s := range served {
		if _, ok := m[s]; !ok {
			n++
		}
	}
	return n
}

// recent reports whether org's name was first served within the window
// before now: serving it again takes no room.
func (d *directState) recent(org, name string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	at, ok := d.served[org][name]
	return ok && now.Sub(at) < directWindow
}

// reset forgets the looks, the box's addresses and the records found not
// SheerGlass's (direct mode is off).
func (d *directState) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	had := len(d.notOurs) > 0
	d.looks, d.box4, d.box6, d.boxHost, d.notOurs = nil, nil, nil, "", nil
	if had {
		d.save()
	}
}

func (d *directState) get(host string) (directLook, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, ok := d.looks[host]
	return l, ok
}

// keepOnly forgets every name but names that was not looked up since
// cutoff (a deploy's look of a name it is about to serve stays).
func (d *directState) keepOnly(names []string, cutoff time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for h, l := range d.looks {
		if !slices.Contains(names, h) && l.at.Before(cutoff) {
			delete(d.looks, h)
		}
	}
}

// boxAddrs is the public hostname's addresses, last known.
func (d *directState) boxAddrs() []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Concat(d.box4, d.box6)
}

// noteBox keeps host's addresses of each family that answered with any:
// one lookup that fails or answers nothing never shrinks them. It returns
// them all.
func (d *directState) noteBox(host string, v4, v6 []netip.Addr) []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if host != d.boxHost {
		d.boxHost, d.box4, d.box6 = host, nil, nil
	}
	if len(v4) > 0 {
		d.box4 = sortedAddrs(v4)
	}
	if len(v6) > 0 {
		d.box6 = sortedAddrs(v6)
	}
	return slices.Concat(d.box4, d.box6)
}

func sortedAddrs(as []netip.Addr) []netip.Addr {
	out := slices.Clone(as)
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return slices.Compact(out)
}

// directVerdict is what one look found of a name.
type directVerdict int

const (
	lookNothing directVerdict = iota // nothing told: keep what was known
	lookHit                          // at the box alone
	lookMiss                         // somewhere else, or nowhere
)

// noteLook applies a look of host at now: a hit serves it; a miss of a
// served name drops it only at the second miss in a row, directMissGap or
// more after the first, and, when its certificate was there, not before
// directGrace has passed since the first. stored: the stored sg-caddypublic serves host, so that a name not looked
// up since sheerglassd started is a served one (a restart, an upgrade).
func (d *directState) noteLook(host string, v directVerdict, empty, stored bool, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.looks == nil {
		d.looks = map[string]directLook{}
	}
	l, known := d.looks[host]
	if !known && stored && v != lookNothing {
		l.serve, l.box, known = true, true, true
	}
	l.at = now
	switch v {
	case lookHit:
		if !l.box {
			l.certKnown = false
		}
		l.serve, l.box, l.empty, l.misses, l.offSince = true, true, false, 0, time.Time{}
	case lookMiss:
		l.box, l.empty = false, empty
		if !known || !l.serve {
			l.misses, l.offSince = 0, time.Time{}
			break
		}
		if l.misses++; l.offSince.IsZero() {
			l.offSince = now
		}
		certified := l.certKnown && l.cert
		off := now.Sub(l.offSince)
		if l.misses >= 2 && off >= directMissGap && !(certified && off < directGrace) {
			l.serve, l.certKnown, l.misses, l.offSince = false, false, 0, time.Time{}
		}
	default:
		if !known {
			return
		}
	}
	d.looks[host] = l
}

func (d *directState) setCert(host string, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if l, found := d.looks[host]; found {
		l.certKnown, l.cert = true, ok
		d.looks[host] = l
	}
}

// noteRecord records whether host's record is SheerGlass's, as a publish
// found it; kept in the file, so that a restart keeps the word.
func (d *directState) noteRecord(host string, ours bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.notOurs[host] == !ours {
		return
	}
	if ours {
		delete(d.notOurs, host)
	} else {
		if d.notOurs == nil {
			d.notOurs = map[string]bool{}
		}
		d.notOurs[host] = true
	}
	d.save()
}

func (d *directState) recordNotOurs(host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.notOurs[host]
}

// pruneServed forgets, of every organisation, each name first served
// before the window that serving (organisation to the names it serves now)
// does not name, and an organisation left with none.
//
// A name still served keeps its entry, however old: forgotten, it would
// count as newly served at the next pass.
func (d *directState) pruneServed(serving map[string][]string, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	changed := false
	for o, m := range d.served {
		for n, at := range m {
			if !slices.Contains(serving[o], n) && now.Sub(at) >= directWindow {
				delete(m, n)
				changed = true
			}
		}
		if len(m) == 0 {
			delete(d.served, o)
			changed = true
		}
	}
	if changed {
		d.save()
	}
}
