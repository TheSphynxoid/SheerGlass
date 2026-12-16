#!/bin/sh
# The whole way of a security update with real binaries: old servers take a
# release with a list of security fixes, a server learns of a problem, says
# so, and is patched by itself or by a person (docs/install.md, "Security
# updates"). It installs SheerGlass, breaks it on purpose and edits its files,
# so it runs only on a throwaway Linux machine: it refuses a machine that has
# /etc/sheerglass.
#
#   sh scripts/e2e-security-update.sh build DIR
#       On the developer's computer, in this repository (needs Go): DIR gets
#       the candidate releases built from HEAD, unsigned, and the published
#       v0.17.4 and v0.18.0, downloaded without a token.
#   sh scripts/e2e-security-update.sh docker DIR v0.17.4|v0.18.0|new
#       Makes a machine, a privileged container with systemd and a Docker of
#       its own, runs the trial in it and restarts it once in between.
#       Everything it makes is named sg-e2e-*; the machine stays, to look at.
#   sh scripts/e2e-security-update.sh clean
#       Removes those machines, with their volumes.
#   sh scripts/e2e-security-update.sh run DIR v0.17.4|v0.18.0|new
#   sh scripts/e2e-security-update.sh after-reboot DIR
#       The trial itself, as root on the throwaway machine, and what comes
#       after a restart of it. DIR also holds this script and images.tar, the
#       images nginx:alpine and caddy:2.
#
# Where it starts decides what is tried:
#   v0.17.4  the upgrade; a problem with automatic patches off (about 25 min)
#   v0.18.0  the upgrade; the same with them on; a fix that needs a
#            migration; every way a check can go wrong (about 60 min)
#   new      a new server of the candidate, as `init` sets it up (8 min)
#
# The root and signing keys are made on the machine and stay there. Releases
# come from a loopback server that answers as GitHub does: the API, the
# release page and the host that both redirect downloads to have an address
# each. release.yaml trusts the test root key beside the real one, so the
# published releases are checked against their real signatures.
#
# A container shares the kernel's clock, so the clock is never touched: where
# days have to pass, the stored times are moved back instead.
#
# Each check prints ok or FAIL, and a FAIL stops nothing. The last line counts
# them; the exit status is 1 if any failed.
set -u

W=/opt/sg-e2e
S=http://127.0.0.1:7700
UPD=/var/lib/sheerglass-update
DB=/var/lib/sheerglassd/state.db
export E2E_W=$W E2E_S=$S

die() { echo "e2e: $*" >&2; exit 2; }

# The candidates: version, list, and migrations more than HEAD has. They are
# HEAD's code with another version, list and number of migrations.
CANDIDATES='v0.19.0 base 0
v0.19.1 l2 0
v0.20.0 l2 1
v0.20.1 l3 1
v0.21.0 l3 2
v0.20.2 l4 2
v0.21.1 l5 2'

# ---- The lists ----

# fix ID SEVERITY TITLE AFFECTED FIXED FIXED_FROM LIMITED
fix() {
	printf '{"id": "%s", "severity": "%s", "title": "%s", "allows": "Nothing: it is made up.", "do": "Nothing: this is a trial.", "affected": %s, "fixed": %s, "fixed_from": "%s", "limited": %s}' "$@"
}
P1=$(fix SG-2026-901 high 'A made-up problem' '[{"from": "v0.19.0", "to": "v0.19.0"}]' '["v0.19.1"]' v0.19.1 '[]')
WIDE='[{"from": "v0.19.0", "to": "v0.19.1"}, {"from": "v0.20.0", "to": "v0.20.1"}]'
P2=$(fix SG-2026-902 critical 'A made-up problem whose fix needs a migration' "$WIDE" '["v0.21.0"]' v0.21.0 '["v0.20.1"]')
P2B=$(fix SG-2026-902 critical 'A made-up problem whose fix needs a migration' "$WIDE" '["v0.20.2", "v0.21.0"]' v0.21.0 '["v0.20.1"]')
P3=$(fix SG-2026-903 medium 'A third made-up problem' '[{"from": "v0.21.0", "to": "v0.21.0"}]' '["v0.21.1"]' v0.21.1 '[]')
WRONG=$(fix SG-2026-999 critical 'A problem that only a wrong list names' '[{"from": "v0.21.0", "to": "v0.21.2"}]' '["v0.21.3"]' v0.21.3 '[]')

# notice SERIAL FIX...: release/security.json ($BASE_NOTICE) with more fixes
# and that serial.
notice() {
	serial=$1
	shift
	more=
	for f in "$@"; do more="$more, $f"; done
	sed -e "s/\"serial\": [0-9]*/\"serial\": $serial/" -e "s/^  \]\$/    $more ]/" "$BASE_NOTICE"
}

# lists DIR: base, l2 to l5.
lists() {
	n=$(serial_of "$BASE_NOTICE")
	[ "$BASE_NOTICE" = "$1/base" ] || cp "$BASE_NOTICE" "$1/base"
	notice $((n + 1)) "$P1" >"$1/l2"
	notice $((n + 2)) "$P1" "$P2" >"$1/l3"
	notice $((n + 3)) "$P1" "$P2B" >"$1/l4"
	notice $((n + 4)) "$P1" "$P2B" "$P3" >"$1/l5"
}
serial_of() { sed -n 's/.*"serial": \([0-9]*\).*/\1/p' "$1"; }

# ---- build ----

build() {
	[ ! -e "$1" ] || die "$1 exists"
	git diff --quiet HEAD -- release/security.json || die "release/security.json has changes; commit them"
	mkdir -p "$1/lists" || exit 2
	set -e
	out=$(cd "$1" && pwd)
	src=$(mktemp -d)
	BASE_NOTICE=release/security.json
	lists "$out/lists"
	git rev-parse HEAD >"$out/commit"
	export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
	gobuild() { (cd "$src/$1" && go build -trimpath -ldflags "-s -w -X main.version=$1" -o "$2" "$3"); }
	echo "$CANDIDATES" | while read -r v list more; do
		echo "e2e: building $v"
		d=$out/rel/$v
		mkdir -p "$d" "$src/$v"
		git archive HEAD | tar -x -C "$src/$v"
		cp "$out/lists/$list" "$src/$v/release/security.json"
		migrations=$src/$v/internal/store/migrations
		last=$(ls "$migrations" | sed -n 's/^0*\([0-9]*\)_.*/\1/p' | sort -n | tail -n 1)
		i=0
		while [ $i -lt "$more" ]; do
			i=$((i + 1))
			echo "CREATE TABLE e2e_$i (id INTEGER PRIMARY KEY);" >"$migrations/$(printf %04d $((last + i)))_e2e.sql"
		done
		for b in sheerglassd sheerglass-agent; do gobuild "$v" "$d/$b-linux-amd64" "./cmd/$b"; done
		if [ "$v" = v0.19.0 ]; then
			gobuild "$v" "$d/sheerglass-linux-amd64" ./cmd/sheerglass
			gobuild "$v" "$out/releasesign" ./tools/releasesign
		fi
		cp "$out/lists/$list" "$d/security-notice.json"
		echo $((last + more)) >"$out/rel/$v.schema"
	done
	for v in v0.17.4 v0.18.0; do
		echo "e2e: downloading $v"
		d=$out/rel/$v
		mkdir -p "$d"
		for f in signing-keys.pub signing-keys.pub.sig SHA256SUMS SHA256SUMS.sig release.json \
			sheerglassd-linux-amd64 sheerglass-agent-linux-amd64 sheerglass-linux-amd64; do
			curl -fsSL -o "$d/$f" "https://github.com/TheSphynxoid/SheerGlass/releases/download/$v/$f"
		done
		(cd "$d" && sha256sum -c --quiet --ignore-missing SHA256SUMS)
	done
	cp docs/install.md "$out/install.md"
	cp "$0" "$out/e2e.sh"
	echo "e2e: $out is ready; the sources it was built from are in $src"
}

# ---- docker ----

in_docker() {
	dir=$1 from=$2 name=sg-e2e-$2
	export MSYS_NO_PATHCONV=1 # Git Bash would rewrite the paths in the container
	docker inspect "$name" >/dev/null 2>&1 && die "$name exists; see clean"
	docker image inspect sg-e2e-machine >/dev/null 2>&1 || docker build -q -t sg-e2e-machine - <<'EOF' || exit 2
FROM debian:13-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  systemd systemd-sysv dbus sudo curl ca-certificates python3 sqlite3 iproute2 iptables docker.io docker-cli restic rsync e2fsprogs procps util-linux \
  && apt-get clean && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
	for i in nginx:alpine caddy:2; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" || exit 2; done
	docker run -d --name "$name" --hostname sg-e2e --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
		-v "$name:/var/lib/docker" sg-e2e-machine >/dev/null || exit 2
	docker exec "$name" mkdir /opt/sg-e2e-in || exit 2
	tar -c -C "$dir" . | docker exec -i "$name" tar -x -C /opt/sg-e2e-in || exit 2
	# The script as it is now, which may be newer than the build.
	docker exec -i "$name" sh -c 'cat >/opt/sg-e2e-in/e2e.sh' <"$0"
	docker save nginx:alpine caddy:2 | docker exec -i "$name" sh -c 'cat >/opt/sg-e2e-in/images.tar' || exit 2
	docker exec "$name" sh /opt/sg-e2e-in/e2e.sh run /opt/sg-e2e-in "$from"
	rc=$?
	if docker exec "$name" test -e /opt/sg-e2e/reboot; then
		echo "== the machine restarts"
		docker restart "$name" >/dev/null
		docker exec "$name" sh /opt/sg-e2e-in/e2e.sh after-reboot /opt/sg-e2e-in || rc=1
	fi
	return $rc
}

clean() {
	for n in sg-e2e-v0.17.4 sg-e2e-v0.18.0 sg-e2e-new; do
		docker rm -f "$n" 2>/dev/null
		docker volume rm "$n" 2>/dev/null
	done
	echo "e2e: the image sg-e2e-machine stays; docker image rm sg-e2e-machine removes it"
}

# ---- On the machine: checks ----

say() { echo; echo "== $* ($(date -u +%H:%M:%S))"; }
ok() { echo "ok    $*"; echo ok >>$W/results; }
bad() { echo "FAIL  $*"; echo "$*" | tr '\n' ' ' >>$W/failed; echo >>$W/failed; }
# is WHAT WANT GOT
is() { if [ "$2" = "$3" ]; then ok "$1: $3"; else bad "$1: want '$2', got '$3'"; fi; }
# has WHAT TEXT IN: TEXT is part of IN.
has() { case $3 in *"$2"*) ok "$1" ;; *) bad "$1: '$2' is not in: $(echo "$3" | head -c 300)" ;; esac; }
hasnt() { case $3 in *"$2"*) bad "$1: '$2' is in: $(echo "$3" | head -c 300)" ;; *) ok "$1" ;; esac; }
# within SECONDS WHAT COMMAND...: until the command succeeds.
within() {
	t0=$(date +%s) what=$2
	end=$((t0 + $1))
	shift 2
	while ! "$@" >/dev/null 2>&1; do
		[ "$(date +%s)" -lt $end ] || { bad "$what: not within the time"; return 1; }
		sleep 2
	done
	ok "$what ($(($(date +%s) - t0)) s)"
}

py() { python3 -I $W/t.py "$@"; }
get() { py get "$1" "$2"; }
sec() { get /v1/update "(d['security'] or {}).get('$1')"; }
fixof() { get /v1/update "[f for f in d['security']['fixes'] if f['id']=='$1'][0].get('$2')"; }
cli() { HOME=/root timeout 400 $W/sheerglass "$@" --server $S --token-file $W/token; }
running() { get /v1/update "d['running']"; }
runs() { [ "$(running)" = "$1" ]; }
status_of() { python3 -I -c "import json;print(json.load(open('$UPD/status.json')).get('$1',''))"; }
problem() { python3 -I -c "import json;print(json.load(open('$UPD/security.json')).get('problem','none'))"; }
ok_at() { python3 -I -c "import json;print(json.load(open('$UPD/security.json'))['ok_at'])"; }
alerts() { get '/v1/notifications?limit=200' "len([n for n in d if n['kind']=='$1' and n.get('subject')=='$2'])"; }
alert() { get '/v1/notifications?limit=200' "[n for n in d if n['kind']=='$1' and n.get('subject')=='$2'][0]['body']"; }
alerted() { [ "$(alerts "$1" "$2")" = "$3" ]; }
sql() { sudo -u sheerglass sqlite3 $DB "$1"; }
auto() { cli settings get updates.auto_patch --json | python3 -I -c 'import json,sys; d = json.load(sys.stdin); print(d.get("value", d["default"]))'; }

restart() {
	systemctl restart sheerglassd
	within 60 "the server is back" running
}
# systemd refuses the 6th start of a unit within 10 seconds, unless it is reset.
check_now() {
	systemctl reset-failed sheerglass-update-check.service 2>/dev/null
	systemctl start sheerglass-update-check.service 2>/dev/null && echo "in order" || echo failed
}
# checked PROBLEM: run the check, and PROBLEM is what it records.
checked() {
	if [ "$1" = none ]; then is "the check" "in order" "$(check_now)"; else is "the check" failed "$(check_now)"; fi
	is "its problem" "$1" "$(problem)"
}
state_is() { is "the state" "$1" "$(sec state)"; }

# everywhere STATE [TEXT]: the API, `status`, `upgrade` and each page of the
# UI say the same.
everywhere() {
	state_is "$1"
	st=$(cli status 2>&1)
	pages="/ /apps /nodes /settings/updates /platform /account"
	case $1 in
	affected)
		has "status says so" "known security problem" "$st"
		has "upgrade says so" "$2" "$(cli upgrade </dev/null 2>&1)"
		for p in $pages; do has "the banner on $p" "known security problem" "$(py page $p)"; done
		;;
	not_affected)
		hasnt "status is quiet" "security" "$st"
		for p in $pages; do hasnt "no banner on $p" "has a known security problem" "$(py page $p)"; done
		;;
	unknown)
		has "status warns" "It is not known whether this version has a security problem." "$st"
		hasnt "the page doesn't call it safe" "No known" "$(py page /settings/updates)"
		;;
	esac
}

# same: the app's and Caddy's containers are the ones that were there at the
# start, and every request to the app was answered.
containers() { docker ps -q --no-trunc --filter label=sheerglass.managed=true | xargs docker inspect --format '{{.Name}} {{.Id}} {{.State.StartedAt}}' | sort; }
same() {
	if [ "$(containers)" = "$(cat $W/containers)" ]; then ok "every container kept its id and start time"; else bad "containers changed: $(containers)"; fi
	read -r good failed <$W/poll
	is "requests to the app that failed, of $((good + failed))" 0 "$failed"
}

# no_request: the server looks for a patch 5 minutes after it started, then
# every hour. Wait for that first look, and see that nothing came of it.
no_request() {
	before=$(cat $UPD/status.json 2>/dev/null | md5sum) v=$(running)
	since=$(systemctl show -P ActiveEnterTimestamp sheerglassd)
	end=$(($(date -d "$since" +%s) + 330))
	while [ "$(date +%s)" -lt $end ]; do sleep 5; done
	is "nothing installed itself 5 minutes after the start" "$v" "$(running)"
	is "nothing was asked for either" "$before" "$(cat $UPD/status.json 2>/dev/null | md5sum)"
}

# ---- On the machine: releases ----

# signed KEYDIR VERSION SCHEMA: signs what is in $W/gh/rel/VERSION.
signed() {
	d=$W/gh/rel/$2
	rm -f "${d:?}/SHA256SUMS" "${d:?}/SHA256SUMS.sig"
	cp "$1/signing.pub" "$d/signing-keys.pub"
	"$IN/releasesign" sign-keys --root-key "$1/root.key" "$d/signing-keys.pub" >/dev/null &&
		"$IN/releasesign" dist --version "$2" --commit "$(cat "$IN/commit")" --schema "$3" --dir "$d" &&
		E2E_KEY=$(cat "$1/signing.key") "$IN/releasesign" sign --key-env E2E_KEY "$d/SHA256SUMS" >/dev/null ||
		die "signing $2"
}
LAST=v0.21.1 # its schema is that of the stubs
# stub VERSION LISTFILE [KEYDIR]: a release whose binaries are none, for a
# check to read.
stub() {
	mkdir -p "$W/gh/rel/$1"
	for b in sheerglassd sheerglass-agent; do echo "no $b" >"$W/gh/rel/$1/$b-linux-amd64"; done
	cp "$2" "$W/gh/rel/$1/security-notice.json"
	signed "${3:-$W/keys}" "$1" "$(cat "$IN/rel/$LAST.schema")"
}
# real VERSION: the candidate of that version.
real() {
	mkdir -p "$W/gh/rel/$1"
	cp "$IN/rel/$1"/* "$W/gh/rel/$1/"
	signed $W/keys "$1" "$(cat "$IN/rel/$1.schema")"
}
# publish VERSION...: these are the releases there are.
publish() { printf '%s\n' "$@" >$W/gh/published.new && mv $W/gh/published.new $W/gh/published; }
also() { echo "$1" >>$W/gh/published; }
withdraw() { sed -i "/^$1\$/d" $W/gh/published; }
mode() { echo "$1" >$W/gh/mode; }

helpers() {
	cat >$W/gh.py <<'EOF'
# GitHub, as far as a release check and an upgrade see it.
import http.server, json, os, sys, threading, time, zlib
from urllib.parse import urlsplit
ROOT = sys.argv[1]
API, PAGE, FILES = "127.0.0.1:8900", "127.0.0.2:8900", "127.0.0.3:8900"
REPO = "example/sheerglass"
read = lambda n, d="": open(ROOT + "/" + n).read() if os.path.exists(ROOT + "/" + n) else d
tags = lambda: list(dict.fromkeys(read("published").split()))
asset_id = lambda t, n: zlib.crc32((t + "/" + n).encode())

def release(t):
    d = "%s/rel/%s" % (ROOT, t)
    return {"tag_name": t, "draft": False, "prerelease": False, "assets": [
        {"id": asset_id(t, n), "name": n, "size": os.path.getsize(d + "/" + n),
         "browser_download_url": "http://%s/%s/releases/download/%s/%s" % (PAGE, REPO, t, n)}
        for n in sorted(os.listdir(d))]}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self, code, body=b"", **h):
        self.send_response(code)
        for k, v in h.items(): self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        slow = read("mode").strip() == "slow" and len(body) > 100000
        step = 100000 if slow else 1 << 20
        for i in range(0, len(body), step):
            self.wfile.write(body[i:i + step])
            if slow: time.sleep(0.2)
    def log_message(self, f, *a):
        with open(ROOT + "/log", "a") as o:
            o.write("%s %s%s auth=%s %s\n" % (time.strftime("%H:%M:%S", time.gmtime()), self.headers.get("Host"),
                urlsplit(self.path).path, "Authorization" in self.headers, a[1] if len(a) > 1 else ""))
    def do_GET(self):
        host, path, mode = self.headers.get("Host"), urlsplit(self.path).path, read("mode").strip()
        if mode == "hang":
            time.sleep(600)
            return
        js = lambda v: self.answer(200, json.dumps(v).encode(), Content_Type="application/json")
        signed = lambda t, n: self.answer(302, Location="http://%s/%s/%s?sig=e2e" % (FILES, t, n))
        base = "/repos/" + REPO + "/releases"
        if host == API:
            if mode == "limit": return self.answer(403, b'{"message":"API rate limit exceeded"}')
            # GitHub lists the release published last first.
            if path == base: return js([release(t) for t in reversed(tags())])
            if path == base + "/latest": return js(release(tags()[-1]))
            if path.startswith(base + "/tags/"):
                t = path.rsplit("/", 1)[1]
                return js(release(t)) if t in tags() else self.answer(404, b'{"message":"Not Found"}')
            if path.startswith(base + "/assets/"):
                for t in tags():
                    for n in os.listdir("%s/rel/%s" % (ROOT, t)):
                        if str(asset_id(t, n)) == path.rsplit("/", 1)[1]: return signed(t, n)
        if host == PAGE and path.startswith("/" + REPO + "/releases/download/"):
            t, n = path.split("/")[-2:]
            if t in tags() and n in os.listdir("%s/rel/%s" % (ROOT, t)): return signed(t, n)
        if host == FILES:
            # The store of files takes the signed address alone.
            if "Authorization" in self.headers or "sig=e2e" not in self.path: return self.answer(400, b"one kind of authorization only")
            t, n = path.split("/")[-2:]
            with open("%s/rel/%s/%s" % (ROOT, t, n), "rb") as f: return self.answer(200, f.read())
        self.answer(404, b"Not Found")

class Srv(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
ss = [Srv((a.split(":")[0], 8900), H) for a in (API, PAGE, FILES)]
for s in ss[1:]: threading.Thread(target=s.serve_forever, daemon=True).start()
ss[0].serve_forever()
EOF
	cat >$W/t.py <<'EOF'
import base64, datetime, hashlib, hmac, html, http.cookiejar, json, os, re, struct, sys, time, urllib.error, urllib.parse, urllib.request
W, S = os.environ["E2E_W"], os.environ["E2E_S"]
UPD = "/var/lib/sheerglass-update/"
PW = "a password for the trial"

def code(secret):
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    m = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = m[-1] & 15
    return "%06d" % ((struct.unpack(">I", m[o:o + 4])[0] & 0x7fffffff) % 10**6)

def put(name, text):
    with open(os.open(W + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(text)

def call(method, path, body=None, token=None):
    r = urllib.request.Request(S + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    if token: r.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(r, timeout=30) as a: return json.load(a)

def signup():
    inv = open("/etc/sheerglass/invite").read().split()[-1]
    a = call("POST", "/v1/invites/accept", {"code": inv, "name": "dana", "password": PW})
    secret = urllib.parse.parse_qs(urllib.parse.urlsplit(a["totp_uri"]).query)["secret"][0]
    put("totp", secret)
    put("token", call("POST", "/v1/account/totp", {"account": "dana", "password": PW, "totp": code(secret)})["token"])

def page(path):
    jar = http.cookiejar.LWPCookieJar(W + "/cookies")
    if os.path.exists(W + "/cookies"): jar.load(ignore_discard=True)
    o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    o.addheaders = [("Origin", S), ("Sec-Fetch-Site", "same-origin")]
    a = o.open(S + path, timeout=30)
    if "/sign-in" in a.geturl():
        time.sleep(31 - time.time() % 30) # a code is good once
        form = {"account": "dana", "password": PW, "code": code(open(W + "/totp").read()), "next": path}
        a = o.open(S + "/sign-in", urllib.parse.urlencode(form).encode(), timeout=30)
        if "/sign-in" in a.geturl(): sys.exit("the sign-in was refused")
        jar.save(ignore_discard=True)
        os.chmod(W + "/cookies", 0o600)
        a = o.open(S + path, timeout=30)
    print(html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", a.read().decode()))))

def shift(name, seconds, *keys):
    f = json.load(open(UPD + name))
    for k in keys:
        t = datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", f[k]).replace("Z", "+00:00"))
        f[k] = (t + datetime.timedelta(seconds=int(seconds))).strftime("%Y-%m-%dT%H:%M:%SZ")
    open(UPD + name, "w").write(json.dumps(f))

def poll():
    good = bad = 0
    while True:
        try:
            r = urllib.request.Request("http://127.0.0.1:18080/", headers={"Host": "web.example.net"})
            with urllib.request.urlopen(r, timeout=5) as a: fine = a.status == 200
        except Exception as e:
            fine = False
            print(time.strftime("%H:%M:%S", time.gmtime()), e, file=sys.stderr, flush=True)
        good, bad = good + fine, bad + (not fine)
        open(W + "/poll.new", "w").write("%d %d\n" % (good, bad))
        os.rename(W + "/poll.new", W + "/poll")
        time.sleep(0.2)

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "get":
    d = call("GET", args[0], token=open(W + "/token").read())
    # args[1] is an expression of this script's own, never text from outside.
    v = eval(args[1], {"d": d, "len": len})
    print("" if v is None else v)
else: {"signup": signup, "poll": poll, "shift": shift, "page": page}[cmd](*args)
EOF
}

# ---- On the machine: setting up ----

# disk MOUNTPOINT SIZE: a disk of its own, so that it can be full.
disk() {
	img=$W/$(basename "$1").img
	truncate -s "$2" "$img" && mkfs.ext4 -q -m 0 "$img" && mkdir -p "$1" || die "a disk for $1"
	echo "$img $1 ext4 loop 0 0" >>/etc/fstab
	systemctl daemon-reload
	mount "$1" || die "mounting $1"
}

unit() { # NAME COMMAND
	printf '[Service]\nEnvironment=E2E_W=%s E2E_S=%s\nExecStart=%s\nRestart=always\nStandardError=append:%s/%s.err\n[Install]\nWantedBy=multi-user.target\n' \
		$W $S "$2" $W "$1" >"/etc/systemd/system/$1.service"
	systemctl daemon-reload
	systemctl enable -q --now "$1"
}

install_box() { # as docs/install.md, steps 3 to 9
	say "A server on $1, as docs/install.md installs it"
	r=$IN/rel/$1
	useradd --system --home-dir /var/lib/sheerglassd --shell /usr/sbin/nologin sheerglass
	if [ "$1" = v0.18.0 ]; then # the only trial that fills them; containers share the loop devices
		disk /var/lib/sheerglassd 300M
		disk $UPD 300M
		disk /root/sheerglass-backups 2G
		chmod 0700 /root/sheerglass-backups
	fi
	install -d -m 0700 -o sheerglass -g sheerglass /var/lib/sheerglassd
	install -d -m 0700 /var/lib/sheerglass
	install -d -m 0750 -o root -g sheerglass /etc/sheerglass
	install -d /srv/sheerglass
	printf 'org_default: default\nlisten: "127.0.0.1:7700"\nstate_dir: /var/lib/sheerglassd\n' >/etc/sheerglass/sheerglassd.yaml
	printf 'node_name: box\nserver: "%s"\ndata_root: /srv/sheerglass\n' $S >/etc/sheerglass/agent.yaml
	install -m 0755 "$r/sheerglassd-linux-amd64" /usr/local/bin/sheerglassd
	install -m 0755 "$r/sheerglass-agent-linux-amd64" /usr/local/bin/sheerglass-agent
	install -m 0755 "$r/sheerglass-linux-amd64" $W/sheerglass
	{ sheerglassd install-units && sheerglassd release-config; } >$W/install.log 2>&1 || die "install-units: $(cat $W/install.log)"
	# Before anything starts, or the server asks the real GitHub first.
	real_key=$(sed -n 's/^  - //p' /etc/sheerglass/release.yaml)
	release_yaml "$real_key" >/etc/sheerglass/release.yaml
	# init prints the recovery key, so its output stays in a file.
	(umask 077 && sheerglassd init >$W/init.log 2>&1) || die "init failed; see $W/init.log"
	chown -R sheerglass:sheerglass /var/lib/sheerglassd
	chmod -R go= /var/lib/sheerglassd
	systemctl enable -q --now sheerglassd.socket sheerglassd || die "sheerglassd does not start"
	py signup || die "the first account"
	(umask 077 && sudo -u sheerglass sheerglassd join-token >$W/join.log 2>&1) || die "join-token; see $W/join.log"
	sheerglass-agent join --token "$(grep -o 'sgj1[^ ]*' $W/join.log | head -n 1)" >>$W/install.log 2>&1 || die "join: $(tail -n 3 $W/install.log)"
	systemctl enable -q --now sheerglass-agent sheerglass-update.path sheerglass-update-check.timer
	within 60 "the server answers" running
	is "it runs" "$1" "$(running)"
}

install_app() {
	say "An app with a web address"
	docker load -q -i "$IN/images.tar" >/dev/null || die "the images"
	{ cli settings set domain=example.net registry=registry.example.net/e2e && cli settings set ingress.node=box; } >/dev/null || die "settings"
	mkdir -p $W/app
	printf 'name: web\nservices:\n  web:\n    image: nginx:alpine\n    expose: { port: 80, domain: web.example.net }\n' >$W/app/sheerglass.yaml
	cli deploy --dir $W/app 2>&1 | tail -n 3
	within 120 "the app answers at web.example.net" curl -fsS -m 3 -H 'Host: web.example.net' http://127.0.0.1:18080/
	sleep 5
	containers >$W/containers
	cut -d' ' -f1,3 $W/containers
	unit sg-e2e-poll "/usr/bin/python3 -I $W/t.py poll"
}

release_yaml() { printf 'repo: example/sheerglass\napi_url: http://127.0.0.1:8900\nroot_keys:\n' && for k in "$@"; do echo "  - $k"; done; }

start() {
	[ ! -e /etc/sheerglass ] || die "/etc/sheerglass exists: this is no throwaway machine"
	[ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] || die "run it as root on a Linux machine with systemd"
	[ ! -e $W ] || die "$W exists"
	mkdir -m 0700 $W
	mkdir -p $W/keys $W/evil $W/lists $W/gh/rel
	chmod +x "$IN/releasesign"
	within 60 "Docker answers" docker version
	helpers
	for k in keys evil; do
		"$IN/releasesign" keygen $W/$k/root >/dev/null && "$IN/releasesign" keygen $W/$k/signing >/dev/null || die keygen
	done
	BASE_NOTICE=$IN/lists/base
	lists $W/lists
	for v in v0.17.4 v0.18.0; do cp -R "$IN/rel/$v" $W/gh/rel/$v; done
	echo "$CANDIDATES" >$W/candidates
	while read -r v list more; do real "$v"; done <$W/candidates
	mode ok
	publish v0.17.4 v0.18.0 v0.19.0
	unit sg-e2e-gh "/usr/bin/python3 -I $W/gh.py $W/gh"
	within 10 "the stand-in for GitHub answers" curl -fsS http://127.0.0.1:8900/repos/example/sheerglass/releases
}

# trust adds the test root key to the one that release-config wrote.
trust() {
	release_yaml "$real_key" "$(cat $W/keys/root.pub)" >/etc/sheerglass/release.yaml
}

# ---- The parts ----

from_old() {
	say "$1 takes v0.19.0 through sheerglass upgrade"
	out=$(cli upgrade --to v0.19.0 --yes 2>&1)
	has "with the real root key alone, the candidate is refused" "signature" "$out"
	is "it still runs" "$1" "$(running)"
	trust
	cli upgrade --yes 2>&1 | tail -n 4
	is "it runs" v0.19.0 "$(running)"
	is "its agent" v0.19.0 "$(sheerglass-agent version)"
	is "the last upgrade" completed "$(status_of state)"
	is "the timer of the check runs" active "$(systemctl is-active sheerglass-update-check.timer)"
	# From here on only this script starts a check.
	systemctl stop sheerglass-update-check.timer
	install -m 0755 "$IN/rel/v0.19.0/sheerglass-linux-amd64" $W/sheerglass
	is "automatic patches stayed" False "$(auto)"
	if [ ! -e $UPD/security.json ]; then
		state_is unknown
		hasnt "before the first check, status is quiet about it" "security" "$(cli status 2>&1)"
	fi
	checked none
	everywhere not_affected
	hasnt "no download sent a token" "auth=True" "$(cat $W/gh/log)"
	has "the list came from the release page, by way of the third host" "127.0.0.3:8900/v0.19.0/security-notice.json" "$(cat $W/gh/log)"
	same
}

life_off() {
	say "A problem, with automatic patches off"
	also v0.20.0
	also v0.19.1
	checked none
	everywhere affected "sheerglass upgrade --to v0.19.1"
	is "what to install" v0.19.1 "$(fixof SG-2026-901 install_version)"
	is "needs a new minor" False "$(fixof SG-2026-901 by_hand)"
	is "by itself" False "$(fixof SG-2026-901 automatic)"
	has "upgrade names the newest release too" "v0.20.0" "$(cli upgrade </dev/null 2>&1)"
	within 660 "the alert comes by itself" alerted security.affected SG-2026-901 1
	has "it says what to do" "sheerglass upgrade --to v0.19.1" "$(alert security.affected SG-2026-901)"
	hasnt "and doesn't promise to do it" "by itself" "$(alert security.affected SG-2026-901)"
	restart
	no_request
	is "a restart repeats no alert" 1 "$(alerts security.affected SG-2026-901)"
	say "7 days later (the stored time of the alert moved back)"
	age_alert SG-2026-901 $((6 * 86400))
	sleep 60
	is "after 6 days it is not repeated" 1 "$(alerts security.affected SG-2026-901)"
	age_alert SG-2026-901 $((86400 + 60))
	within 60 "after 7 days it is" alerted security.affected SG-2026-901 2
	say "A person installs the patch"
	cli upgrade --to v0.19.1 --yes 2>&1 | tail -n 3
	settled v0.19.1 SG-2026-901
}

age_alert() { # ID SECONDS
	systemctl stop sheerglassd.socket sheerglassd
	sql "UPDATE notify_state SET last_sent_at = last_sent_at - $2 * 1000000000 WHERE key='box/security.affected///$1'"
	systemctl start sheerglassd.socket sheerglassd
	within 60 "the server is back" running
}

# settled VERSION ID: after the update everything is quiet.
settled() {
	is "it runs" "$1" "$(running)"
	is "the last upgrade" completed "$(status_of state)"
	within 60 "a message ends the alert" alerted security.fixed "$2" 1
	everywhere not_affected
	same
}

finished() { [ "$(status_of state)" = completed ]; }
broken() { refused v0.21.3 && ! status_of message | grep -q terminated; }
asked() { [ "$(status_of to)" = "$1" ]; }
refused() { asked "$1" && [ "$(status_of state)" = failed ]; }
downloading() { [ "$(status_of state)" = fetching ]; }

life_on() {
	say "A problem, with automatic patches on"
	cli settings set updates.auto_patch=true >/dev/null
	also v0.20.0
	also v0.19.1
	checked none
	everywhere affected "v0.19.1"
	is "by itself" True "$(fixof SG-2026-901 automatic)"
	restart
	within 60 "the alert comes all the same" alerted security.affected SG-2026-901 1
	has "it says that the patch comes by itself" "will install v0.19.1 by itself" "$(alert security.affected SG-2026-901)"
	within 420 "v0.19.1 installs itself, though v0.20.0 is out" runs v0.19.1
	within 120 "the upgrade ends" finished
	is "it was automatic" True "$(status_of auto)"
	settled v0.19.1 SG-2026-901
}

new_server() {
	say "What init set up"
	systemctl stop sheerglass-update-check.timer
	is "automatic patches" True "$(auto)"
	has "init said how to turn them off" "updates.auto_patch=false" "$(cat $W/init.log)"
	trust
	also v0.20.0
	also v0.19.1
	checked none
	state_is affected
	within 420 "v0.19.1 installs itself" runs v0.19.1
	within 120 "the upgrade ends" finished
	is "it was automatic" True "$(status_of auto)"
	everywhere not_affected
	same
}

migration() {
	say "A new minor version, by hand"
	cli upgrade --to v0.20.0 --yes 2>&1 | tail -n 1
	is "it runs" v0.20.0 "$(running)"
	say "A problem whose fix needs a migration: v0.20.1 limits it, v0.21.0 fixes it"
	also v0.21.0
	also v0.20.1
	checked none
	everywhere affected "v0.21.0"
	is "what to install" v0.21.0 "$(fixof SG-2026-902 install_version)"
	is "needs a new minor" True "$(fixof SG-2026-902 by_hand)"
	restart
	within 60 "the alert" alerted security.affected SG-2026-902 1
	has "it says that it needs a person" "needs a person" "$(alert security.affected SG-2026-902)"
	within 420 "the patch that limits it installs itself" runs v0.20.1
	within 120 "the upgrade ends" finished
	everywhere affected "v0.21.0"
	is "this version limits it" True "$(fixof SG-2026-902 limited)"
	is "no message calls it fixed" 0 "$(alerts security.fixed SG-2026-902)"
	no_request
}

migration_by_itself() {
	say "The same fix in a patch, against the rules: the root side refuses it"
	also v0.20.2
	checked none
	restart
	within 420 "the server asks for it" asked v0.20.2
	within 60 "it is refused" refused v0.20.2
	has "because of the migration" "same database schema" "$(status_of message)"
	is "it still runs" v0.20.1 "$(running)"
	is "the promise is gone" False "$(fixof SG-2026-902 automatic)"
	say "An automatic request for the new minor, straight to the root side"
	sudo -u sheerglass sh -c 'umask 077; echo "{\"version\":\"v0.21.0\",\"auto\":true,\"by\":\"e2e\"}" >/var/lib/sheerglassd/r && mv /var/lib/sheerglassd/r /var/lib/sheerglassd/upgrade-request.json'
	within 60 "it is refused" refused v0.21.0
	has "because it is a new minor" "only a patch" "$(status_of message)"
	same
	say "A person installs it"
	cli upgrade --to v0.21.0 --yes 2>&1 | tail -n 1
	settled v0.21.0 SG-2026-902
}

# heals: the next check puts everything right.
heals() { checked none; state_is not_affected; }

ALL='v0.17.4 v0.18.0 v0.19.0 v0.20.0 v0.19.1 v0.21.0 v0.20.1 v0.20.2'

wrong_key() {
	say "Automatic patches and a release signed with another key"
	stub v0.21.1 $W/lists/l5 $W/evil
	also v0.21.1
	restart
	within 420 "the server asks for it" asked v0.21.1
	within 60 "it is refused" refused v0.21.1
	is "it still runs" v0.21.0 "$(running)"
	checked signature
	everywhere unknown
	cli settings set updates.auto_patch=false >/dev/null
	withdraw v0.21.1
	heals
}

bad_days() {
	say "No network"
	systemctl stop sg-e2e-gh
	before=$(ok_at)
	checked unreachable
	is "the last check in order stays" "$before" "$(ok_at)"
	state_is not_affected
	age=$(($(date +%s) - $(date -d "$before" +%s)))
	py shift security.json -$((3 * 86400 - 60 - age)) ok_at
	state_is not_affected
	echo "      (that check is now 3 days less a minute old)"
	sleep 75
	everywhere unknown
	is "and no critical alert" 0 "$(alerts security.affected SG-2026-903)"
	checked unreachable
	state_is unknown
	systemctl start sg-e2e-gh
	sleep 2
	heals

	say "GitHub limits the requests, and GitHub never answers"
	mode limit
	checked unreachable
	mode hang
	t0=$(date +%s)
	checked unreachable
	echo "      (it gave up after $(($(date +%s) - t0)) s)"
	mode ok
	heals

	say "A list changed, or taken out of its release"
	n=$W/gh/rel/v0.21.0/security-notice.json
	sed -i 's/v0.21.0/v0.21.9/' "$n"
	checked signature
	state_is unknown
	mv "$n" $W/taken-out
	checked signature
	state_is unknown
	head -c 300 $W/lists/l3 >"$n"
	checked signature
	cp $W/lists/l3 "$n"
	heals

	say "Signed, and wrong all the same"
	: >$W/lists/empty
	head -c 300 $W/lists/l5 >$W/lists/cut
	sed 's/"format": 1/"format": 2/' $W/lists/l5 >$W/lists/format2
	for t in 'empty malformed' 'cut malformed' 'format2 format'; do
		echo "   ${t% *}"
		stub v0.21.1 "$W/lists/${t% *}"
		publish $ALL v0.21.1
		checked "${t#* }"
		state_is unknown
	done
	publish $ALL
	heals

	say "Older lists"
	stub v0.21.1 $W/lists/base
	publish v0.17.4 v0.18.0 v0.19.0 v0.21.0 v0.20.1 v0.21.1
	checked older
	everywhere unknown
	publish v0.17.4 v0.18.0 v0.19.0 v0.20.0 v0.19.1
	checked older
	state_is unknown
	publish $ALL
	heals

	say "The file the check left, damaged"
	f=$UPD/security.json
	for how in empty garbage cut link unreadable gone nothing; do
		echo "   $how"
		cp -p $f $W/security.good
		case $how in
		empty) : >$f ;;
		garbage) head -c 2000 /dev/urandom >$f ;;
		cut) head -c 400 $W/security.good >$f ;;
		link) mv $f $UPD/elsewhere.json && ln -s $UPD/elsewhere.json $f ;;
		unreadable) chmod 0600 $f ;;
		gone) mv $f $W/security.gone ;;
		nothing) echo '{}' >$f ;;
		esac
		state_is unknown
		heals
		is "the file's mode" 644 "$(stat -c %a $f)"
	done
	say "It is gone, and GitHub offers only older lists"
	mv $f $W/security.gone
	publish v0.17.4 v0.18.0 v0.19.0 v0.20.0 v0.19.1 v0.21.0 v0.20.1
	check_now >/dev/null
	echo "      (the check records: $(problem))"
	state_is unknown
	publish $ALL
	heals

	say "A clock that is or was wrong (the stored times moved)"
	py shift security.json $((30 * 86400)) ok_at checked_at
	state_is unknown
	has "it names the clock" "clock" "$(sec reason)"
	heals
	py shift security.json -$((30 * 86400)) ok_at checked_at
	state_is unknown
	heals
	same
}

# fill MOUNTPOINT, free MOUNTPOINT: a disk of disk()'s, full and not.
fill() {
	fallocate -l "$(df -B1 --output=avail "$1" | tail -n 1)" "$1/e2e-fill" 2>/dev/null
	dd if=/dev/zero of="$1/e2e-fill2" bs=4k 2>/dev/null
	is "what is free on $1" 0 "$(df --output=avail "$1" | tail -n 1 | tr -d ' ')"
}
free() { rm -f "${1:?}/e2e-fill" "${1:?}/e2e-fill2"; }

full_disk() {
	say "A problem, then no network, for more than 3 days"
	real v0.21.1
	also v0.21.1
	checked none
	everywhere affected v0.21.1
	restart
	within 60 "the alert" alerted security.affected SG-2026-903 1
	systemctl stop sg-e2e-gh
	checked unreachable
	py shift security.json -$((4 * 86400)) ok_at
	state_is affected
	has "it says that the check fails" "No check has succeeded for 3 days" "$(sec reason)"
	say "The list is lost too"
	mv $UPD/security.json $W/security.kept
	state_is unknown
	has "it counts on the problem all the same" SG-2026-903 "$(sec reason)"
	restart
	sleep 30
	is "no message calls it fixed" 0 "$(alerts security.fixed SG-2026-903)"
	cp $W/security.kept $UPD/security.json
	systemctl start sg-e2e-gh
	sleep 2

	say "A full disk under the check"
	checked none
	before=$(ok_at)
	fill $UPD
	is "the check" failed "$(check_now)"
	is "the last check in order stays" "$before" "$(ok_at)"
	state_is affected
	out=$(cli upgrade --to v0.21.1 --yes 2>&1)
	has "the upgrade names a full disk" "full disk" "$out"
	is "it still runs" v0.21.0 "$(running)"
	free $UPD
	is "nothing is left over" "" "$(ls -A $UPD | grep -v 'json$\|lock\|lost+found')"
	checked none
	say "A full disk under the backup of an upgrade"
	fill /root/sheerglass-backups
	out=$(cli upgrade --to v0.21.1 --yes 2>&1)
	has "the upgrade names the full disk" "no space left on device" "$out"
	hasnt "and blames no other upgrade" "another upgrade" "$out"
	free /root/sheerglass-backups
	is "it still runs" v0.21.0 "$(running)"
	is "the agent too" v0.21.0 "$(sheerglass-agent version)"
	say "A full disk under the server's database"
	fill /var/lib/sheerglassd
	state_is affected
	restart
	state_is affected
	free /var/lib/sheerglassd
	within 120 "the server answers" running
	is "it still runs" v0.21.0 "$(running)"
	is "the database is whole" ok "$(sql 'PRAGMA integrity_check')"
	state_is affected
	same
}

interrupted() {
	say "Stopped in between"
	before=$(md5sum <$UPD/security.json)
	mode hang
	systemctl start --no-block sheerglass-update-check.service
	sleep 4
	systemctl kill -s KILL sheerglass-update-check.service
	sleep 1
	is "a check that was killed changed nothing" "$before" "$(md5sum <$UPD/security.json)"
	mode ok
	checked none
	systemctl kill -s KILL sheerglassd
	within 60 "a server that was killed is back" running
	sleep 30
	is "and repeats no alert" 1 "$(alerts security.affected SG-2026-903)"
	mode slow
	cli upgrade --to v0.21.1 --yes --no-wait 2>&1 | tail -n 1
	within 30 "an upgrade downloads" downloading
	sleep 5
	systemctl kill -s KILL sheerglass-update.service
	is "killed, it leaves" fetching "$(status_of state)"
	is "it still runs" v0.21.0 "$(running)"
	mode ok
	out=$(cli upgrade --to v0.21.1 --yes 2>&1)
	has "asked again at once, it is refused" "already running" "$out"
	is "that changes nothing" v0.21.0 "$(running)"
	clock_was_ahead
	settled v0.21.1 SG-2026-903
}

# clock_was_ahead: the upgrade that was just cut off began while the clock was
# 30 days ahead. It must not keep the patch out until then.
clock_was_ahead() {
	say "The clock was 30 days ahead when that upgrade was cut off (its stored time moved)"
	cp $UPD/status.json $W/status.cut
	cut_ahead() { cp $W/status.cut $UPD/status.json; py shift status.json $((30 * 86400)) at; }
	cut_off() {
		is "$1, the server calls it" failed "$(get /v1/update "d['last']['state']")"
		has "$1, it says why" "interrupted" "$(get /v1/update "d['last']['message']")"
		page=$(py page /settings/updates)
		has "$1, the page offers the patch" "Upgrade to v0.21.1" "$page"
		hasnt "$1, the page shows no download" "Downloading" "$page"
	}
	cut_ahead
	cut_off "At once"
	restart
	cut_off "After a restart of the server"
	is "the file is still as it was" fetching "$(status_of state)"
	checked none
	is "the check marks it" failed "$(status_of state)"
	has "and says why" "interrupted" "$(status_of message)"

	say "While another process holds the upgrade lock, it counts as running"
	cut_ahead
	flock /run/sheerglass-upgrade.lock sleep 60 &
	sleep 2
	is "the server calls it" fetching "$(get /v1/update "d['last']['state']")"
	has "a second upgrade is refused" "already running" "$(cli upgrade --to v0.21.1 --yes --no-wait 2>&1)"
	checked none
	is "the check leaves it" fetching "$(status_of state)"
	wait $!
	is "the lock is free: the server calls it" failed "$(get /v1/update "d['last']['state']")"

	# v0.21.9 was never published, so this can't put the patch in.
	say "It is asked for with the database's disk full"
	fill /var/lib/sheerglassd
	out=$(cli upgrade --to v0.21.9 --yes 2>&1)
	free /var/lib/sheerglassd
	echo "      ($(echo "$out" | tail -n 1))"
	hasnt "it is not called running" "already running" "$out"
	# Whether it is stored depends on the room left inside the database's files.
	hasnt "no bare internal error" "internal error" "$out"
	is "it still runs" v0.21.0 "$(running)"
	is "the database is whole" ok "$(sql 'PRAGMA integrity_check')"

	say "The patch installs itself, as promised"
	cut_ahead
	cli settings set updates.auto_patch=true >/dev/null
	is "the promise" True "$(fixof SG-2026-903 automatic)"
	restart
	within 400 "the patch installs itself" runs v0.21.1
	within 120 "the upgrade ends" finished
	cli settings set updates.auto_patch=false >/dev/null
}

# doc_commands: the commands under "When `older` stays" in docs/install.md,
# word for word. With an argument, only the statement with the alert's id.
doc_commands() {
	sed -n '/^\*\*When `older` stays/,/^What the server makes of it/p' "$IN/install.md" |
		awk '/^ *```sh/ { on = 1; next } /^ *```/ { on = 0 } on' | sed 's/^  //' |
		if [ $# = 0 ]; then cat; else grep -B 1 'security.affected///SG-2026-999'; fi
}
wrong_list() { # SERIAL: a release whose list has it, seen and then deleted
	notice "$1" "$P1" "$P2B" "$P3" "$WRONG" >$W/lists/high
	stub v0.21.2 $W/lists/high
	also v0.21.2
	checked none
	state_is affected
	restart
	within 60 "the alert for SG-2026-999" alerted security.affected SG-2026-999 "$2"
	withdraw v0.21.2
	checked older
}

older_stays() {
	say "\"When older stays\": a list with far too high a serial, and a problem that is none"
	wrong_list 9000000000000000000 1
	say "Its commands, word for word"
	doc_commands >$W/doc.sh
	cat $W/doc.sh
	sh -e $W/doc.sh
	is "they end" 0 $?
	within 60 "the server is back" running
	is "the check's problem" none "$(problem)"
	everywhere not_affected
	restart
	sleep 5
	is "the number is now the list's" "$(serial_of $W/lists/l5)" "$(sql "SELECT data FROM notify_state WHERE key='seen/security-serial'")"
	state_is not_affected
	is "the database is whole" ok "$(sql 'PRAGMA integrity_check')"
	is "the database's owner and mode" "sheerglass 600" "$(stat -c '%U %a' $DB)"

	say "The other way out: a list with a higher serial still"
	wrong_list 5000 2
	notice 5001 "$P1" "$P2B" "$P3" >$W/lists/higher
	stub v0.21.3 $W/lists/higher
	also v0.21.3
	checked none
	state_is unknown
	has "the alert for SG-2026-999 is still open" SG-2026-999 "$(sec reason)"
	doc_commands alert >$W/doc-alert.sh
	cat $W/doc-alert.sh
	sh -e $W/doc-alert.sh
	is "it ends, with the server running" 0 $?
	everywhere not_affected

	say "The running release was deleted"
	withdraw v0.21.1
	checked older
	everywhere unknown
	also v0.21.1
	checked none
	same
}

before_reboot() {
	say "The machine restarts while an upgrade downloads"
	head -c 30000000 /dev/urandom >$W/gh/rel/v0.21.3/sheerglassd-linux-amd64
	signed $W/keys v0.21.3 "$(cat "$IN/rel/$LAST.schema")"
	systemctl start sheerglass-update-check.timer
	mode slow
	cli upgrade --to v0.21.3 --yes --no-wait 2>&1 | tail -n 1
	within 30 "it downloads" downloading
	sec state >$W/state.before
	: >$W/reboot
}

after_reboot() {
	say "After the restart"
	within 120 "the server answers" running
	within 120 "the app answers" curl -fsS -m 3 -H 'Host: web.example.net' http://127.0.0.1:18080/
	is "it runs" v0.21.1 "$(running)"
	if [ "$(containers | cut -d' ' -f1,2)" = "$(cut -d' ' -f1,2 $W/containers)" ]; then ok "every container kept its id (they started anew, with the machine)"; else bad "containers changed"; fi
	is "the state" "$(cat $W/state.before)" "$(sec state)"
	mode ok
	checked none
	is "the upgrade that was cut off" failed "$(status_of state)"
	echo "      (it says: $(status_of message))"
	has "it can be asked for again" "asked the box" "$(cli upgrade --to v0.21.3 --yes --no-wait 2>&1)"
	within 60 "that release has no working binary, and the upgrade fails" broken
	echo "      (it says: $(status_of message))"
	is "nothing changed" v0.21.1 "$(running)"
	is "the check timer runs" active "$(systemctl is-active sheerglass-update-check.timer)"
	is "the request unit runs" active "$(systemctl is-active sheerglass-update.path)"
}

quiet_about_secrets() {
	say "Secrets"
	leaks=0
	{ journalctl --no-pager -o cat; cat $UPD/*.json $W/gh/log; } >$W/outputs 2>/dev/null
	for f in token totp keys/root.key keys/signing.key; do
		grep -qF "$(head -c 40 $W/$f)" $W/outputs && leaks=$((leaks + 1))
	done
	is "how many of the trial's are in the journal or the state files" 0 $leaks
}

summary() {
	echo
	if [ -s $W/failed ]; then
		echo "e2e: $(wc -l <$W/results) ok, $(wc -l <$W/failed) failed:"
		sed 's/^/  /' $W/failed
		return 1
	fi
	echo "e2e: $(wc -l <$W/results) ok, none failed"
}

# ----

usage() { sed -n 's/^#   \(sh .*\)/\1/p' "$0" >&2; exit 2; }
IN=${2:-}
case ${1:-} in
build) [ $# = 2 ] || usage; build "$2" ;;
docker) [ $# = 3 ] || usage; in_docker "$2" "$3" ;;
clean) clean ;;
run)
	[ $# = 3 ] || usage
	case $3 in v0.17.4 | v0.18.0 | new) ;; *) usage ;; esac
	start
	case $3 in
	v0.17.4)
		install_box v0.17.4
		install_app
		from_old v0.17.4
		life_off
		;;
	v0.18.0)
		install_box v0.18.0
		install_app
		from_old v0.18.0
		life_on
		migration
		migration_by_itself
		wrong_key
		bad_days
		full_disk
		interrupted
		older_stays
		before_reboot
		;;
	new)
		install_box v0.19.0
		install_app
		new_server
		;;
	esac
	quiet_about_secrets
	summary
	;;
after-reboot)
	[ -e $W/reboot ] || die "no trial waits for a restart here"
	rm /opt/sg-e2e/reboot
	after_reboot
	summary
	;;
*) usage ;;
esac
