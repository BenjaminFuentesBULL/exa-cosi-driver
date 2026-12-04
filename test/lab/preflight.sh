#!/usr/bin/env bash
# Read-only checks to run before `make lab`: network reachability, anonymous
# refusal, SigV4 region and keys, management API. Creates nothing, never prints
# a secret (keys reach curl on stdin, not on the command line).
#
#   test/lab/preflight.sh          # reads test/lab/lab.env (or $LAB_ENV_FILE)
set -u
here=$(cd "$(dirname "$0")" && pwd)
envfile=${LAB_ENV_FILE:-$here/lab.env}
if [ -f "$envfile" ]; then set -a; . "$envfile"; set +a; fi

: "${LAB_S3_ENDPOINT:?set LAB_S3_ENDPOINT (test/lab/lab.env)}"
: "${LAB_MGMT_ENDPOINT:?set LAB_MGMT_ENDPOINT}"
: "${LAB_REGION:?set LAB_REGION (the region of the S3DS deploy.conf)}"

fails=0
ok()   { printf '  OK    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }
info() { printf '  ..    %s\n' "$*"; }

tls=()
[ -n "${LAB_CA_FILE:-}" ] && tls+=(--cacert "$LAB_CA_FILE")
[ "${LAB_INSECURE_SKIP_VERIFY:-false}" = true ] && tls+=(-k)

# host and port of a URL (default port from the scheme).
hostport() {
	local u=${1#*://} scheme=${1%%://*}
	u=${u%%/*}
	case $u in
	*:*) echo "${u%:*} ${u##*:}" ;;
	*) [ "$scheme" = https ] && echo "$u 443" || echo "$u 80" ;;
	esac
}

# curl with optional credentials fed through a config on stdin.
# usage: req <ak|-> <sk|-> <sigv4|basic|none> <url>  -> prints "status body-file"
req() {
	local ak=$1 sk=$2 mode=$3 url=$4 out
	out=$(mktemp)
	local args=(-sS -m 10 -o "$out" -w '%{http_code}' "${tls[@]}")
	[ "$mode" = sigv4 ] && args+=(--aws-sigv4 "aws:amz:${LAB_REGION}:s3")
	local st
	if [ "$mode" = none ]; then
		st=$(curl "${args[@]}" "$url" 2>/dev/null)
	else
		st=$(printf 'user = "%s:%s"\n' "$ak" "$sk" | curl -K - "${args[@]}" "$url" 2>/dev/null)
	fi
	echo "${st:-000} $out"
}

s3code() { grep -o '<Code>[^<]*</Code>' "$1" | head -1 | sed 's/<[^>]*>//g'; }

echo "== network"
for ep in "$LAB_S3_ENDPOINT" "$LAB_MGMT_ENDPOINT"; do
	read -r h p < <(hostport "$ep")
	if err=$(timeout 5 bash -c "</dev/tcp/$h/$p" 2>&1); then
		ok "$h:$p reachable"
	elif grep -q 'Connection refused' <<<"$err"; then
		bad "$h:$p connection refused: the host is up but nothing listens on that port (S3DS not started, or another port)"
	elif ping -c1 -W1 "$h" >/dev/null 2>&1; then
		bad "$h:$p refused although the host answers ping ($(echo "$err" | tail -1 | sed 's/.*: //')): a firewall rejects it (open the port, e.g. firewall-cmd --add-port=$p/tcp)"
	else
		bad "$h:$p unreachable and no ping answer"
	fi
done
case $LAB_S3_ENDPOINT in http://*) info "S3 endpoint is plain HTTP (reported as finding T02)" ;; esac
case $LAB_MGMT_ENDPOINT in http://*) info "management endpoint is plain HTTP: root keys travel in clear (finding T02)" ;; esac

echo "== anonymous access"
read -r st f < <(req - - none "$LAB_S3_ENDPOINT/")
case $st in
403) ok "S3 ListBuckets refused ($(s3code "$f"))" ;;
000) bad "S3 endpoint does not answer HTTP(S) (TLS settings? wrong scheme?)" ;;
*) bad "anonymous S3 ListBuckets returned $st, want 403" ;;
esac
rm -f "$f"
read -r st f < <(req - - none "$LAB_MGMT_ENDPOINT/mgmt/accesskeys")
case $st in
401 | 403) ok "management API refuses unauthenticated calls ($st)" ;;
000) bad "management endpoint does not answer (HTTPS-only on 8088? set LAB_CA_FILE or LAB_INSECURE_SKIP_VERIFY)" ;;
*) bad "unauthenticated GET /mgmt/accesskeys returned $st, want 401" ;;
esac
rm -f "$f"

for t in A B; do
	akv=LAB_${t}_ACCESS_KEY skv=LAB_${t}_SECRET_KEY
	ak=${!akv:-} sk=${!skv:-}
	echo "== tenant $t"
	if [ -z "$ak" ] || [ -z "$sk" ]; then
		info "no keys yet ($akv / $skv)"
		continue
	fi
	read -r st f < <(req "$ak" "$sk" sigv4 "$LAB_S3_ENDPOINT/")
	case $st in
	200) ok "signed ListBuckets accepted (region $LAB_REGION, path style): $(grep -o '<Name>' "$f" | wc -l) bucket(s)" ;;
	*)
		c=$(s3code "$f")
		case $c in
		AuthorizationHeaderMalformed) bad "S3 refused the region '$LAB_REGION': use the region of deploy.conf" ;;
		SignatureDoesNotMatch) bad "SignatureDoesNotMatch: wrong secret key or wrong region" ;;
		InvalidAccessKeyId) bad "unknown access key" ;;
		*) bad "signed ListBuckets returned $st ${c:-}" ;;
		esac
		;;
	esac
	rm -f "$f"
	read -r st f < <(req "$ak" "$sk" basic "$LAB_MGMT_ENDPOINT/mgmt/accesskeys")
	if [ "$st" = 200 ]; then
		# The body holds sub-user secret keys: only count entries, never print it.
		n=$(python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(len(d) if isinstance(d,list) else len(d.get("accesskeys",d.get("items",[])) or []) if isinstance(d,dict) else "?")' "$f" 2>/dev/null || echo "?")
		ok "management API accepts the root keys ($n user(s) visible)"
	else
		bad "GET /mgmt/accesskeys with tenant $t root keys returned $st (sub-user keys instead of root keys?)"
	fi
	rm -f "$f"
done
if [ -n "${LAB_A_ACCESS_KEY:-}" ] && [ "${LAB_A_ACCESS_KEY:-}" = "${LAB_B_ACCESS_KEY:-}" ]; then
	bad "tenant A and tenant B use the same access key: two different root users are needed"
fi

echo
if [ "$fails" -gt 0 ]; then
	echo "preflight: $fails problem(s)"
	exit 1
fi
echo "preflight: ready for make lab"
