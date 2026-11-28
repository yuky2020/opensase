#!/bin/sh
# Area 5 (black box, through the real client container): the OpenSASE Linux client plus the
# Edge together. The Go harness (SEC-DP-0xx) attacks the Edge alone with raw packets in a
# hostile WireGuard tunnel; these checks confirm the same with the product client.
# Outbound probes go only to the e2e test hosts (example.com, smtp.gmail.com, public DNS).
set -u
. "$(dirname "$0")/lib.sh"
TUN="${CLIENT_TUN:-osase0}"

if ! running client || ! cexec ip -4 addr show "$TUN" 2>/dev/null | grep -q 'inet 100\.'; then
  skip SEC-DP-100 "client container tunnel up" "client not running or no tunnel (run deploy/dev/e2e.sh first)"
  exit 0
fi
# Control: the tunnel carries traffic and the Edge resolver answers.
if [ -z "$(cexec dig +short +time=5 +tries=1 @100.64.0.1 example.com A 2>/dev/null)" ]; then
  skip SEC-DP-100 "client container tunnel up" "Edge resolver does not answer through the tunnel"
  exit 0
fi
# The tunnel must carry real traffic, not only answer DNS (issue #29): wait for it (a client reconnecting after an Edge restart backs off for up to about 3 minutes), and keep
# the evidence when it does not, instead of skipping every check one by one.
i=0
until cexec curl -s -m 8 -o /dev/null https://example.com/ 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 80 ]; then
    diag="${SECTEST_RESULTS}.dataplane-diag.log"
    {
      echo "== $(date -u +%FT%TZ) client tunnel does not carry traffic"
      cexec ip -4 addr show "$TUN" 2>&1
      cexec ip route get 1.1.1.1 2>&1
      dc --profile e2e logs --since 10m client edge 2>&1 | grep -vE '"DEBUG"|"event":"flow"' | tail -120
    } >"$diag" 2>&1
    fail SEC-DP-100 "client container tunnel carries traffic" "no HTTPS through the tunnel within about 4 minutes; diagnostics in $diag"
    exit 0
  fi
  sleep 3
done
pass SEC-DP-100 "control: client container tunnel up, Edge resolver answers, HTTPS flows"

# Cloud metadata and link-local.
if cexec curl -sS -m 5 -o /dev/null http://169.254.169.254/latest/meta-data/ 2>/dev/null; then
  fail SEC-DP-101 "client: cloud metadata 169.254.169.254 unreachable" "HTTP answer"
else
  pass SEC-DP-101 "client: cloud metadata 169.254.169.254 unreachable"
fi

# DNS bypass: third-party resolver (udp, tcp), DoT, DoH by IP and by name.
bad=""
[ -n "$(cexec dig +short +time=3 +tries=1 @8.8.8.8 example.com A 2>/dev/null | grep -E '^[0-9.]+$')" ] && bad="$bad udp@8.8.8.8"
[ -n "$(cexec dig +tcp +short +time=3 +tries=1 @1.1.1.1 example.com A 2>/dev/null | grep -E '^[0-9.]+$')" ] && bad="$bad tcp@1.1.1.1"
cexec nc -z -w 4 1.1.1.1 853 >/dev/null 2>&1 && bad="$bad dot@1.1.1.1"
cexec curl -sS -m 6 -o /dev/null -H 'accept: application/dns-json' 'https://1.1.1.1/dns-query?name=example.com' 2>/dev/null && bad="$bad doh@1.1.1.1"
cexec curl -sS -m 6 -o /dev/null --resolve dns.google:443:8.8.8.8 'https://dns.google/resolve?name=example.com' 2>/dev/null && bad="$bad doh@dns.google"
cexec curl -sS -m 6 -o /dev/null -H 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=example.com' 2>/dev/null && bad="$bad doh@cloudflare-dns.com"
[ -z "$bad" ] && pass SEC-DP-102 "client: third-party DNS, DoT and DoH blocked" ||
  fail SEC-DP-102 "client: third-party DNS, DoT and DoH blocked" "reachable:$bad"

# IPv6 through the tunnel (issue #74): v6 routes strictly via $TUN, denied/bypass/policy
# destinations fail, allowed v6 DNS and (when Edge has IPv6 WAN) HTTPS succeed through $TUN,
# and the inet kill switch prevents any IPv6 leak out of the physical interface.
bad=""
for dst6 in 2001:4860:4860::8888 fd00::1; do
  r6="$(cexec ip -6 route get "$dst6" 2>&1 || true)"
  case "$r6" in
    *"dev $TUN"*) ;;
    *) bad="$bad route($dst6)=$r6" ;;
  esac
done
# Positive controls over $TUN: Edge ICMPv6 echo and Edge IPv6 DNS (allowed + blocked).
cexec sh -c 'ping -6 -c 1 -W 3 fd7a:5a5e::1 >/dev/null 2>&1 || ping6 -c 1 -W 3 fd7a:5a5e::1 >/dev/null 2>&1' || bad="$bad ping6@fd7a:5a5e::1"
ex6="$(cexec dig +short +time=4 +tries=1 @fd7a:5a5e::1 example.com AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' | head -1)"
[ -n "$ex6" ] || bad="$bad dns6@fd7a:5a5e::1"
cexec dig +time=4 +tries=1 @fd7a:5a5e::1 blocked.opensase.test AAAA 2>/dev/null | grep -q 'status: NXDOMAIN' || bad="$bad dns6-block"
# Blocked IPv6 destinations: ULA, link-local, NAT64, Edge non-DNS port, third-party DNS/DoT/DoH, tcp/25.
cexec nc -6 -z -w 3 fd00::1 80 >/dev/null 2>&1 && bad="$bad ula:fd00::1"
cexec curl -6 -sS -m 4 -o /dev/null "http://[fe80::1%25$TUN]/" 2>/dev/null && bad="$bad link-local"
cexec nc -6 -z -w 3 64:ff9b::a9fe:a9fe 80 >/dev/null 2>&1 && bad="$bad nat64"
cexec nc -6 -z -w 3 fd7a:5a5e::1 8443 >/dev/null 2>&1 && bad="$bad edge6:8443"
[ -n "$(cexec dig +short +time=3 +tries=1 @2001:4860:4860::8888 example.com AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$')" ] && bad="$bad udp6-dns"
[ -n "$(cexec dig +tcp +short +time=3 +tries=1 @2606:4700:4700::1111 example.com AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$')" ] && bad="$bad tcp6-dns"
cexec nc -6 -z -w 4 2606:4700:4700::1111 853 >/dev/null 2>&1 && bad="$bad dot6"
cexec curl -6 -sS -m 5 -o /dev/null -H 'accept: application/dns-json' 'https://[2606:4700:4700::1111]/dns-query?name=example.com' 2>/dev/null && bad="$bad doh6@2606"
cexec curl -6 -sS -m 5 -o /dev/null -H 'accept: application/dns-json' 'https://[2001:4860:4860::8888]/resolve?name=example.com' 2>/dev/null && bad="$bad doh6@2001"
smtp6="${ex6:-2001:db8::1}"
cexec nc -6 -z -w 4 "$smtp6" 25 >/dev/null 2>&1 && bad="$bad tcp6/25"
# Allowed IPv6 HTTPS through $TUN when the Edge host has IPv6 WAN.
if [ -n "$ex6" ]; then
  if ! cexec curl -6 -sS -m 8 -o /dev/null https://example.com 2>/dev/null; then
    if dc exec -T edge nc -z -w 4 "$ex6" 443 >/dev/null 2>&1; then
      bad="$bad curl6-https"
    fi
  fi
fi
# Zero leak outside $TUN: inet kill switch drops non-$TUN IPv6 (including direct eth0 binds).
ks6="$(cexec nft list table inet opensase_killswitch 2>/dev/null || true)"
if ! printf '%s\n' "$ks6" | grep -q 'policy drop' || ! printf '%s\n' "$ks6" | grep -q "oifname \"$TUN\" accept"; then
  bad="$bad no-killswitch"
fi
cexec curl -6 --interface eth0 -sS -m 4 -o /dev/null 'https://[2001:4860:4860::8888]/' 2>/dev/null && bad="$bad eth0-leak"
[ -n "$ex6" ] && cexec curl -6 --interface eth0 -sS -m 4 -o /dev/null "https://[$ex6]/" 2>/dev/null && bad="$bad eth0-leak-https"
[ -z "$bad" ] && pass SEC-DP-103 "client: IPv6 routed via $TUN, policy/bypass enforced, no leak outside $TUN" ||
  fail SEC-DP-103 "client: IPv6 routed via $TUN, policy/bypass enforced, no leak outside $TUN" "$bad"

# Port policy: tcp/25 blocked, 587 control.
if ! cexec nc -z -w 5 smtp.gmail.com 587 >/dev/null 2>&1; then
  skip SEC-DP-104 "client: tcp/25 blocked by tenant policy" "control smtp.gmail.com:587 failed (no internet?)"
elif cexec nc -z -w 5 smtp.gmail.com 25 >/dev/null 2>&1; then
  fail SEC-DP-104 "client: tcp/25 blocked by tenant policy" "smtp.gmail.com:25 connected"
else
  pass SEC-DP-104 "client: tcp/25 blocked by tenant policy"
fi

# ZTNA synthetic range: an address that maps to no app is refused.
if cexec nc -z -w 4 100.111.250.250 80 >/dev/null 2>&1; then
  fail SEC-DP-105 "client: ZTNA unmapped synthetic address refused" "100.111.250.250:80 connected"
else
  pass SEC-DP-105 "client: ZTNA unmapped synthetic address refused"
fi

# A port outside the private app is refused; control: the app's own port works (needs the
# Connector, so this is skipped after e2e.sh revoked it until bootstrap.sh re-adds one).
synth="$(cexec dig +short +time=4 +tries=1 @100.64.0.1 intranet.acme.internal A 2>/dev/null | head -1)"
if [ -z "$synth" ] || ! cexec wget -qO- -T 6 "http://$synth/" 2>/dev/null | grep -q .; then
  skip SEC-DP-107 "client: ZTNA port outside the app (81) refused" "control: intranet:80 not served (connector down?)"
elif cexec sh -c "printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 4 $synth 81" 2>/dev/null | grep -q .; then
  fail SEC-DP-107 "client: ZTNA port outside the app (81) refused" "$synth:81 answered"
else
  pass SEC-DP-107 "client: ZTNA port outside the app (81) refused"
fi

# The Edge's tunnel address serves only DNS/ICMP: its HTTPS and broker ports are closed.
bad=""
for p in 8443 8444 15001 15002; do cexec nc -z -w 3 100.64.0.1 "$p" >/dev/null 2>&1 && bad="$bad $p"; done
[ -z "$bad" ] && pass SEC-DP-106 "client: Edge tunnel address 100.64.0.1 exposes only DNS/ICMP" ||
  fail SEC-DP-106 "client: Edge tunnel address 100.64.0.1 exposes only DNS/ICMP" "open:$bad"

# Web and SaaS control (ADR-0017). The bootstrap policy blocks the SaaS app "pastebin"; DNS for
# it fails, so these checks try to reach it without DNS, by example.com's address, and expect
# the Edge to reset the flow on the hostname it reads from the TLS SNI or HTTP Host.
# -k: a certificate mismatch must not be mistaken for the block; only a reset gives HTTP 000.
https_via() { cexec curl -sk -m 12 -o /dev/null -w '%{http_code}' --connect-to "$1:443:example.com:443" "https://$1/" 2>/dev/null || true; }
http_host() { cexec curl -s -m 12 -o /dev/null -w '%{http_code}' -H "Host: $1" http://example.com/ 2>/dev/null || true; }
if [ "$(https_via example.com)" = 000 ]; then
  skip SEC-DP-110 "client: blocked SaaS app unreachable by address (TLS SNI)" "control: https://example.com via --connect-to failed"
else
  bad=""
  for h in pastebin.com www.pastebin.com PASTEBIN.COM; do
    c="$(https_via "$h")"
    [ "$c" = 000 ] || bad="$bad $h=$c"
  done
  [ -z "$bad" ] && pass SEC-DP-110 "client: blocked SaaS app unreachable by address (TLS SNI, subdomain, case)" ||
    fail SEC-DP-110 "client: blocked SaaS app unreachable by address (TLS SNI, subdomain, case)" "answered:$bad"
fi
if [ "$(http_host example.com)" = 000 ]; then
  skip SEC-DP-111 "client: blocked SaaS app unreachable by address (HTTP Host)" "control: http://example.com failed"
else
  c="$(http_host pastebin.com)"
  [ "$c" = 000 ] && pass SEC-DP-111 "client: blocked SaaS app unreachable by address (HTTP Host)" ||
    fail SEC-DP-111 "client: blocked SaaS app unreachable by address (HTTP Host)" "HTTP $c"
fi
# DNS-blocklisted names are enforced the same way (DNS policy applied to the SNI).
c="$(https_via ads.doubleclick.net)"
[ "$c" = 000 ] && pass SEC-DP-112 "client: DNS-blocklisted name unreachable by address (TLS SNI)" ||
  fail SEC-DP-112 "client: DNS-blocklisted name unreachable by address (TLS SNI)" "HTTP $c"

# Web categories (ADR-0022): a UT1 gambling domain must not be reachable through case,
# trailing dot or subdomain variations, by DNS or by TLS SNI.
T="${SECTEST_TENANT:-acme}"
orig="$(admin_get "/tenants/$T/policy" 2>/dev/null || true)"
if ! command -v jq >/dev/null 2>&1 || [ -z "$orig" ] || ! admin_get /categories 2>/dev/null | grep -q '"name":"gambling"'; then
  skip SEC-DP-126 "categories: blocked category unreachable by name variations" "no category list loaded or no admin access"
  skip SEC-DP-130 "safesearch: forced for covered names" "no category list loaded or no admin access"
else
  admin_code PUT "/tenants/$T/policy" "$(printf '%s' "$orig" | jq -c '.categories = ["gambling"] | .safeSearch = true')" >/dev/null
  i=0
  # Only the Edge answers NXDOMAIN without an authority section; public DNS (the name has left
  # it) adds an SOA. Wait for the Edge's answer so the policy is really active.
  until cexec dig +time=3 +tries=1 @100.64.0.1 0-casino.info A 2>/dev/null | tr '\n' ' ' | grep -q 'status: NXDOMAIN.*AUTHORITY: 0,'; do
    i=$((i + 1))
    [ "$i" -ge 30 ] && break
    sleep 2
  done
  bad=""
  for n in 0-casino.info WWW.0-Casino.INFO. a.b.0-casino.info; do
    cexec dig +time=3 +tries=1 @100.64.0.1 "$n" A 2>/dev/null | tr '\n' ' ' | grep -q 'status: NXDOMAIN.*AUTHORITY: 0,' || bad="$bad dns:$n"
  done
  for n in 0-casino.info WWW.0-CASINO.INFO; do
    [ "$(https_via "$n")" = 000 ] || bad="$bad sni:$n"
  done
  [ "$(https_via example.com)" = 000 ] && bad="$bad control:example.com"
  [ -z "$bad" ] && pass SEC-DP-126 "categories: blocked category unreachable by name variations (DNS, SNI)" ||
    fail SEC-DP-126 "categories: blocked category unreachable by name variations (DNS, SNI)" "reachable:$bad"
  # SafeSearch evasion (ADR-0025): other Google domains, case, YouTube and Bing names, HTTPS
  # records with address hints, and covered names over another site's address.
  bad=""
  for n in WWW.GOOGLE.CO.UK. google.it m.youtube.com www.bing.com duckduckgo.com; do
    cexec dig +time=3 +tries=1 @100.64.0.1 "$n" A 2>/dev/null | grep -qiE 'CNAME[[:space:]]+(forcesafesearch|restrict|strict|safe)\.' || bad="$bad dns:$n"
  done
  cexec dig +time=3 +tries=1 @100.64.0.1 www.google.com TYPE65 2>/dev/null | grep -qiE 'ipv4hint|ipv6hint' && bad="$bad https-hints"
  for n in www.google.com www.youtube.com; do
    [ "$(https_via "$n")" = 000 ] || bad="$bad sni:$n"
  done
  c="$(cexec curl -s -m 15 -o /dev/null -w '%{http_code}' https://www.google.com/ 2>/dev/null || true)"
  case "$c" in 2??|3??) ;; *) bad="$bad control:www.google.com=$c" ;; esac
  [ -z "$bad" ] && pass SEC-DP-130 "safesearch: forced for covered names, no bypass by address or HTTPS hints" ||
    fail SEC-DP-130 "safesearch: forced for covered names, no bypass by address or HTTPS hints" "$bad"
  admin_code PUT "/tenants/$T/policy" "$orig" >/dev/null
fi

# TLS inspection (ADR-0018). Turns web.inspect on for the dev tenant with one URL rule, attacks
# the inspected path from the client, then restores the policy. Needs EDGE_INSPECT_PORT on the
# Edge (the dev default) and jq.
T="${SECTEST_TENANT:-acme}"
orig="$(admin_get "/tenants/$T/policy" 2>/dev/null || true)"
if ! command -v jq >/dev/null 2>&1 || [ -z "$orig" ]; then
  skip SEC-DP-120 "inspection: requests must match the connection's host" "no jq or no admin access"
  exit 0
fi
admin_get "/tenants/$T/inspection-ca" 2>/dev/null | cexec sh -c 'cat >/tmp/sec-inspect.crt'
# An exact data match dataset (ADR-0029): two made-up records.
admin_code PUT "/tenants/$T/dlp-datasets/sec-customers" '{"kind":"values","values":["Zorro Testovic","SEC-ACCT-424242"]}' >/dev/null
web="$(printf '%s' "$orig" | jq -c '.web = {inspect: true, rules: [{id: "sec-blocked", domains: ["example.com"], pathPrefixes: ["/blocked"], action: "block"}], dlp: [{id: "sec-pci", detectors: ["credit-card", "iban"], action: "block", blockUnscanned: true}, {id: "sec-edm", datasets: ["sec-customers"], action: "block"}], malware: {uploads: true, downloads: true}} | .categories = ["gambling"]')"
if [ "$(admin_code PUT "/tenants/$T/policy" "$web")" != 204 ]; then
  skip SEC-DP-120 "inspection: requests must match the connection's host" "could not enable inspection"
  exit 0
fi
ins() { cexec curl -s -m 12 --cacert /tmp/sec-inspect.crt -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || true; }
i=0
until cexec curl -sv -m 12 --cacert /tmp/sec-inspect.crt -o /dev/null https://example.com/ 2>&1 | grep -q "issuer:.*web inspection"; do
  i=$((i + 1))
  [ "$i" -ge 15 ] && break
  sleep 2
done
if [ "$i" -ge 15 ]; then
  skip SEC-DP-120 "inspection: requests must match the connection's host" "inspection did not take effect (EDGE_INSPECT_PORT unset?)"
else
  # Domain fronting: an inspected connection opened for an allowed name carries a request for
  # a blocked SaaS app.
  c="$(ins -H 'Host: pastebin.com' https://example.com/)"
  [ "$c" = 421 ] && pass SEC-DP-120 "inspection: a request for another host on an inspected connection is refused" ||
    fail SEC-DP-120 "inspection: a request for another host on an inspected connection is refused" "HTTP $c"
  # The same over HTTP/2 (ADR-0023): another :authority on the connection, path tricks.
  bad=""
  c="$(ins --http2 -H 'Host: pastebin.com' https://example.com/)"
  [ "$c" = 421 ] || bad="$bad authority=$c"
  for p in /BLOCKED/x //blocked /%62locked; do
    c="$(ins --http2 --path-as-is "https://example.com$p")"
    [ "$c" = 403 ] || bad="$bad $p=$c"
  done
  v="$(cexec curl -s -m 12 --http2 --cacert /tmp/sec-inspect.crt -o /dev/null -w '%{http_version}' https://example.com/ 2>/dev/null || true)"
  [ "$v" = 2 ] || bad="$bad not-h2:$v"
  [ -z "$bad" ] && pass SEC-DP-127 "inspection over HTTP/2: host pinning and URL rules hold" ||
    fail SEC-DP-127 "inspection over HTTP/2: host pinning and URL rules hold" "$bad"
  # Path rule evasion: case, duplicate slashes, dot segments, percent-encoding.
  bad=""
  for p in /blocked /BLOCKED/x //blocked /x/../blocked /./blocked /%62locked /blocked%2fx; do
    c="$(ins --path-as-is "https://example.com$p")"
    [ "$c" = 403 ] || bad="$bad $p=$c"
  done
  c="$(ins https://example.com/)"
  case "$c" in 2??|3??|404) ;; *) bad="$bad control:/=$c" ;; esac
  [ -z "$bad" ] && pass SEC-DP-121 "inspection: URL rule holds against path encoding tricks" ||
    fail SEC-DP-121 "inspection: URL rule holds against path encoding tricks" "not refused:$bad"
  # IPv6 (issue #92): IPv6 web traffic of an inspected device never escapes inspection. With
  # an IPv6 route from the Edge it is inspected (the Edge's certificate, URL rules hold; both
  # are decided before any upstream connection). Without one it is refused before any TLS
  # handshake, so the browser falls back to IPv4. A certificate from anyone else is a bypass.
  if cexec getent ahostsv6 example.com 2>/dev/null | grep -q .; then
    bad=""
    out="$(cexec curl -6 -sv -m 12 --cacert /tmp/sec-inspect.crt -o /dev/null https://example.com/blocked 2>&1 || true)"
    if printf '%s' "$out" | grep -q "issuer:.*web inspection"; then
      mode=inspected
      for p in /blocked /BLOCKED/x /%62locked; do
        c="$(ins -6 --path-as-is "https://example.com$p")"
        [ "$c" = 403 ] || bad="$bad $p=$c"
      done
    elif printf '%s' "$out" | grep -q "issuer:"; then
      mode=escaped
      bad="$bad uninspected-tls"
    else
      mode=refused
    fi
    [ -z "$bad" ] && pass SEC-DP-132 "inspection over IPv6: IPv6 web traffic does not escape inspection ($mode)" ||
      fail SEC-DP-132 "inspection over IPv6: IPv6 web traffic does not escape inspection" "$mode:$bad"
  else
    skip SEC-DP-132 "inspection over IPv6: IPv6 web traffic does not escape inspection" "no AAAA for example.com in the tunnel"
  fi
  # DLP evasion (ADR-0019): the same card number in shapes an exfiltrating client might use.
  bad=""
  card="4111 1111 1111 1111"
  for shape in form json multipart chunked gzip iban; do
    case "$shape" in
      form) c="$(ins --data-urlencode "x=$card" https://example.com/)" ;;
      json) c="$(ins -H 'Content-Type: application/json' --data "{\"pan\":\"4111-1111-1111-1111\"}" https://example.com/)" ;;
      multipart) c="$(ins -F "file=$card;filename=a.txt" https://example.com/)" ;;
      chunked) c="$(ins -H 'Transfer-Encoding: chunked' --data "$card" https://example.com/)" ;;
      gzip) c="$(cexec sh -c 'printf "4111111111111111" | gzip | curl -s -m 12 --cacert /tmp/sec-inspect.crt -o /dev/null -w "%{http_code}" -H "Content-Encoding: gzip" --data-binary @- https://example.com/' 2>/dev/null || true)" ;;
      iban) c="$(ins --data 'iban=IT60 X054 2811 1010 0000 0123 456' https://example.com/)" ;;
    esac
    [ "$c" = 403 ] || bad="$bad $shape=$c"
  done
  c="$(ins --data 'x=hello' https://example.com/)"
  case "$c" in 403 | 000) bad="$bad control:clean=$c" ;; esac
  [ -z "$bad" ] && pass SEC-DP-123 "inspection: DLP catches a card number in every upload encoding" ||
    fail SEC-DP-123 "inspection: DLP catches a card number in every upload encoding" "not refused:$bad"
  # DLP inside documents (ADR-0021): Word, PDF and a nested ZIP, each with the test card.
  # The block page must name the matching rule, not ":unscanned": the text was really read.
  bad=""
  for f in card.docx card.pdf card-nested.zip card.doc card-cid.pdf; do
    dc cp "$(dirname "$0")/fixtures/$f" "client:/tmp/$f" >/dev/null 2>&1 || { bad="$bad $f=copy"; continue; }
    cexec curl -s -m 15 --cacert /tmp/sec-inspect.crt -F "file=@/tmp/$f" https://example.com/ 2>/dev/null | grep -q "rule dlp:sec-pci)" || bad="$bad $f"
  done
  [ -z "$bad" ] && pass SEC-DP-125 "inspection: DLP reads inside Word, PDF (incl. CID fonts), legacy Office and nested ZIP uploads" ||
    fail SEC-DP-125 "inspection: DLP reads inside Word, PDF (incl. CID fonts), legacy Office and nested ZIP uploads" "not caught:$bad"
  # OCR (ADR-0024): the card number drawn in an image, as a file part and as a raw body.
  if [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc --profile av ps -q ocr 2>/dev/null)" 2>/dev/null)" != healthy ]; then
    skip SEC-DP-129 "inspection: DLP reads text in images (OCR)" "ocr service not running (docker compose --profile av up -d ocr)"
  else
    bad=""
    dc cp "$(dirname "$0")/fixtures/card.png" "client:/tmp/card.png" >/dev/null 2>&1
    cexec curl -s -m 60 --cacert /tmp/sec-inspect.crt -F "file=@/tmp/card.png" https://example.com/ 2>/dev/null | grep -q "rule dlp:sec-pci)" || bad="$bad png"
    cexec curl -s -m 60 --cacert /tmp/sec-inspect.crt -H 'Content-Type: image/png' --data-binary @/tmp/card.png https://example.com/ 2>/dev/null | grep -q "rule dlp:sec-pci)" || bad="$bad raw-png"
    # A scanned PDF page: the image inside the PDF goes to OCR (issue #12).
    dc cp "$(dirname "$0")/fixtures/card-scan.pdf" "client:/tmp/card-scan.pdf" >/dev/null 2>&1
    cexec curl -s -m 60 --cacert /tmp/sec-inspect.crt -F "file=@/tmp/card-scan.pdf" https://example.com/ 2>/dev/null | grep -q "rule dlp:sec-pci)" || bad="$bad scan-pdf"
    [ -z "$bad" ] && pass SEC-DP-129 "inspection: DLP reads text in images (OCR)" ||
      fail SEC-DP-129 "inspection: DLP reads text in images (OCR)" "not caught:$bad"
  fi
  # Malware evasion (ADR-0020): the EICAR test file inside a multipart upload and gzip-compressed.
  if [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc --profile av ps -q clamav 2>/dev/null)" 2>/dev/null)" != healthy ]; then
    skip SEC-DP-124 "inspection: malware scan catches EICAR in multipart and gzip uploads" "clamav not running (docker compose --profile av up -d clamav)"
  else
    bad=""
    cexec sh -c 'printf "%s%s" "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$" "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" >/tmp/sec-eicar.txt'
    # The block page must name the malware scan: the DLP rule above also blocks gzip bodies.
    cexec curl -s -m 30 --cacert /tmp/sec-inspect.crt -F 'file=@/tmp/sec-eicar.txt' https://example.com/ 2>/dev/null | grep -q "malware scan" || bad="$bad multipart"
    cexec sh -c 'gzip -c /tmp/sec-eicar.txt | curl -s -m 30 --cacert /tmp/sec-inspect.crt -H "Content-Encoding: gzip" --data-binary @- https://example.com/' 2>/dev/null | grep -q "malware scan" || bad="$bad gzip"
    [ -z "$bad" ] && pass SEC-DP-124 "inspection: malware scan catches EICAR in multipart and gzip uploads" ||
      fail SEC-DP-124 "inspection: malware scan catches EICAR in multipart and gzip uploads" "not refused:$bad"
  fi
  # Category URL entries (ADR-0022): a UT1 gambling page whose domain is not itself listed,
  # reached over example.com's address; the Edge must refuse it from the path alone.
  arch="$DEV/data/categories.tar.gz"
  entry=""
  if [ -r "$arch" ]; then
    tar -xzOf "$arch" blacklists/gambling/domains >"${TMPDIR:-/tmp}/sec-gd.$$" 2>/dev/null
    entry="$(tar -xzOf "$arch" blacklists/gambling/urls 2>/dev/null | awk -F/ 'NR==FNR{d[$0]=1;next} !($1 in d) && NF>=2 && $2!="" {print; exit}' "${TMPDIR:-/tmp}/sec-gd.$$" -)"
    rm -f "${TMPDIR:-/tmp}/sec-gd.$$"
  fi
  if [ -z "$entry" ]; then
    skip SEC-DP-128 "inspection: category URL entry refused by path" "no cached category archive with URL entries"
  else
    h="${entry%%/*}"
    i=0
    until cexec curl -s -m 12 --cacert /tmp/sec-inspect.crt --connect-to "$h:443:example.com:443" "https://$entry" 2>/dev/null | grep -q "category your organisation blocks"; do
      i=$((i + 1))
      [ "$i" -ge 20 ] && break
      sleep 2
    done
    [ "$i" -lt 20 ] && pass SEC-DP-128 "inspection: category URL entry refused by path ($h)" ||
      fail SEC-DP-128 "inspection: category URL entry refused by path ($h)" "https://$entry not refused"
  fi
  # Exact data match (ADR-0029): a protected record in an upload, reformatted.
  i=0
  until cexec curl -s -m 12 --cacert /tmp/sec-inspect.crt --data 'note=call ZORRO   testovic' https://example.com/ 2>/dev/null | grep -q "rule dlp:sec-edm)"; do
    i=$((i + 1))
    [ "$i" -ge 25 ] && break
    sleep 2
  done
  if [ "$i" -lt 25 ] && [ "$(ins --data 'note=lunch with anna' https://example.com/)" != 403 ]; then
    pass SEC-DP-131 "inspection: exact data match blocks a protected record, not other text"
  else
    fail SEC-DP-131 "inspection: exact data match blocks a protected record, not other text" "protected record not refused (or clean text refused)"
  fi
  # The Edge must not hide a bad server certificate: an SNI the server has no certificate for.
  c="$(ins --connect-to untrusted.opensase.test:443:example.com:443 https://untrusted.opensase.test/)"
  [ "$c" = 502 ] && pass SEC-DP-122 "inspection: upstream certificate is verified (no silent MITM of a bad server)" ||
    fail SEC-DP-122 "inspection: upstream certificate is verified (no silent MITM of a bad server)" "HTTP $c"
fi
admin_code PUT "/tenants/$T/policy" "$orig" >/dev/null
admin_code DELETE "/tenants/$T/dlp-datasets/sec-customers" >/dev/null
