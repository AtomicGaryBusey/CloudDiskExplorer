#!/bin/sh
# Makes tests/fixtures/pcap-loopback.pcap and .pcapng and pcap-loopback.json: loopback traffic written by real tools
# and captured by tcpdump on lo (pcap, microsecond times, Ethernet link type), the pcapng made from it by editcap, and
# tshark's reading of it as the reference.
#
#   dnsmasq answers web.example.test (10.1.2.3) and is asked for it, and for missing.example.test (no such name)
#   curl GETs /evidence.txt from python3 -m http.server with Host web.example.test
#   openssl s_client sends a ClientHello naming tls.example.test to openssl s_server
#
#   docker run --rm -v "$PWD/tests/fixtures:/out" debian:bookworm sh /out/make-pcap.sh
set -eu
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tcpdump tshark dnsmasq curl \
  dnsutils openssl python3 jq >/dev/null
W=$(mktemp -d)
cd "$W"
echo evidence > evidence.txt
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=tls.example.test -days 1 2>/dev/null
dnsmasq --no-daemon --port=53 --listen-address=127.0.0.1 --bind-interfaces --no-resolv \
  --address=/web.example.test/10.1.2.3 --log-facility=/dev/null &
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
openssl s_server -quiet -accept 4433 -cert c.pem -key k.pem >/dev/null 2>&1 &
sleep 2
tcpdump -i lo -w cap.pcap -U 2>/dev/null &
TCP=$!
sleep 2
dig +short @127.0.0.1 web.example.test >/dev/null
dig +short @127.0.0.1 missing.example.test >/dev/null || true
curl -s -H 'Host: web.example.test' http://127.0.0.1:8080/evidence.txt >/dev/null
echo | timeout 5 openssl s_client -connect 127.0.0.1:4433 -servername tls.example.test >/dev/null 2>&1 || true
sleep 2
kill $TCP
sleep 1
editcap -F pcapng cap.pcap cap.pcapng
cp cap.pcap /out/pcap-loopback.pcap
cp cap.pcapng /out/pcap-loopback.pcapng
{
  # printf, not echo: dash's echo turns jq's escaped \t back into a tab
  printf '{"packets":%s,\n' "$(tshark -r cap.pcap 2>/dev/null | wc -l)"
  printf '"tcp_conversations":%s,\n' "$(tshark -r cap.pcap -q -z conv,tcp 2>/dev/null | grep -c '<->')"
  printf '"udp_conversations":%s,\n' "$(tshark -r cap.pcap -q -z conv,udp 2>/dev/null | grep -c '<->')"
  printf '"dns_queries":%s,\n' "$(tshark -r cap.pcap -Y 'dns.flags.response==0' -T fields -e dns.qry.name 2>/dev/null | jq -R . | jq -s -c .)"
  printf '"http_hosts":%s,\n' "$(tshark -r cap.pcap -d tcp.port==8080,http -Y http.request -T fields -e http.host -e http.request.uri 2>/dev/null | jq -R . | jq -s -c .)"
  printf '"tls_sni":%s\n' "$(tshark -r cap.pcap -d tcp.port==4433,tls -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name 2>/dev/null | jq -R . | jq -s -c .)"
  printf '}\n'
} > /out/pcap-loopback.json
cat /out/pcap-loopback.json
ls -l /out/pcap-loopback.*
