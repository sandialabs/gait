# TTL of non-TCP connections (udp-ttl.pcap):
#   42001: the server's reply (TTL 253) is the first packet, then the client's query (TTL 61).
#          Zeek flips the connection so the client is the originator; the first packet is the
#          responder's, so its TTL is the responder's.
#   42002: query first (TTL 62), then reply.
#   42003: GRE-encapsulated (outer TTL 255, inner TTL 63). The packet header available to
#          scripts is the outer one, so no TTL is taken from it.
#
# @TEST-EXEC: zeek -C -r $TRACES/udp-ttl.pcap $GAIT
# @TEST-EXEC: zeek-cut id.orig_h id.orig_p id.resp_p history orig_ttl resp_ttl < conn.log | sort > actual
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
10.2.0.10	42001	53	^dD	-	253
10.2.0.10	42002	53	Dd	62	-
10.2.0.10	42003	53	Dd	-	-
@TEST-END-FILE
