# TTL of a flipped non-TCP connection between two ports of the same address
# (udp-ttl-same-host.pcap): the server's reply (TTL 253) is the first packet. The
# addresses match either way round, so the ports decide that it was the responder's.
#
# @TEST-EXEC: zeek -C -r $TRACES/udp-ttl-same-host.pcap $GAIT
# @TEST-EXEC: zeek-cut id.orig_p id.resp_p history orig_ttl resp_ttl < conn.log > actual
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
42011	53	^dD	-	253
@TEST-END-FILE
