# TLS timing (tls-direct.pcap, smtp-starttls.pcap). In both, the handshake ACK comes 41 ms
# after the SYN (40 ms round trip, 1 ms client delay), the ClientHello 3 ms after the ACK
# (after the SMTP STARTTLS exchange in smtp-starttls.pcap), each server flight 65 ms after
# the client's and each client flight 2 ms after the server's. So:
#   tcp_handshake_duration 0.041, min_rtt 0.067, delta_rtt_tcp_ssl 0.026,
#   orig_hello_delay 0.003 for direct TLS, unset after STARTTLS (the server spoke first, so
#   the delay would include the SMTP exchange: 0.107).
#
# @TEST-EXEC: for t in tls-direct smtp-starttls; do zeek -C -r $TRACES/$t.pcap $GAIT && echo "$t $(zeek-cut min_rtt delta_rtt_tcp_ssl orig_hello_delay < ssl.log | tr '\t' ' ') $(zeek-cut tcp_handshake_duration < conn.log)" >> actual; done
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
tls-direct 0.067000 0.026000 0.003000 0.041000
smtp-starttls 0.067000 0.026000 - 0.041000
@TEST-END-FILE
