# SYN and SYN-ACK attributes on plain Ethernet and 802.1ad/802.1Q (QinQ), on every Zeek version.
# The traces are built by testing/scripts/make-traces.py with Linux-like options
# (MSS 1460, SACK permitted, timestamps, NOP, window scale 7), TTL 64/57, DF set,
# windows 64240/65160, and the ACK 41 ms after the SYN.
#
# @TEST-EXEC: for t in tcp-ether tcp-qinq; do zeek -C -r $TRACES/$t.pcap $GAIT && zeek-cut orig_win_size orig_win_scale resp_win_size resp_win_scale orig_mss resp_mss orig_ttl resp_ttl orig_df resp_df orig_tcp_options resp_tcp_options tcp_handshake_duration < conn.log >> actual; done
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
64240	7	65160	7	1460	1460	64	57	T	T	2,4,8,1,3	2,4,8,1,3	0.041000
64240	7	65160	7	1460	1460	64	57	T	T	2,4,8,1,3	2,4,8,1,3	0.041000
@TEST-END-FILE
