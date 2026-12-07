# The SYN-ACK's attributes are recorded when another script watches the connection's
# packet counts. Setting a packet threshold (as the JA4+ package's JA4L and JA4SSH scripts
# do) makes c$resp$num_pkts include the SYN-ACK itself when connection_SYN_packet is
# raised, so the responder looked like it had already sent a packet and nothing was logged.
# Expected values as in tcp-attrs-ethernet.zeek.
#
# @TEST-EXEC: zeek -C -r $TRACES/tcp-ether.pcap $GAIT %INPUT
# @TEST-EXEC: zeek-cut orig_win_size resp_win_size orig_mss resp_mss orig_ttl resp_ttl orig_tcp_options resp_tcp_options < conn.log > actual
# @TEST-EXEC: diff -u expected actual

event connection_SYN_packet(c: connection, pkt: SYN_packet)
	{
	if ( pkt$is_orig )
		ConnThreshold::set_packets_threshold(c, 1, F);
	}

@TEST-START-FILE expected
64240	65160	1460	1460	64	57	2,4,8,1,3	2,4,8,1,3
@TEST-END-FILE
