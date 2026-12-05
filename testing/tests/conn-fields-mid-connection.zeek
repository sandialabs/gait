# Records logged from c$conn before a connection ends (as zeek-long-connections does for
# conn_long.log) carry the Gait fields. tcp-long.pcap is a 30-minute connection; after
# 10 minutes c$conn is written the same way zeek-long-connections writes it.
# Needs Zeek 8.0+, where c$conn exists from the start of a connection.
#
# @TEST-REQUIRES: zeek -e 'event zeek_init() { exit(Version::number >= 80000 ? 0 : 1); }'
# @TEST-EXEC: zeek -C -r $TRACES/tcp-long.pcap $GAIT %INPUT > output
# @TEST-EXEC: diff -u expected output

@load base/protocols/conn/polling

# the same call zeek-long-connections makes before writing c$conn
module Conn;
export {
function set_conn_mid_connection(c: connection)
	{
	Conn::set_conn(c, T);
	}
}

module GLOBAL;

function check(c: connection, cnt: count): interval
	{
	if ( c$duration < 10min )
		return 1min;
	Conn::set_conn_mid_connection(c);
	print c$conn$orig_tcp_options, c$conn$resp_tcp_options, c$conn$orig_ttl, c$conn$resp_ttl,
	      c$conn$orig_mss, fmt("%.6f", interval_to_double(c$conn$tcp_handshake_duration));
	return -1sec;
	}

event new_connection(c: connection)
	{
	ConnPolling::watch(c, check, 1, 1min);
	}

@TEST-START-FILE expected
2,4,8,1,3, 2,4,8,1,3, 64, 57, 1460, 0.041000
@TEST-END-FILE
