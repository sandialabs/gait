# Unusual and malformed SYN options (tcp-options-odd.pcap, one connection per case,
# source ports 41000-41006). Padding after End of Option List is still reported.
# Parsing stops at an option whose length is 0 or runs past the header, and 255
# marks option bytes that were left unparsed.
#
#   41000 02 04 05 b4 00 00 00 00                  MSS, EOL, padding
#   41001 01 01 01 01                              NOPs
#   41002 02 04 05 b4 00 01 03 03 07 + 7 x 00      option after EOL
#   41003 02 04 05 b4 08 00 01 01                  length 0
#   41004 02 04 05 b4 08 14 01 01                  length 20, past the header
#   41005 01 01 01 08                              kind without a length byte
#   41006 02 01 02 04 05 b4 00 00                  length 1
#
# @TEST-REQUIRES: zeek -b -e 'event zeek_init() { exit(lookup_ID("TCP::raw_options") is function(stop_at_eol: bool &default=T): TCP::RawOptionList ? 0 : 1); }'
# @TEST-EXEC: zeek -C -r $TRACES/tcp-options-odd.pcap $GAIT
# @TEST-EXEC: zeek-cut id.orig_p orig_tcp_options < conn.log | sort > actual
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
41000	2,0,0,0,0
41001	1,1,1,1
41002	2,0,1,3,0,0,0,0,0,0,0
41003	2,255
41004	2,255
41005	1,1,1,255
41006	2,1,2,0,0
@TEST-END-FILE
