# TCP options are found on any link layer and inside tunnels, not only directly after a
# 14-byte Ethernet header. Each trace holds one handshake with the same options
# (see tcp-attrs-ethernet.zeek); before TCP::raw_options() was used, every one of
# these gave "255" or no options at all.
#
# @TEST-REQUIRES: zeek -b -e 'event zeek_init() { exit(lookup_ID("TCP::raw_options") is function(stop_at_eol: bool &default=T): TCP::RawOptionList ? 0 : 1); }'
# @TEST-EXEC: for t in tcp-null tcp-raw tcp-sll tcp-pppoe tcp-mpls tcp-gre tcp-vxlan tcp-ipv6-ext; do zeek -C -r $TRACES/$t.pcap $GAIT && echo "$t $(zeek-cut proto orig_tcp_options resp_tcp_options orig_ttl resp_ttl < conn.log | awk -F"\t" "\$1 == \"tcp\"" | cut -f2- | tr "\t" " ")" >> actual; done
# @TEST-EXEC: diff -u expected actual

@TEST-START-FILE expected
tcp-null 2,4,8,1,3 2,4,8,1,3 64 57
tcp-raw 2,4,8,1,3 2,4,8,1,3 64 57
tcp-sll 2,4,8,1,3 2,4,8,1,3 64 57
tcp-pppoe 2,4,8,1,3 2,4,8,1,3 64 57
tcp-mpls 2,4,8,1,3 2,4,8,1,3 64 57
tcp-gre 2,4,8,1,3 2,4,8,1,3 64 57
tcp-vxlan 2,4,8,1,3 2,4,8,1,3 64 57
tcp-ipv6-ext 2,4,8,1,3 2,4,8,1,3 64 57
@TEST-END-FILE
