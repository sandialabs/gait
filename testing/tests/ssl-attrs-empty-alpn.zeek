# ssl_attrs.zeek (not loaded by default) with a ServerHello whose ALPN extension lists no
# protocols (tls-alpn-empty-server.pcap): no runtime error, no resp_apln, and the client's
# list is still logged.
#
# @TEST-EXEC: zeek -C -r $TRACES/tls-alpn-empty-server.pcap $GAIT/ssl_attrs.zeek %INPUT > output 2>&1
# @TEST-EXEC: test ! -s output
# @TEST-EXEC: test ! -f reporter.log || ! grep -q Reporter::ERROR reporter.log

event ssl_extension_application_layer_protocol_negotiation(c: connection, is_orig: bool, protocols: string_vec) &priority=-10
	{
	if ( ! is_orig && c?$ssl_attrs && c$ssl_attrs?$resp_apln )
		print "unexpected resp_apln", c$ssl_attrs$resp_apln;
	if ( is_orig && ! (c?$ssl_attrs && c$ssl_attrs?$orig_apln && c$ssl_attrs$orig_apln[0] == "h2") )
		print "orig_apln missing";
	}
