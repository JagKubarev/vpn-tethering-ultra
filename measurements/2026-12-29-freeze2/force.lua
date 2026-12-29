local f = vt_hint
function vt_hint(c, d)
	if d.outgoing and d.l7payload == "tls_client_hello" then local h = automate_host_record(d); if h and not h.nstrategy then h.nstrategy = 3 end end
	return f(c, d)
end
