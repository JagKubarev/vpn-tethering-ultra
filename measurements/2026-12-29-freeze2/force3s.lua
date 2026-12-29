-- службы без vt_hint: стартовый приём ставит обёртка vt_long_reset (первая в профиле)
local f = vt_long_reset
function vt_long_reset(c, d)
	if d.outgoing and d.l7payload == "tls_client_hello" then
		local k = d.arg.key; d.arg.key = "vtsvc"; local h = automate_host_record(d); d.arg.key = k
		if h and not h.nstrategy then h.nstrategy = 3 end
	end
	return f(c, d)
end
