-- vt_hint (перед circular, тот же key): память о том, какой приём выручил последним
local VT_TTL = 300
local vt_h = {}   -- key -> {last={n,t}, net={сеть={n,t,hosts}}}
local function vt_st(desync)
	local k = desync.arg.key or "vt"
	if not vt_h[k] then vt_h[k] = {net = {}} end
	return vt_h[k]
end
local function vt_net(desync)
	local d = desync.dis
	local a = d.ip and (desync.outgoing and d.ip.ip_dst or d.ip.ip_src) or d.ip6 and (desync.outgoing and d.ip6.ip6_dst or d.ip6.ip6_src)
	if not a then return "" end
	return d.ip and string.sub(a, 1, 1)..string.char(bitand(string.byte(a, 2), 0xF0)) or string.sub(a, 1, 4)   -- /12 (104.16.0.0/12 — весь Cloudflare) или v6 /32
end
function vt_hint(ctx, desync)
	if not desync.dis.tcp or not desync.track or #desync.dis.payload == 0 then return end
	local crec = automate_conn_record(desync)
	local now, st = os.time(), vt_st(desync)
	if desync.outgoing then
		if crec.vt_h or desync.l7payload ~= "tls_client_hello" then return end
		local hrec, host = automate_host_record(desync)
		if not hrec then return end
		crec.vt_h = host
		local net = vt_net(desync)
		if hrec.vt_exp and now >= hrec.vt_exp then hrec.nstrategy = nil; hrec.vt_exp = nil; hrec.vt_tried = nil end
		local e = st.net[net]
		if e and now >= e.t then st.net[net] = nil; e = nil end
		if e and e.c >= 2 and not hrec.vt_exp and not hrec.vt_tried and (hrec.nstrategy or 1) == 1 then
			hrec.nstrategy = e.n; hrec.vt_exp = e.t
		end
		crec.vt_n = hrec.nstrategy or 1
	elseif crec.vt_h and not crec.vt_ok then
		crec.vt_ok = true
		local hrec, host = automate_host_record(desync)
		if not hrec or not hrec.vt_tried or crec.vt_n ~= hrec.nstrategy then return end
		hrec.vt_tried = nil
		if crec.vt_n == 1 then hrec.vt_exp = nil; return end
		hrec.vt_exp = now + VT_TTL
		st.last = {n = crec.vt_n, t = now + VT_TTL}
		local net = vt_net(desync)
		local e = st.net[net]
		if not e or now >= e.t or e.n ~= crec.vt_n then e = {n = crec.vt_n, c = 0, h = {}}; st.net[net] = e end
		if not e.h[host] then e.h[host] = true; e.c = e.c + 1 end
		e.t = now + VT_TTL
		DLOG("vt_hint: "..host.." -> "..crec.vt_n..", net "..e.c)
	end
end
function vt_hint_failure(desync, crec)
	local hrec = automate_host_record(desync)
	if not hrec then return false end
	if not crec.vt_n then crec.vt_n = hrec.nstrategy end
	if not standard_failure_detector(desync, crec) or crec.vt_n ~= hrec.nstrategy then return false end
	local st, cur, ct = vt_st(desync), hrec.nstrategy, hrec.ctstrategy
	local tr = hrec.vt_tried or {}
	tr[cur] = true
	local nx = st.last and os.time() < st.last.t and not tr[st.last.n] and st.last.n
	for i = 1, ct do if not nx and not tr[i] then nx = i end end
	if not nx then tr = {[cur] = true}; nx = cur % ct + 1 end
	hrec.vt_tried = tr
	hrec.nstrategy = nx - 1   -- circular прибавит единицу
	return true
end
