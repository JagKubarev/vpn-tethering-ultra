-- Приёмы на SYN (syn.sh): соединения к адресу получают приёмы по очереди 1–19, 1–19, потом SYN с TTL 2–18 (приём 100+ttl);
-- повтор SYN — тот же приём. В журнал: «vt_syn порт приём»
local cnt, given = {}, {}
function vt_syn(ctx, desync)
	local t = desync.dis.tcp
	if not t or bitand(t.th_flags, TH_SYN + TH_ACK) ~= TH_SYN or not desync.outgoing then return end
	local base = rawsend_opts_base(desync)
	local function out(f, ipfrag, rec)
		local d = deepcopy(desync.dis); if f then f(d) end
		return rawsend_dissect_ipfrag(d, { rawsend = base, reconstruct = rec or {}, ipfrag = ipfrag or {} })
	end
	local dst = ntop(desync.dis.ip.ip_dst)
	local key = dst..":"..t.th_sport..":"..t.th_seq
	local m = given[key]
	if not m then
		local c = (cnt[dst] or 0) + 1; cnt[dst] = c
		m = desync.arg.ttl and 101 + (c - 1) % 15 or c <= 38 and (c - 1) % 19 + 1 or 100 + c - 37
		given[key] = m
		print("vt_syn "..t.th_sport.." "..m); io.stdout:flush()
	end
	if m > 100 then out(function(d) d.ip.ip_ttl = m - 100 end); return VERDICT_DROP end
	local synack = function(d) d.tcp.th_flags = bitor(d.tcp.th_flags, TH_ACK) end
	local R = {
		[2] = function() out(synack); out(synack) end,
		[3] = function() local f = function(d) synack(d); d.ip.ip_ttl = 7 end out(f); out(f) end,
		[4] = function() out(synack, nil, { badsum = true }); out(synack, nil, { badsum = true }) end,
		[5] = function() out(function(d) d.payload = string.rep("\0", 16) end); return 1 end,
		[6] = function() out(function(d) d.payload = brandom(1200) end); return 1 end,
		[7] = function() out(function(d) local n = 0
			while n < 20 do table.insert(d.tcp.options, { kind = 1 }); n = n + 1 end end); return 1 end,
		[8] = function() out(function(d) d.tcp.options = {} end); return 1 end,
		[9] = function() out(nil, { ipfrag = "", ipfrag_pos_tcp = 24 }); return 1 end,
		[10] = function() out(nil, { ipfrag = "", ipfrag_pos_tcp = 8 }); return 1 end,
		[11] = function() out(nil, { ipfrag = "", ipfrag_pos_tcp = 8, ipfrag_disorder = "" }); return 1 end,
		[12] = function() out(function(d) d.tcp.th_flags = bitor(d.tcp.th_flags, 0x28) end); return 1 end,      -- PSH+URG
		[13] = function() out(function(d) d.tcp.th_flags = bitor(d.tcp.th_flags, 0xC0) end); return 1 end,      -- ECE+CWR
		[14] = function() out(function(d) d.tcp.th_x2 = 7 end); return 1 end,                                   -- запасные биты
		[15] = function() out(function(d) d.tcp.th_flags = TH_RST; d.ip.ip_ttl = 7 end) end,
		[16] = function() for i = 1, 20 do out() end end,
		[17] = function() out(function(d) d.ip.ip_tos = 0xC0 end); return 1 end,
		[18] = function() out(function(d) d.ip.ip_ttl = 7; d.tcp.th_flags = TH_ACK; d.payload = brandom(600) end) end,
		[19] = function() out(function(d) d.ip.options = "\1\1\1\1" end); return 1 end,
	}
	if R[m] and R[m]() then return VERDICT_DROP end
end
