-- стенд 29.12: продолжение подделки длины (vt_long_hello) за её границу
-- vt_pad: приветствие на len байт, целое по разметке: чужое приветствие + расширение padding до самого конца. Дальше padding'ом служат
-- настоящие данные клиента, так что на границе у фильтра складывается законченное приветствие с чужим именем.
-- arg: blob, len (4000), hs — длина приветствия внутри (по умолчанию len-4; больше — «продолжение в следующей записи»)
local function b2(n) return string.char(math.floor(n / 256) % 256, n % 256) end
function vt_pad(ctx, desync)
	direction_cutoff_opposite(ctx, desync)
	if not (desync.dis.tcp and direction_check(desync) and payload_check(desync, "tls_client_hello")) then return end
	if not replay_first(desync) then return end
	local r, p = desync.reasm_data or desync.dis.payload, blob(desync, desync.arg.blob)
	local len = tonumber(desync.arg.len) or 4000
	local hs = tonumber(desync.arg.hs) or (len - 4)
	local tot = hs + 9
	if #r >= len then return end
	local x = 44 + 1 + string.byte(p, 44)                                  -- сразу за session id (счёт с 1)
	x = x + 2 + string.byte(p, x) * 256 + string.byte(p, x + 1)            -- шифры
	x = x + 1 + string.byte(p, x)                                          -- сжатие; x — поле длины расширений
	local pl = math.min(tot - #p - 4, 65535)
	local f = string.sub(p, 1, 3)..b2(len)..string.char(1, math.floor(hs / 65536))..b2(hs % 65536)..string.sub(p, 10, x - 1)
		..b2(math.min(tot - (x + 1), 65535))..string.sub(p, x + 2).."\0\21"..b2(pl)
	if #f < #r then f = f..string.rep("\0", #r - #f) end
	if desync.track and desync.track.lua_state then desync.track.lua_state.u_b = len + 5; desync.track.lua_state.u_f = f end
	rawsend_payload_segmented(desync, f)
end
-- vt_mark: запомнить границу для vt_long_hello
function vt_mark(ctx, desync)
	if desync.track and desync.outgoing and not desync.track.lua_state.u_b then desync.track.lua_state.u_b = (tonumber(desync.arg.len) or 4000) + 5 end
end
-- vt_bound: перед пакетом, который пересекает границу, — подделка на том же месте: нули до границы, за ней заголовок новой записи hdr (hex) и нули
-- arg: hdr, frag — вместо подделки все пакеты за границей слать IP-фрагментами
function vt_bound(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or not st.u_b then return end
	local n, pos = #desync.dis.payload, pos_get(desync, 's') - 1
	if n == 0 or desync.arg.early and pos < 100 or not desync.arg.early and pos + n <= st.u_b then return end   -- early: на первых же данных после приветствия
	if desync.arg.ord then   -- пакет через границу: сначала часть за границей, потом до неё
		if pos >= st.u_b then return end
		local k, d, o = st.u_b - pos, deepcopy(desync.dis), desync_opts(desync)
		o.fooling = {}; o.rawsend.repeats = 1; st.u_b = 1e9
		d.payload = string.sub(desync.dis.payload, k + 1); d.tcp.th_seq = u32add(desync.dis.tcp.th_seq, k); rawsend_dissect(d, o.rawsend, o.reconstruct)
		d = deepcopy(desync.dis); d.payload = string.sub(d.payload, 1, k); rawsend_dissect(d, o.rawsend, o.reconstruct)
		return VERDICT_DROP
	end
	if desync.arg.frag then
		local o = desync_opts(desync); o.ipfrag = { ipfrag = "", ipfrag_pos_tcp = 32 }
		if rawsend_dissect_ipfrag(desync.dis, o) then return VERDICT_DROP end
		return
	end
	if pos > st.u_b then return end
	if desync.arg.re then   -- re=start: ещё раз чужое приветствие на место начала; re=here: на место этого пакета; что слать — blob (целое) или длинное из vt_pad
		local f = desync.arg.blob and blob(desync, desync.arg.blob) or st.u_f
		rawsend_payload_segmented(desync, f, desync.arg.re == "start" and -pos or 0)
		st.u_b = 1e9
		return
	end
	if desync.arg.early then st.u_b = 1e9; return end
	local h = string.gsub(desync.arg.hdr, "%x%x", function(c) return string.char(tonumber(c, 16)) end)
	local f = string.rep("\0", st.u_b - pos)..h..string.rep("\0", 60)
	DLOG("vt_bound: "..pos.."+"..n.." граница "..st.u_b)
	rawsend_payload_segmented(desync, f)
	st.u_b = st.u_b + 5 + string.byte(h, 4) * 256 + string.byte(h, 5)
end
-- vt_every: перед каждым пакетом данных после приветствия — подделка на его место; hdr — её начало (hex), size — длина
function vt_every(ctx, desync)
	if not (desync.dis.tcp and desync.outgoing and desync.track) or #desync.dis.payload == 0 or pos_get(desync, 's') < 100 then return end
	if desync.arg.cut then   -- и сам пакет — кусками по cut байт
		local p, o = desync.dis.payload, desync_opts(desync); o.fooling = {}; o.rawsend.repeats = 1
		local c = tonumber(desync.arg.cut)
		for i = 1, #p, c do local d = deepcopy(desync.dis); d.payload = string.sub(p, i, i + c - 1); d.tcp.th_seq = u32add(desync.dis.tcp.th_seq, i - 1); rawsend_dissect(d, o.rawsend, o.reconstruct) end
		return VERDICT_DROP
	end
	local h = string.gsub(desync.arg.hdr, "%x%x", function(c) return string.char(tonumber(c, 16)) end)
	rawsend_payload_segmented(desync, h..brandom((tonumber(desync.arg.size) or 200)))
end
-- vt_close: один раз перед первыми данными после приветствия — RST или FIN с малым TTL (до фильтра доходит, до сервера нет) или со старой меткой
function vt_close(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or st.u_c or #desync.dis.payload == 0 or pos_get(desync, 's') < 100 then return end
	st.u_c = true
	local d = deepcopy(desync.dis); d.payload = ""; d.tcp.th_flags = parse_tcp_flags(desync.arg.fl)
	apply_fooling(desync, d); rawsend_dissect_ipfrag(d, desync_opts(desync))
end
-- 30.12 vt_over: пакет через границу — сначала всё, что за ней, мелкими кусками (n штук), дырка [начало пакета, граница+8) — последней.
-- По справочнику (4.3) очередь вне порядка переполняется (YOTA 18-20 кусков), дырка объявляется потерей, и её данные уже не читаются.
-- arg: n, rev — куски с конца, junk=N — перед этим N подделок по 1 Б с шагом 3 за границей (очередь забивают они, нужен fooling)
function vt_over(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or not st.u_b or st.u_o then return end
	local p, pos = desync.dis.payload, pos_get(desync, 's') - 1
	if #p == 0 or pos + #p <= st.u_b or pos > st.u_b then return end
	st.u_o = true
	local o = desync_opts(desync)
	local function snd(from, to, base)
		local d = deepcopy(desync.dis); d.payload = string.sub(p, from, to); d.tcp.th_seq = u32add(desync.dis.tcp.th_seq, from - 1)
		rawsend_dissect(d, o.rawsend, o.reconstruct)
	end
	if desync.arg.junk then
		for i = 1, tonumber(desync.arg.junk) do rawsend_payload_segmented(desync, "\0", st.u_b - pos + 5 + i * 3) end
	end
	o.fooling = {}; o.rawsend.repeats = 1
	local h = math.min(st.u_b - pos + 8, #p)
	local n = tonumber(desync.arg.n) or 0
	if n > 0 and #p > h then
		local c, t = math.max(1, math.floor((#p - h) / n)), {}
		for i = h + 1, #p, c do t[#t + 1] = i end
		DLOG("vt_over: "..pos.."+"..#p.." hole "..h..", pieces "..#t)
		if desync.arg.rev then for k = #t, 1, -1 do snd(t[k], math.min(t[k] + c - 1, #p)) end
		else for k = 1, #t do snd(t[k], math.min(t[k] + c - 1, #p)) end end
		snd(1, h)
		return VERDICT_DROP
	end
end
-- 30.12 vt_map: проба фильтра, соединение портит. На пакете через границу шлёт мусор настоящими сегментами на заданные места, потом заполняет поток до
-- границы; дальше ничего. Что дошло — по SACK в дампе. arg: at=a_b_c — места от начала потока; len; fill — граница заполнения (4005); first — сначала заполнить
function vt_map(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or not st.u_b then return end
	local p, pos = desync.dis.payload, pos_get(desync, 's') - 1
	if #p == 0 then return end
	if st.u_m then return VERDICT_DROP end
	if pos + #p <= st.u_b or pos > st.u_b then return end
	st.u_m = true
	local o = desync_opts(desync); o.fooling = {}; o.rawsend.repeats = 1
	local function snd(at, s)
		local d = deepcopy(desync.dis); d.payload = s; d.tcp.th_seq = u32add(desync.dis.tcp.th_seq, at - pos); rawsend_dissect(d, o.rawsend, o.reconstruct)
	end
	local e = tonumber(desync.arg.fill) or st.u_b
	if desync.arg.first then snd(pos, string.sub(p, 1, e - pos)) end
	for a in string.gmatch(desync.arg.at, "%d+") do snd(tonumber(a), string.rep("z", tonumber(desync.arg.len) or 10)) end
	if not desync.arg.first then snd(pos, string.sub(p, 1, e - pos)) end
	return VERDICT_DROP
end
-- 30.12 vt_renew: заставить фильтр начать счёт заново — перед пакетом с данными (раз в thr байт) служебные флаги и новая подделка длины на его месте
-- arg: fl — флаги через «_» (syn, rst, fin_ack, synack: по очереди), sq — их номер: here (pos-1), rnd; fttl — их TTL; thr — раз в сколько байт (2000); nohello
function vt_renew(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st then return end
	local pos = pos_get(desync, 's') - 1
	if #desync.dis.payload == 0 or pos < 100 then return end
	st.u_n = st.u_n or 0
	if pos + #desync.dis.payload - st.u_n <= (tonumber(desync.arg.thr) or 2000) then return end
	if st.u_np == pos then return end
	st.u_np = pos; st.u_n = pos
	local o = desync_opts(desync)
	for f in string.gmatch(desync.arg.fl or "", "[^_]+") do
		local d = deepcopy(desync.dis); d.payload = nil
		d.tcp.th_flags = f == "syn" and TH_SYN or f == "rst" and TH_RST or f == "rstack" and (TH_RST + TH_ACK) or f == "fin" and (TH_FIN + TH_ACK) or f == "synack" and (TH_SYN + TH_ACK) or TH_ACK
		if desync.arg.sq == "rnd" then d.tcp.th_seq = math.random(1, 2000000000) else d.tcp.th_seq = u32add(d.tcp.th_seq, f == "ack" and 0 or -1) end
		if f == "syn" then d.tcp.th_ack = 0 end
		if desync.arg.fttl then d.ip.ip_ttl = tonumber(desync.arg.fttl) end
		rawsend_dissect(d, {repeats = 1}, o.reconstruct)
	end
	if not desync.arg.nohello then
		local p = blob(desync, "tls_max"); if #p < #desync.dis.payload then p = p..string.rep("\0", #desync.dis.payload - #p) end
		rawsend_payload_segmented(desync, "\22\3\1\15\160\1\0\15\156"..string.sub(p, 10))
	end
end
-- 30.12 vt_frag: каждый пакет, в котором есть данные за границей, — IP-фрагментами по sz байт (кратно 8); rev — с последнего
function vt_frag(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or not st.u_b or not desync.dis.ip or #desync.dis.payload == 0 then return end
	local pos = pos_get(desync, 's') - 1
	if pos < 100 or pos + #desync.dis.payload <= st.u_b then return end
	local dis, sz, t = desync.dis, tonumber(desync.arg.sz) or 8, {}
	local l3 = l3_len(dis); local tot = l4_len(dis) + #dis.payload
	local id = math.random(1, 0xFFFF)
	local p = 0
	while p < tot do   -- первый кусок не короче заголовка TCP, иначе nfqws2 его не отправит
		local n = p == 0 and math.max(sz, bitand(#dis.payload > 0 and tot - #dis.payload + 7 or 24, 0xFFF8)) or sz
		local d, last = deepcopy(dis), p + n >= tot
		d.ip.ip_id = id; d.ip.ip_len = l3 + (last and tot - p or n)
		d.ip.ip_off = bitor(last and 0 or IP_MF, bitrshift(p, 3)); t[#t + 1] = d; p = p + n
	end
	DLOG("vt_frag: "..pos.."+"..#dis.payload.." -> "..#t)
	local o = desync_opts(desync)
	for i = 1, #t do if not rawsend_dissect(t[desync.arg.rev and #t + 1 - i or i], {repeats = 1}, o.reconstruct) then DLOG_ERR("vt_frag: error, piece "..i); return end end
	return VERDICT_DROP
end
