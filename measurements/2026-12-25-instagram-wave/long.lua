-- Стенд: фильтр ждёт конца приветствия TLS — подделать ДЛИНУ. Перед настоящим ClientHello — его копия с заголовком «запись len= байт»
-- и старой меткой времени (сервер отбросит): фильтр ждёт ещё, сервер получает настоящее. cut=N — в подделке первые N байт; dis=1 —
-- настоящее задом наперёд (конец, потом начало); n=N — сколько подделок; delay — настоящее не держим
-- hs=N — длина самого приветствия больше записи (фильтр ждёт следующих записей); ref=1 — на каждой границе записи новая
-- подделка заголовка, пока клиент отправляет дальше: иначе после len байт от клиента фильтр получает «полное» приветствие
function vt_long(ctx, desync)
	local t, p = desync.dis.tcp, desync.dis.payload
	if not t or not desync.outgoing or #p == 0 then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	if st.long then
		if not desync.arg.ref or not st.b then return end
		local off = u32add(t.th_seq, -st.s0)
		while st.b < off + #p and off < 2000000 do      -- этот пакет переходит границу записи
			local d = deepcopy(desync.dis)
			d.tcp.th_seq = u32add(st.s0, st.b)
			d.payload = string.char(22, 3, 3, math.floor(st.L / 256), st.L % 256)..brandom(200)
			for i = 1, 2 do rawsend_dissect_segmented(desync, d, nil, { rawsend = rawsend_opts_base(desync), reconstruct = {}, fooling = { tcp_ts = -10000 }, ipid = {} }) end
			st.b = st.b + 5 + st.L
		end
		return
	end
	if #p < 100 then return end
	st.long = true
	if string.byte(p, 1) ~= 22 then return end
	local L = tonumber(desync.arg.len)
	local h = tonumber(desync.arg.hs) or (L - 4)
	st.s0 = t.th_seq; st.L = L; st.b = 5 + L
	local f = string.sub(p, 1, 3)..string.char(math.floor(L / 256), L % 256, 1, 0, math.floor(h / 256), h % 256)..string.sub(p, 10)
	if desync.arg.cut then f = string.sub(f, 1, tonumber(desync.arg.cut)) end
	local function put(pl, off, fool, n)
		local d = deepcopy(desync.dis)
		d.payload = pl
		d.tcp.th_seq = u32add(t.th_seq, off)
		for i = 1, n or 1 do rawsend_dissect_segmented(desync, d, nil, { rawsend = rawsend_opts_base(desync), reconstruct = {}, fooling = fool or {}, ipid = {} }) end
	end
	put(f, 0, { tcp_ts = -10000 }, tonumber(desync.arg.n) or 2)
	print("vt_long: "..L.." вместо "..#p)
	if desync.arg.dis then
		put(string.sub(p, 6), 5); put(string.sub(p, 1, 5), 0)
		return VERDICT_DROP
	end
end
