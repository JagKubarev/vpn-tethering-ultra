-- стенд: первая подделка — длина 4000 (vt_long_hello), потом на данных клиента после приветствия — приём mode=, чтобы фильтр не дождался конца
local function put(desync, payload, seq, fool, flags, n, ack)
	local d = deepcopy(desync.dis)
	d.payload = payload; d.tcp.th_seq = seq
	if flags then d.tcp.th_flags = flags end
	if ack then d.tcp.th_ack = ack end
	for i = 1, n or 1 do rawsend_dissect_segmented(desync, d, nil, { rawsend = rawsend_opts_base(desync), reconstruct = {}, fooling = fool or {}, ipid = {} }) end
end
local function long(L) return string.char(22, 3, 1, math.floor(L/256), L%256, 1, 0, math.floor((L-4)/256), (L-4)%256, 3, 3)..brandom(300) end
function vt_ext(ctx, desync)
	local t, p = desync.dis.tcp, desync.dis.payload
	if not t or not desync.outgoing or #p == 0 then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	if not st.x0 then st.x0 = t.th_seq; return end
	local off = u32add(t.th_seq, -st.x0)
	if off < 400 or string.byte(p, 1) == 22 then return end          -- ещё приветствие
	local m, s, OLD, TTL = desync.arg.mode, t.th_seq, { tcp_ts = -10000 }, { ip_ttl = 8 }
	st.xn = (st.xn or 0) + 1
	if m == "every" then put(desync, long(4000), s, OLD); return end
	if st.xn > 3 then return end
	if m == "rst" then put(desync, "", s, TTL, TH_RST, 2); put(desync, "", s, TTL, TH_RST + TH_ACK, 2)
	elseif m == "fin" then put(desync, "", s, OLD, TH_FIN + TH_ACK, 2)
	elseif m == "far" then put(desync, brandom(1000), u32add(s, 30000), OLD, nil, 2)
	elseif m == "syn" then put(desync, "", u32add(s, 500000), TTL, TH_SYN, 2, 0)
	elseif m == "back" then put(desync, string.sub(blob(desync, "st"), 1, 100), st.x0, OLD, nil, 2)
	elseif m == "wrap" then put(desync, long(4000), u32add(s, -1), OLD, nil, 2) end
end
