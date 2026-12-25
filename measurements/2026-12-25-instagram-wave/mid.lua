-- Стенд: подделка в СЕРЕДИНЕ приветствия TLS. Начало (первый пакет с данными) уходит как есть и подтверждается сервером, приложение
-- ждёт, и только перед остатком — приём mode=. Повторы остатка идут как есть. Нужны --reasm-disable --out-range=a --payload=all
local function put(desync, payload, seq, fool, flags, n)   -- seq — абсолютный
	local d = deepcopy(desync.dis)
	d.payload = payload
	d.tcp.th_seq = seq
	if flags then d.tcp.th_flags = flags end
	for i = 1, n or 1 do
		rawsend_dissect_segmented(desync, d, nil, { rawsend = rawsend_opts_base(desync), reconstruct = {}, fooling = fool or {}, ipid = {} })
	end
end
function vt_mid(ctx, desync)
	local t = desync.dis.tcp
	local p = desync.dis.payload
	if not t or not desync.outgoing or #p == 0 then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	if not st.mid0 then st.mid0 = t.th_seq return end
	if t.th_seq == st.mid0 or st.mid1 then return end
	st.mid1 = true
	local m, s0, s = desync.arg.mode, st.mid0, t.th_seq
	local OLD = { tcp_ts = -10000 }                    -- сервер отбросит по старой метке
	local junk = brandom(#p)
	print("vt_mid: "..m.." хвост "..#p.." Б")
	if m == "junk" then put(desync, junk, s, OLD, nil, 2)               -- вместо остатка мусор
	elseif m == "rst" then put(desync, "", s, { ip_ttl = 8 }, TH_RST, 2); put(desync, "", s, { ip_ttl = 8 }, TH_RST + TH_ACK, 2)
	elseif m == "far" then put(desync, brandom(1000), u32add(s, 20000), OLD, nil, 2)   -- поток «ушёл вперёд»
	elseif m == "restart" then put(desync, blob(desync, "b_stun"), s0, OLD, nil, 2); put(desync, junk, s, OLD)   -- начало переписано STUN
	elseif m == "overlap" then put(desync, brandom(200)..p, u32add(s, -200)); return VERDICT_DROP   -- остаток с перекрытием подтверждённого
	elseif m == "disorder" then
		local h = math.floor(#p / 2)
		put(desync, string.sub(p, h + 1), u32add(s, h)); put(desync, string.sub(junk, 1, h), s, OLD); put(desync, string.sub(p, 1, h), s)
		return VERDICT_DROP
	elseif m == "combo" then
		local h = math.floor(#p / 2)
		put(desync, "", s, { ip_ttl = 8 }, TH_RST, 2); put(desync, blob(desync, "b_stun"), s0, OLD); put(desync, junk, s, OLD, nil, 2)
		put(desync, string.sub(p, h + 1), u32add(s, h)); put(desync, string.sub(p, 1, h), s)
		return VERDICT_DROP
	end
end
