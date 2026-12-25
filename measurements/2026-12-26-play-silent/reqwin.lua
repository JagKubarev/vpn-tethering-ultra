-- стенд: малое окно только на первом запросе (после ответа рукопожатия), масштаб в SYN не трогаем: wsize=1 при масштабе 8 — 256 байт
function vt_req_win(ctx, desync)
	local tcp = desync.dis.tcp
	if not tcp or not desync.outgoing then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	local r = st.vt_rq
	if not r then r = {}; st.vt_rq = r end
	if bitand(tcp.th_flags, TH_SYN) ~= 0 or r.done then return end
	if not r.ack0 then r.ack0 = tcp.th_ack end
	if tcp.th_ack == r.ack0 then return end
	if not r.ack1 and #desync.dis.payload > 0 then r.ack1 = tcp.th_ack end
	if not r.ack1 then return end
	if tcp.th_ack ~= r.ack1 then r.done = true; return end
	tcp.th_win = tonumber(desync.arg.wsize) or 1
	return VERDICT_MODIFY
end
