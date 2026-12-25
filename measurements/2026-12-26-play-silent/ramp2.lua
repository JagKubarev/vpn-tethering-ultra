-- стенд: vt_wssize_ramp с повтором малого окна на запросе
function vt_wssize_ramp2(ctx, desync)
	local tcp = desync.dis.tcp
	if not tcp or not desync.outgoing then return end
	-- соединение гонки (YT_RACE, метка YT_RACE_MARK на пакете) — с полным окном
	if bitand(desync.fwmark or 0, 0x01000000) ~= 0 then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	local r = st.vt_ramp2
	if not r then r = {}; st.vt_ramp2 = r end
	local scale = tonumber(desync.arg.scale) or 1
	if bitand(tcp.th_flags, TH_SYN) ~= 0 then
		local i = find_tcp_option(tcp.options, TCP_KIND_SCALE)
		if not i then return end
		local o = u8(tcp.options[i].data)
		if scale >= o then return end
		r.orig = o; r.ack0 = nil; r.small = nil; r.open = nil
		tcp.options[i].data = bu8(scale)
		return VERDICT_MODIFY
	end
	if not r.orig then return end
	if not r.ack0 then r.ack0 = tcp.th_ack end
	if not r.open then
		if tcp.th_ack ~= r.ack0 then
			r.open = true
		elseif r.small or #desync.dis.payload > 0 then
			r.small = true
			tcp.th_win = tonumber(desync.arg.wsize) or 1
			return VERDICT_MODIFY
		end
	end
	-- второе малое окно: с первых данных клиента после ответа рукопожатия (Finished и запрос), пока не придёт ни байта ответа на них
	if not r.done then
		if not r.ack1 and #desync.dis.payload > 0 then r.ack1 = tcp.th_ack end
		if r.ack1 then
			if tcp.th_ack == r.ack1 then
				tcp.th_win = tonumber(desync.arg.wsize) or 1
				return VERDICT_MODIFY
			end
			r.done = true
		end
	end
	local w = math.floor(tcp.th_win * 2 ^ (r.orig - scale))
	if w > 65535 then w = 65535 end
	tcp.th_win = w
	return VERDICT_MODIFY
end
