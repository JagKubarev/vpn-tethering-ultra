-- Стенд 05.12: Telegram по IPv6 к своим сетям на нестандартные порты (7909, 5448, 9941, 5222 …) — ДЦ отвечает только
-- на 443/80. NAT для IPv6 в ядре GKI нет, поэтому порт меняем сами: исходящий (raw OUTPUT, до conntrack) dport -> 443,
-- входящий (mangle INPUT, после conntrack) sport 443 -> исходный порт по локальному порту соединения.
VT_P443 = VT_P443 or {}
function vt_port443(ctx, desync)
	local tcp = desync.dis.tcp
	if not tcp then return end
	local sp, dp = tcp.th_sport, tcp.th_dport
	if dp ~= 443 and dp ~= 80 and sp ~= 443 then
		if bitand(tcp.th_flags, TH_SYN) ~= 0 and VT_P443[sp] ~= dp then print("vt_port443: "..sp.." -> :"..dp.." => :443") end
		VT_P443[sp] = dp
		tcp.th_dport = 443
		return VERDICT_MODIFY
	end
	if dp == 443 or dp == 80 then
		-- настоящее соединение на 443/80 с этого локального порта: старая запись не нужна
		if bitand(tcp.th_flags, TH_SYN) ~= 0 then VT_P443[sp] = nil end
		return
	end
	local p = VT_P443[dp]
	if sp == 443 and p then
		tcp.th_sport = p
		return VERDICT_MODIFY
	end
end
