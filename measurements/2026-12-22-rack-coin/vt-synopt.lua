-- Стенд 22.12: меняет опции в SYN телефона, чтобы ответ сервера выглядел иначе. strip=ts,sack,scale (заменяются на NOP), mss=N, ecn
function vt_synopt(ctx, desync)
	local tcp = desync.dis.tcp
	if not tcp or not desync.outgoing then return end
	if bitand(tcp.th_flags, TH_SYN + TH_ACK) ~= TH_SYN then return end
	local kill = {}
	for w in string.gmatch(desync.arg.strip or "", "%a+") do kill[({ ts = 8, sack = 4, scale = 3 })[w]] = true end
	local new = {}
	for _, o in ipairs(tcp.options) do
		if kill[o.kind] then
			for i = 1, 2 + #(o.data or "") do new[#new + 1] = { kind = 1 } end
		else
			if o.kind == 2 and desync.arg.mss then o.data = bu16(tonumber(desync.arg.mss)) end
			new[#new + 1] = o
		end
	end
	tcp.options = new
	if desync.arg.ecn then tcp.th_flags = bitor(tcp.th_flags, 0xC0) end
	return VERDICT_MODIFY
end
