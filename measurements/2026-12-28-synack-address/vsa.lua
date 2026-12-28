-- vt_synack: synack, который выключается по адресу. 28.12 YOTA: на 142.251.152.119 поддельный SYN-ACK ломал каждое соединение
-- (0 из 30, без него 10 из 10), на 22 соседних адресах Google не мешал. Соединение с ним сорвалось (vt_hint_failure) — к этому
-- адресу 5 мин без него, приём сайта тот же; сорвалось и без него — снова с ним
local vt_nosa = {}   -- адрес -> до какого времени без synack
local function vt_ip(desync)
	local d = desync.dis
	return d.ip and (desync.outgoing and d.ip.ip_dst or d.ip.ip_src) or d.ip6 and (desync.outgoing and d.ip6.ip6_dst or d.ip6.ip6_src) or ""
end
function vt_synack(ctx, desync)
	if desync.dis.tcp and bitand(desync.dis.tcp.th_flags, TH_SYN + TH_ACK) == TH_SYN then
		if os.time() < (vt_nosa[vt_ip(desync)] or 0) then return end
		if desync.track and desync.track.lua_state then desync.track.lua_state.vt_sa = true end
	end
	return synack(ctx, desync)
end
local vt_hint_failure0 = vt_hint_failure
function vt_hint_failure(desync, crec)
	local hrec = automate_host_record(desync)
	local cur, st, a = hrec and hrec.nstrategy, desync.track and desync.track.lua_state, vt_ip(desync)
	if not st or not st.vt_sa then
		local r = vt_hint_failure0(desync, crec)
		if r then vt_nosa[a] = nil end
		return r
	end
	if not vt_alt_failure(desync, crec) then return false end
	vt_nosa[a] = os.time() + 300
	DLOG("vt_synack: off for this address")
	if cur then hrec.nstrategy = cur - 1 end   -- circular прибавит единицу: приём тот же
	return true
end
