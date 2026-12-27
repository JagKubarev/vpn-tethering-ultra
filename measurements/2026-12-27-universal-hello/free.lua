function vt_long_free(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or not st.vt_long or st.vt_free then return end
	local n, pos = #desync.dis.payload, pos_get(desync, 's') - 1
	if n == 0 or pos + n <= st.vt_long - (tonumber(desync.arg.gap) or 0) then return end
	st.vt_free = true
	local lf = io.open('/data/local/tmp/vtfree.log', 'a'); if lf then lf:write(tostring(pos).."+"..tostring(n)..' lim '..tostring(st.vt_long)..'\n'); lf:close() end
	rawsend_payload_segmented(desync, blob(desync, desync.arg.blob))
end
