-- Подделка ДЛИНЫ приветствия в QUIC (qlong.sh): перед первым Initial — свой Initial с ClientHello чужого имени (блоб mx), в заголовке которого
-- длина len. dcid=1 — номер соединения и ключи как у настоящего (сервер принял бы за своё — поэтому ttl мал), иначе случайный.
-- arg: len=N (0 — честная), n=копий, ttl=N, dcid=1. Криптография — из module/warp/i1gen.lua
local B = bit

local function sub0(s, i, j) return s:sub(i + 1, j) end      -- как s[i:j] в питоне
local function byte0(s, i) return s:byte(i + 1) end
local function hexs(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function unhex(h) return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end)) end
local function xorstr(a, b)
    local t = {}
    for i = 1, #a do t[i] = string.char(B.bxor(a:byte(i), b:byte(i) or 0)) end
    return table.concat(t)
end
local function be(v, n)   -- число -> n байт big-endian
    local t = {}
    for i = n, 1, -1 do t[i] = string.char(v % 256); v = math.floor(v / 256) end
    return table.concat(t)
end
local function num(s) local v = 0; for i = 1, #s do v = v * 256 + s:byte(i) end; return v end

-- HMAC-SHA256 и HKDF-Expand-Label (RFC 8446): hkdf() nfqws2 — только extract+expand целиком
local function hmac(key, msg)
    if #key > 64 then key = hash("sha256", key) end
    key = key .. string.rep("\0", 64 - #key)
    return hash("sha256", xorstr(key, string.rep("\92", 64)) .. hash("sha256", xorstr(key, string.rep("\54", 64)) .. msg))
end
local function expand_label(secret, label, len)
    local full = "tls13 " .. label
    return hmac(secret, be(len, 2) .. string.char(#full) .. full .. "\0" .. "\1"):sub(1, len)
end
local SALT_V1 = unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
local function keys(dcid)
    local cs = expand_label(hmac(SALT_V1, dcid), "client in", 32)
    return expand_label(cs, "quic key", 16), expand_label(cs, "quic iv", 12), expand_label(cs, "quic hp", 16)
end


local function initial(dcid, scid, ch)
	local key, iv, hp = keys(dcid)
	local hdr = string.char(0xc3).."\0\0\0\1"..string.char(#dcid)..dcid..string.char(#scid)..scid.."\0"
	local L = 1200 - #hdr - 2
	hdr = hdr..be(0x4000 + L, 2).."\0\0\0\0"
	local fr = "\6\0"..be(0x4000 + #ch, 2)..ch
	fr = fr..string.rep("\0", L - 4 - 16 - #fr)
	local ct, tag = aes_gcm(true, key, iv, fr, hdr)      -- номер пакета 0: nonce = iv
	local m, p = aes(true, hp, ct:sub(1, 16)), #hdr - 4
	return string.char(B.bxor(hdr:byte(1), B.band(m:byte(1), 15)))..hdr:sub(2, p)..xorstr(hdr:sub(p + 1), m:sub(2, 5))..ct..tag
end
function vt_qlong(ctx, desync)
	local st = desync.track and desync.track.lua_state
	if not desync.dis.udp or not desync.outgoing or not st or st.ql then return end
	st.ql = true
	local p = desync.dis.payload
	local dcid = desync.arg.dcid and p:sub(7, 6 + p:byte(6)) or bcryptorandom(8)
	local ch, len = blob(desync, "mx"):sub(6), tonumber(desync.arg.len) or 0
	if len > 0 then ch = "\1"..be(len - 4, 3)..ch:sub(5) end
	local d = deepcopy(desync.dis)
	d.payload = initial(dcid, bcryptorandom(8), ch:sub(1, 1100)); d.ip.ip_ttl = tonumber(desync.arg.ttl) or 18
	local ok = true
	for k = 1, tonumber(desync.arg.n) or 2 do ok = rawsend_dissect(d, rawsend_opts_base(desync), {}) and ok end
	print("vt_qlong: "..len.." dcid "..#dcid.." "..(ok and "ушло" or "НЕ УШЛО")); io.stdout:flush()
	if QL_DUMP then local f = io.open(QL_DUMP, "wb"); if f then f:write(d.payload); f:close() end end
end
