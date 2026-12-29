local T = 1000; os.time = function() return T end
local bad = 0
local function chk(n, a, b) if a ~= b then bad = bad + 1 end print((a == b and "ok   " or "FAIL ")..n.." = "..tostring(a)..(a == b and "" or " ждали "..tostring(b))) end
local fail = false
standard_failure_detector = function() return fail end
standard_success_detector = function() return false end
local function mk(host, ip, l7)
	local c = {track = {hostname = host, l7proto = l7 == "http_req" and "http" or "tls", lua_state = {}}, arg = {key = "k", fails = "1", time = "300", failure_detector = "vt_hint_failure"}, func_instance = "x"}
	return c, function(out, pl)
		c.outgoing = out; c.l7payload = l7 or "tls_client_hello"
		c.dis = {tcp = {}, ip = {ip_src = out and "\1\1\1\1" or ip, ip_dst = out and ip or "\1\1\1\1"}, payload = pl or "x"}
		vt_hint(nil, c)
		local h = automate_host_record(c); h.ctstrategy = 3; h.nstrategy = h.nstrategy or 1
		if automate_failure_check(c, h, automate_conn_record(c)) then h.nstrategy = h.nstrategy % 3 + 1 end
		return h.nstrategy
	end
end
-- одна попытка: good — множество рабочих приёмов; возвращает приём и успех
local function try(host, ip, good, l7)
	local c, p = mk(host, ip, l7); fail = false
	local n = p(true)
	if good[n] then p(false); return n, true end
	fail = true; p(true); fail = false
	return n, false
end
local function open(host, ip, good) for a = 1, 6 do local n, ok = try(host, ip, good); if ok then return a, n end end return 0 end
local CF, CF2, GH = "\104\16\1\1", "\104\24\9\9", "\140\82\1\1"
local P = {[3] = true}; local ALL = {true, true, true}
chk("1-й сайт в штраф: попыток", open("a", CF, P), 3)
chk("2-й: сразу на выручивший", open("b", CF2, P), 2)
chk("3-й в сети: с первого раза", open("c", CF2, P), 1)
local _, n = open("gh", GH, ALL); chk("чужая сеть: приём", n, 1)
chk("не берёт приём 3: попыток", open("nude", CF, {[1] = true, [2] = true}), 2)
_, n = open("nude", CF, {[1] = true, [2] = true}); chk("  дальше без возврата на 3", n, 1)
_, n = open("a", CF, P); chk("сайт a держится приёма", n, 3)
T = T + 301
_, n = open("a", CF, ALL); chk("срок вышел: a снова с", n, 1)
_, n = open("c", CF2, ALL); chk("срок вышел: c снова с", n, 1)
_, n = open("d", CF2, ALL); chk("срок вышел: новый с", n, 1)
chk("закрыт всеми: не зациклился", open("dead", CF, {}), 0)
T = T + 1000
-- два соединения сайта разом: второй срыв не переключает дважды
local c1, p1 = mk("two", GH); local c2, p2 = mk("two", GH); fail = false; p1(true); p2(true); fail = true; p1(true); n = p2(true); chk("два срыва разом: приём", n, 2); fail = false
-- срыв HTTP приём не меняет; TLS без распознанного приветствия — по кругу, как раньше
for k = 1, 3 do n = try("h", GH, {}, "http_req"); chk("HTTP: приём", n, 1) end
_, n = open("h", GH, ALL); chk("после срывов HTTP TLS с приёма", n, 1)
_, n = open("h2", GH, P); chk("TLS на приёме 3", n, 3); try("h2", GH, {}, "http_req"); _, n = open("h2", GH, ALL); chk("срыв HTTP не сбил TLS с 3", n, 3)
try("odd", GH, {}, "unknown"); n = try("odd", GH, {}, "unknown"); chk("TLS без приветствия: по кругу", n, 2)
-- IPv6 и пакет без нагрузки
local c = mk("v6", CF); c.outgoing = true; c.l7payload = "tls_client_hello"; c.dis = {tcp = {}, ip6 = {ip6_src = string.rep("\1", 16), ip6_dst = string.rep("\2", 16)}, payload = "x"}; chk("IPv6 без ошибки", pcall(vt_hint, nil, c), true)
-- synack по адресу
local sent = 0; synack = function() sent = sent + 1 end
local function conn(ip, good)   -- good(был ли synack) -> открылось; возвращает: был ли synack, успех, приём
	local c, p = mk("syn.test", ip); fail = false
	c.outgoing = true; c.dis = {tcp = {th_flags = TH_SYN}, ip = {ip_src = "\1\1\1\1", ip_dst = ip}, payload = ""}
	local s0 = sent; vt_synack(nil, c); local sa = sent > s0
	local n = p(true); if good(sa) then p(false); return sa, true, n end
	fail = true; p(true); fail = false; return sa, false, n
end
T = T + 1000
local G1, G2 = "\142\251\152\119", "\142\251\151\119"
local no = function(sa) return not sa end
local sa, ok, n = conn(G1, no); chk("SA: первый срыв", ok, false)
sa, ok, n = conn(G1, no); chk("SA: дальше без него", ok and not sa, true); chk("SA: приём тот же", n, 1)
sa, ok = conn(G2, function() return true end); chk("SA: другой адрес с ним", sa, true)
sa, ok = conn(G1, function(x) return x end); chk("SA: без него сорвалось", ok, false)
sa, ok = conn(G1, function(x) return x end); chk("SA: снова с ним", sa and ok, true)
conn(G1, no); T = T + 301; sa = conn(G1, no); chk("SA: срок вышел", sa, true)
-- замерший приём 3
is_retransmission = function(d) return d.re end; pos_get = function(d) return d.p end; dis_reverse = function() end
local rst = 0; rawsend_dissect = function() rst = rst + 1 end
local function long(host, ip, ans)   -- соединение на текущем приёме; ans: пришёл ли ответ
	local c, p = mk(host, ip); fail = false; local n = p(true); if n == 3 then c.track.lua_state.vt_long = 4005 end
	if ans then p(false) end
	return n, function(pos, re) c.outgoing = true; c.p = pos; c.re = re; c.dis = {tcp = {}, ip = {ip_src = "\1\1\1\1", ip_dst = ip}, payload = "xxxx"}
		c.arg.freeze = "3"; local r = rst; vt_long_reset(nil, c); return rst > r end
end
local N = "\188\114\96\1"
T = T + 1000; open("f", N, P); local n1, s1 = long("f", N, true); chk("FR: сайт на приёме", n1, 3)
s1(1900); chk("FR: 1-й повтор", s1(1900, true), false); chk("FR: 2-й", s1(1900, true), false); chk("FR: 3-й — сброс", s1(1900, true), true)
_, n = open("f", N, ALL); chk("FR: дальше приём", n, 1); _, n = open("f", N, ALL); chk("FR: и держится", n, 1)
T = T + 1000; open("g", N, P); local _, a1 = long("g", N, true); local _, b1 = long("g", N, true)
for k = 1, 3 do a1(1900, true); b1(1900, true) end; n = open("g", N, ALL); local _, n2 = open("g", N, ALL); chk("FR: два замерли разом, приём", n2, 1)
T = T + 1000; open("p1", N, P); open("p2", N, P); _, n = open("p3", N, ALL); chk("FR: сеть уводит на", n, 3)
local _, q = long("p1", N, true); for k = 1, 3 do q(1900, true) end; _, n = open("p4", N, ALL); chk("FR: после замирания сеть не уводит", n, 1)
T = T + 1000; open("r", N, P); local _, z = long("r", N, true); z(1900, true); z(1900, true); z(1931); z(1931, true); chk("FR: повторы разных пакетов", z(1931, true), false); chk("FR: приём тот же", select(2, open("r", N, P)), 3)
T = T + 1000; open("u", N, P); local _, y = long("u", N, false); for k = 1, 3 do ok = y(1900, true) end; chk("FR: без ответа не трогает", ok, false)
local _, v = long("u", N, true); v(4003); v(4003, true); chk("FR: предел 4 КБ со 2-го повтора", v(4003, true), true); chk("FR: приём прежний", select(2, open("u", N, P)), 3)
-- 29.12, позже: приёмы без подделки длины, кроме первого
local two = {[2] = true}
T = T + 1000; open("s", N, two); local n5, w = long("s", N, true); chk("F2: сайт на приёме", n5, 2)
w(9000); w(9000, true); chk("F2: 2-й повтор", w(9000, true), false); chk("F2: 3-й — сброс", w(9000, true), true); chk("F2: второго сброса нет", w(9000, true), false)
_, n = open("s", N, ALL); chk("F2: дальше приём", n, 3)
T = T + 1000; open("s1", N, ALL); local n6, w1 = long("s1", N, true); chk("F1: приём", n6, 1); for k = 1, 4 do ok = w1(9000, true) end; chk("F1: первый не трогает", ok, false)
T = T + 1000; open("s2", N, two); local _, w2 = long("s2", N, false); for k = 1, 4 do ok = w2(9000, true) end; chk("F2: без ответа не трогает", ok, false)
T = T + 1000; open("s3", N, two); local c3, p3 = mk("s3", N); p3(true); p3(false); fail = true; c3.p = 900; p3(true); fail = false
local r3 = rst; c3.arg.freeze = "3"; c3.p = 900; c3.re = true; for k = 1, 4 do vt_long_reset(nil, c3) end; chk("F2: circular уже сменил — без сброса", rst - r3, 0)
T = T + 1000; open("s4", N, two); local _, w4 = long("s4", N, true); T = T + 40; w4(500); w4(500, true); chk("F2: простой, 2 повтора — не трогает", w4(500, true), false)
-- службы: свой срок (ttl=3600) — закрытый по IP DoH остаётся на приёме 3 час, а не 5 мин
local mk0 = mk; mk = function(...) local c, p = mk0(...); c.arg.key = "svc"; c.arg.ttl = "3600"; return c, p end
T = T + 1000; open("doh", CF, P); T = T + 3000; ok, n = open("doh", CF, P); chk("ttl: через 50 мин с первого раза", ok, 1); chk("ttl: приём", n, 3)
T = T + 700; _, n = open("doh", CF, ALL); chk("ttl: через час снова с", n, 1); mk = mk0
print(bad == 0 and "ВСЁ ВЕРНО" or "ОШИБОК "..bad)
