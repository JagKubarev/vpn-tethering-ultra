-- VPN Tether: свои обманки для nfqws2 (подключается после zapret-lib.lua через --lua-init)
--
-- Подделки hardcorp74 (fake, hostfakesplit) держатся на метке времени TCP (tcp_ts): сервер
-- отбрасывает пакет со старой меткой. Windows метки не ставит (netsh ... timestamps по умолчанию
-- allowed), и у её соединений tcp_ts ничего не делает — поддельные части доходят до сервера как
-- настоящие (раздача на ноутбук 12.11: «нет интернета», SEC_E_ILLEGAL_MESSAGE).
-- Для таких пакетов — badseq + badack (сервер их тоже отбросит, а ТСПУ последовательность не сверяет).
-- Пакет с меткой не трогаем: у телефона и Linux/Android-клиентов всё как в hardcorp74.
-- Стенд 12.11 (YOTA, 12 сайтов × 2, 3 круга): с badseq+badack всегда — без меток 64 из 72 (было 38),
-- но с метками 66 из 72 (было 71); поэтому только когда метки нет.

-- fool=fool_nots: нет метки — tcp_seq=-10000, tcp_ack=-66000
function fool_nots(dis, fooling_options)
	if dis.tcp and not find_tcp_option(dis.tcp.options, TCP_KIND_TS) then
		dis.tcp.th_seq = u32add(dis.tcp.th_seq, -10000)
		dis.tcp.th_ack = u32add(dis.tcp.th_ack, -66000)
	end
end

-- fool=fool_nots_ack: нет метки — только tcp_ack=-66000 (поддельный ClientHello с badsum)
function fool_nots_ack(dis, fooling_options)
	if dis.tcp and not find_tcp_option(dis.tcp.options, TCP_KIND_TS) then
		dis.tcp.th_ack = u32add(dis.tcp.th_ack, -66000)
	end
end

-- vt_wssize_ramp (YT_WSSIZE_RAMP): малое окно приёма только до первых байт ответа сервера. ТСПУ режет
-- TLS с части адресов Google по началу ответа (16 03 03), но читает его лишь в пределах окна клиента
-- (вики zapret, «TLS по адресу», 10.2026); с окном 2 байта ответ проходит. Готовый wssize
-- (zapret-antidpi.lua) на YOTA давал TLS 1,9 с и почти нулевую скорость: он снимает подмену на
-- ClientHello, а масштаб в SYN уже занижен — ядро шлёт окно под свой масштаб, и сервер видит его в
-- 2^(свой - scale) раз меньше. Здесь:
--   SYN — масштаб scale (окно в самом SYN не масштабируется, не трогаем);
--   до ClientHello (ACK рукопожатия) — настоящее окно под масштаб scale: по нему Linux-сервер при
--     создании соединения запоминает наибольшее окно клиента и режет сегмент до его половины на всё
--     соединение (с окном 2 байта ответ шёл по 36 байт);
--   с ClientHello, пока клиент не подтвердил ни байта ответа (th_ack как в ACK рукопожатия), — wsize;
--   дальше — настоящее окно под масштаб scale, не больше 65535 (128 КБ при scale=1).
-- Нужны все исходящие пакеты соединения (--out-range=a --payload=all; правило VPN_YT_RAMP без
-- connbytes); входящие не нужны. Стенд 15.11 (YOTA, 17 молчащих стоек × 2): 34 из 34 против 19–28 без
-- него, TLS 0,84 с против 0,37 (ожидание persist-таймера сервера), скорость до ~5 Мбит/с при RTT 150 мс
-- req — окно wsize ещё раз: с первых данных клиента после ответа рукопожатия (Finished и запрос) до первых байт ответа на них. 26.12 YOTA:
-- полосами по 5–12 мин стойка принимает запрос Play и молчит — 26 из 70 и 47 из 628 с одним окном, с повтором 0 из 698; цена ~0,4 с на
-- соединение, следующим запросам не нужно (measurements/2026-12-26-play-silent)
-- req=N — так на каждом запросе, пока сервер не прислал N байт (YT_RAMP_REQ): первый ответ YouTube ~1 КБ, видео просят вторым запросом.
-- 26.12 YOTA: с окном на запросе молчит 0 из 232, без него 85 из 389 (measurements/2026-12-26-yt-window)
-- arg: wsize=N (1), scale=N (1), req[=N]
function vt_wssize_ramp(ctx, desync)
	local tcp = desync.dis.tcp
	if not tcp or not desync.outgoing then return end
	-- соединение гонки (YT_RACE, метка YT_RACE_MARK на пакете) — с полным окном
	if bitand(desync.fwmark or 0, 0x01000000) ~= 0 then return end
	local st = desync.track and desync.track.lua_state
	if not st then return end
	local r = st.vt_ramp
	if not r then r = {}; st.vt_ramp = r end
	local scale = tonumber(desync.arg.scale) or 1
	if bitand(tcp.th_flags, TH_SYN) ~= 0 then
		local i = find_tcp_option(tcp.options, TCP_KIND_SCALE)
		if not i then return end
		local o = u8(tcp.options[i].data)
		if scale >= o then return end
		r.orig = o; r.ack0 = nil; r.small = nil; r.open = nil; r.ack1 = nil; r.done = nil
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
	if desync.arg.req and not r.done then
		-- только по пакетам с данными: у пустого ACK бывают чужие номера (vtpoke). Следующий запрос — от 100 Б, служебное HTTP/2 короче
		local n = #desync.dis.payload
		if n > 0 and r.ack1 ~= tcp.th_ack and (not r.ack1 or n > 100) then
			if r.ack1 and bitand(tcp.th_ack - r.ack0, 0xFFFFFFFF) > (tonumber(desync.arg.req) or 0) then r.done = true
			else r.ack1 = tcp.th_ack end
		end
		if not r.done and r.ack1 == tcp.th_ack then
			tcp.th_win = tonumber(desync.arg.wsize) or 1
			return VERDICT_MODIFY
		end
	end
	local w = math.floor(tcp.th_win * 2 ^ (r.orig - scale))
	if w > 65535 then w = 65535 end
	tcp.th_win = w
	return VERDICT_MODIFY
end

-- vt_tg6port (warp_tg6_*, свой nfqws2 на очереди 206): Telegram по IPv6 через WARP на российской площадке. У части
-- аккаунтов приложение после отказа по IPv4 крутит запасные адреса ДЦ — IPv6 ДЦ на портах ретрансляторов (7909, 5448,
-- 9941 …), а ДЦ отвечает только на 443/80: до [ДЦ]:443 доходило через ~3 мин (05.12, DOM.ru, DME, журнал Telegram).
-- NAT для IPv6 в ядре Android (GKI) нет — порт меняем сами:
--   исходящий (raw OUTPUT, до conntrack) к порту не 443/80 -> 443, запоминаем (локальный порт + адрес ДЦ) -> порт;
--   исходящий SYN на 443/80 — та же пара занята настоящим соединением, запись стираем;
--   входящий (mangle INPUT, после conntrack) с 443 по записи -> исходный порт.
-- Основное соединение на этих портах — обычный протокол (стенд 05.12: account0 за 17 с вместо 3 мин), а соединение
-- загрузок (type 2) — видимо, с шифрованием ретранслятора: ДЦ на 443 отвечал на него -404 (ключ не найден), приложение
-- сбрасывало ключ ДЦ и делало рукопожатие по кругу (05.12 23:07, 162 раза за 2 мин). По пакетам их не различить,
-- по ответу — да: код ошибки транспорта — 4 байта (+ длина: 5 Б в abridged, 23:17 — 17 раз), бывает по несколько
-- подряд одним пакетом (6 × 5 = 30 Б), а первый настоящий ответ ДЦ — от 56 Б (шифрованное сообщение; рукопожатие
-- от 84). Первый ответ сервера меньше 56 Б (кроме 4 Б — quick ack) — соединение молчит до конца (всё входящее отбрасываем), как без подмены:
-- приложение по тайм-ауту берёт другой адрес.
VT_TG6P = VT_TG6P or {}
function vt_tg6port(ctx, desync)
	local d = desync.dis
	local tcp = d.tcp
	if not tcp or not d.ip6 then return end
	local sp, dp = tcp.th_sport, tcp.th_dport
	if sp == 443 then
		local r = VT_TG6P[dp .. d.ip6.ip6_src]
		if not r then return end
		if r.mute then return VERDICT_DROP end
		local n = #d.payload
		if not r.data and n > 0 then
			r.data = true
			-- 4 Б — quick ack (подтверждение запроса с флагом), не ошибка: ошибка — 5 (abridged) или 8 (intermediate)
			if n < 56 and n ~= 4 then
				r.mute = true
				print("vt_tg6port: :"..dp.." -> :"..r.p.." — первый ответ "..n.." Б (ошибка), соединение молчит")
				return VERDICT_DROP
			end
		end
		tcp.th_sport = r.p
		return VERDICT_MODIFY
	end
	local k = sp .. d.ip6.ip6_dst
	if dp == 443 or dp == 80 then
		if bitand(tcp.th_flags, TH_SYN) ~= 0 then VT_TG6P[k] = nil end
		return
	end
	local r = VT_TG6P[k]
	if not r or bitand(tcp.th_flags, TH_SYN) ~= 0 then
		r = { p = dp }
		VT_TG6P[k] = r
	end
	tcp.th_dport = 443
	return VERDICT_MODIFY
end

-- vt_ttl (TETHER_TTL_FIX): TTL / hop limit пакета раздачи -> ttl= (демон даёт 65: при пересылке ядро сделает 64, как
-- у телефона; 13.12, было 64 → 63). Ядро Android обычно без iptables-цели TTL (13T, 6.6 GKI — нет), поэтому через очередь, как nfqttl, но:
-- в очередь идут только пакеты раздачи с TTL не 64 (Windows — 128), из raw PREROUTING последним правилом — пакет
-- после очереди идёт дальше по mangle/nat/filter, правила обхода, WARP и Firefox VPN его видят (03.12)
-- Нужны пакеты обоих направлений nfqws2 (из PREROUTING он считает их входящими): --in-range=a --out-range=a --payload=all
-- arg: ttl=N (64)
function vt_ttl(ctx, desync)
	local t = tonumber(desync.arg.ttl) or 64
	local d = desync.dis
	if d.ip then
		if d.ip.ip_ttl == t then return end
		d.ip.ip_ttl = t
		return VERDICT_MODIFY
	end
	if d.ip6 then
		if d.ip6.ip6_hlim == t then return end
		d.ip6.ip6_hlim = t
		return VERDICT_MODIFY
	end
end

-- QUIC MASQUE (usque): подделка Initial перед первым пакетом, имя — из файла. Демон меняет его при неудачном подъёме
-- (lib/warp.sh, warp_mq_fake_next) без перезапуска nfqws2: файл читается на каждом новом соединении MASQUE (их мало).
-- 20.12 YOTA: без подделки 0 из 13, с www.google.com, ya.ru, ozon.ru — 2 из 2 (25–31 Мбит/с)
-- arg: blob=<по умолчанию>, file=<путь>; в файле — имя блоба вида vt_mq_q*; файла нет или имя чужое — blob
function vt_mq_fake(ctx, desync)
	if not desync.arg.vt_def then desync.arg.vt_def = desync.arg.blob end
	local b = desync.arg.vt_def
	local f = desync.arg.file and io.open(desync.arg.file, "r")
	if f then
		local n = f:read("*l"); f:close()
		if n and n:match("^vt_mq_q[%w_]+$") and blob_exist(desync, n) then b = n end
	end
	desync.arg.blob = b
	return fake(ctx, desync)
end

-- vt_alt_failure (vt_soft_crck_v6_long): счёт провалов для circular. Провал считается, только если соединение начато с нынешним приёмом
-- сайта: два сорвавшихся разом соединения (у Google их всегда несколько) со штатным счётом переключали приём дважды, то есть обратно
-- (25.12, волна YOTA: Google 0 из 10, с этим — всё после первого срыва). Сброс клиенту (reset) уходит и несчитанному, чтобы не ждал впустую
function vt_alt_failure(desync, crec)
	local hrec = automate_host_record(desync)
	if not hrec then return false end
	if not crec.vt_n then crec.vt_n = hrec.nstrategy end
	return standard_failure_detector(desync, crec) and crec.vt_n == hrec.nstrategy
end

-- vt_hint (vt_soft_crck_v6_long): память о том, какой приём выручил. ТСПУ YOTA после пачки соединений на ~5 мин закрывает весь Cloudflare
-- (28.12, оба вида выхода), открывает его только третий приём — и каждый сайт доходил до него сам, с третьего раза. Теперь:
--   сайт сорвался — сначала приём, который последним выручил другой сайт, потом непробованные по порядку (vt_hint_failure);
--   один приём выручил два сайта одной сети (IPv4 /12: 104.16.0.0/12 — основной Cloudflare; IPv6 /32) — остальные в ней начинают с него;
--   всё это на 5 мин, потом снова с первого: у третьего предел отправки 4 КБ, оставлять на нём открытые сайты нельзя.
-- В штраф с первого раза 17 сайтов из 28 против 1 (measurements/2026-12-28-cf-penalty)
-- Ставить перед circular, с его key, in/out-range и payload=all; circular — с failure_detector=vt_hint_failure и fails=1
-- ttl — свой срок для выручившего приёма (службы): DoH, закрытый по IP, терял бы два соединения каждые 5 мин
local VT_HINT_TTL = 300
local vt_hint_st = {}   -- key -> {last={n,t}, net={сеть={n,t,c,h}}}: приём, срок, сколько сайтов, какие
local function vt_hint_state(desync)
	local k = desync.arg.key or ""
	if not vt_hint_st[k] then vt_hint_st[k] = {net = {}} end
	return vt_hint_st[k]
end
local function vt_hint_net(desync)
	local d, a = desync.dis
	if d.ip then
		a = desync.outgoing and d.ip.ip_dst or d.ip.ip_src
		return string.sub(a, 1, 1)..string.char(bitand(string.byte(a, 2), 0xF0))
	elseif d.ip6 then
		a = desync.outgoing and d.ip6.ip6_dst or d.ip6.ip6_src
		return string.sub(a, 1, 4)
	end
	return ""
end
function vt_hint(ctx, desync)
	if not desync.dis.tcp or not desync.track or #desync.dis.payload == 0 then return end
	local crec, now, st = automate_conn_record(desync), os.time(), vt_hint_state(desync)
	if desync.outgoing then
		if crec.vt_h or desync.l7payload ~= "tls_client_hello" then return end
		local hrec, host = automate_host_record(desync)
		if not hrec then return end
		crec.vt_h = true
		if hrec.vt_exp and now >= hrec.vt_exp then hrec.nstrategy = nil; hrec.vt_exp = nil; hrec.vt_tried = nil end
		local net = vt_hint_net(desync)
		local e = st.net[net]
		if e and now >= e.t then st.net[net] = nil; e = nil end
		-- vt_exp — у сайта уже свой приём, vt_tried — перебирает сейчас
		if e and e.c >= 2 and not hrec.vt_exp and not hrec.vt_tried and (hrec.nstrategy or 1) == 1 then
			hrec.nstrategy = e.n; hrec.vt_exp = e.t
			DLOG("vt_hint: "..host.." starts from "..e.n)
		end
		crec.vt_n = hrec.nstrategy or 1
	elseif crec.vt_h and not crec.vt_ok then   -- первые данные от сервера: приём сработал
		crec.vt_ok = true
		local hrec, host = automate_host_record(desync)
		if not hrec or not hrec.vt_tried or crec.vt_n ~= hrec.nstrategy then return end
		hrec.vt_tried = nil
		hrec.vt_exp = now + (tonumber(desync.arg.ttl) or VT_HINT_TTL)   -- и у первого приёма: иначе сеть снова увела бы сайт на приём, который его не открыл
		if crec.vt_n == 1 then return end
		st.last = {n = crec.vt_n, t = now + VT_HINT_TTL}
		local net = vt_hint_net(desync)
		local e = st.net[net]
		if not e or now >= e.t or e.n ~= crec.vt_n then e = {n = crec.vt_n, c = 0, h = {}}; st.net[net] = e end
		if not e.h[host] then e.h[host] = true; e.c = e.c + 1 end
		e.t = now + VT_HINT_TTL
		DLOG("vt_hint: "..host.." opened by "..crec.vt_n..", sites in net "..e.c)
	end
end
-- vt_synack: synack (поддельный SYN-ACK), который выключается по адресу. 28.12 YOTA: на 142.251.152.119 он ломал почти каждое соединение
-- (0 из 30, без него 10 из 10; ТСПУ на пути, не сервер), на 22 других адресах Google не мешал. Соединение с ним сорвалось — к этому адресу
-- 5 мин без него, приём сайта тот же; сорвалось и без него — снова с ним. На стенде больной адрес 16 из 20 против 1 из 20
-- (measurements/2026-12-28-synack-address). Срывы видит vt_hint_failure; без него — обычный synack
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
-- провал — как у vt_alt_failure, но следующий приём выбирает сам. Срыв HTTP приём не меняет: для HTTP они
-- одинаковы, а счёт у сайта общий — два срыва HTTP уводили его TLS на третий приём (предел отправки 4 КБ) без срока
function vt_hint_failure(desync, crec)
	if not vt_alt_failure(desync, crec) then return false end
	local hrec = automate_host_record(desync)
	local cur, ct = hrec.nstrategy, hrec.ctstrategy
	local ts, a = desync.track and desync.track.lua_state, vt_ip(desync)
	if ts and ts.vt_sa and cur then
		vt_nosa[a] = os.time() + VT_HINT_TTL
		DLOG("vt_synack: off for this address")
		hrec.nstrategy = cur - 1   -- circular прибавит единицу: приём тот же
		return true
	end
	vt_nosa[a] = nil
	if desync.track and desync.track.l7proto == "http" then return false end
	if not crec.vt_h or not cur or not ct then return true end
	local last, tried, nx = vt_hint_state(desync).last, hrec.vt_tried or {}
	tried[cur] = true
	if last and last.n <= ct and os.time() < last.t and not tried[last.n] then nx = last.n end
	for i = 1, ct do if not nx and not tried[i] then nx = i end end
	if not nx then tried = {[cur] = true}; nx = cur % ct + 1 end   -- перепробованы все — заново
	hrec.vt_tried = tried
	hrec.nstrategy = nx - 1   -- circular прибавит единицу
	return true
end

-- vt_long_hello: ТСПУ YOTA пропускает данные, пока приветствие TLS не полное, и решает на пакете, которым оно закончилось (25.12). Перед
-- настоящим ClientHello — его копия с заголовком «запись и приветствие на len байт»: фильтр ждёт дальше, сервер подделку отбрасывает
-- (fooling — tcp_ts и др.) и отвечает на настоящее. Так открывается и то, что оператор закрыл по IP: волна Википедии — 80 из 80 против 0 из 16.
-- Предел: клиент отправил len байт — соединение глохнет. Длины 1200–4000 годятся, 6000 — уже нет. ClientHello не короче len — ничего не делаем
-- arg: len=N (4000), blob=<приветствие вместо копии настоящего>, standard fooling, repeats
function vt_long_hello(ctx, desync)
	direction_cutoff_opposite(ctx, desync)
	if not (desync.dis.tcp and direction_check(desync) and payload_check(desync, "tls_client_hello")) then return end
	if not replay_first(desync) then return end
	local p = desync.reasm_data or desync.dis.payload
	local len = tonumber(desync.arg.len) or 4000
	if #p < 50 or #p >= len or string.byte(p, 1) ~= 22 then return end
	if desync.arg.blob then   -- чужое приветствие вместо копии; не короче настоящего — иначе хвост настоящего лёг бы за ним
		local n = #p
		p = blob(desync, desync.arg.blob)
		if #p < n then p = p..string.rep("\0", n - #p) end
	end
	if desync.track and desync.track.lua_state then desync.track.lua_state.vt_long = len + 5 end   -- для vt_long_reset
	local h = len - 4
	rawsend_payload_segmented(desync, string.sub(p, 1, 3)..string.char(math.floor(len / 256), len % 256, 1, 0,
		math.floor(h / 256), h % 256)..string.sub(p, 10))
end

-- vt_long_reset: соединение открыто подделкой длины (vt_long_hello), адрес закрыт по IP — всё за len+5 байт от начала потока ТСПУ молча
-- отбрасывает (measurements/2026-12-26-strict-wifi), и браузер, который шлёт все запросы в одно соединение, ждёт до тайм-аута. Клиент
-- дважды повторил пакет, пересекающий эту границу, — сброс клиенту: запрос уйдёт в новое соединение. С первого повтора нельзя: где адрес
-- открыт, он бывает и от обычной потери в эфире, и доходит. Очередь должна видеть пакеты с данными и после connbytes. Ставить с --payload=all до circular
-- То же после простоя (27.12): ТСПУ забывает поток — запрос после паузы 20 с прошёл 4 из 4, после 40 и 80 с — 2 из 8. Пауза от 25 с
-- между пакетами с данными, и первый после неё повторён дважды — сброс: 12 из 12 против 7 из 12, худший 1,2 с. Только первый: потери
-- дальше — уже обычные, соединение паузу пережило
-- freeze=N, key=<ключ circular> (29.12): сайты, закрытые по имени (Cloudflare: discord, nnmclub), с этой подделкой отдают первый ответ и глохнут —
-- на строгом выходе YOTA, HTTP/2 и Chrome. circular уже засчитал успех и оставлял сайт на ней. Ответ был, а клиент N раз повторил один и
-- тот же пакет — сброс, сайт идёт на другой приём и не считается выручившим (vt_hint). Закрытые по IP так не глохнут
-- (measurements/2026-12-29-warp-register)
-- То же у приёмов без подделки длины, кроме первого (29.12): «HTTP, потом TLS» на строгом выходе глохнет так же, а после 4 КБ ответа circular
-- уже не смотрит. У первого — нет: туда попадают все сайты, и обычный обрыв связи на пару секунд рвал бы живые соединения
local function vt_long_leave(desync, crec)
	local hrec, host = automate_host_record(desync)
	local cur = hrec and hrec.nstrategy
	if not cur or not hrec.ctstrategy or crec.vt_n ~= cur then return end   -- другое соединение уже сменило
	local st = vt_hint_state(desync)
	local e = st.net[vt_hint_net(desync)]
	if e and e.n == cur and e.h[host] then e.h[host] = nil; e.c = e.c - 1 end
	if st.last and st.last.n == cur then st.last = nil end
	hrec.vt_tried = {[cur] = true}
	hrec.vt_exp = nil
	hrec.nstrategy = cur % hrec.ctstrategy + 1
	DLOG("vt_long_reset: "..host.." froze on "..cur..", next "..hrec.nstrategy)
end
function vt_long_reset(ctx, desync)
	local st = desync.dis.tcp and desync.outgoing and desync.track and desync.track.lua_state
	if not st or st.vt_rst then return end
	local n, pos = #desync.dis.payload, pos_get(desync, 's') - 1
	if n == 0 then return end
	if not st.vt_long then
		if not desync.arg.freeze or not is_retransmission(desync) then return end
		local c = automate_conn_record(desync)
		if not c.vt_ok or (c.vt_n or 1) < 2 or c.failure then return end
	end
	if not is_retransmission(desync) then
		local now = os.time()
		if now - (st.vt_long_t or now) >= 25 then st.vt_long_i = pos; st.vt_long_n = 0 end
		st.vt_long_t = now
		return
	end
	local crec, fr = automate_conn_record(desync), tonumber(desync.arg.freeze)
	if fr and crec.vt_ok then
		if pos ~= st.vt_fr_i then st.vt_fr_i = pos; st.vt_fr_n = 0 end
		st.vt_fr_n = st.vt_fr_n + 1
	end
	if fr and (st.vt_fr_n or 0) >= fr then
		vt_long_leave(desync, crec)
	elseif not st.vt_long then
		return
	else
		if pos ~= st.vt_long_i and (pos > st.vt_long or pos + n <= st.vt_long) then return end
		st.vt_long_n = (st.vt_long_n or 0) + 1
		if st.vt_long_n < 2 then return end
	end
	local dis = deepcopy(desync.dis)
	dis.payload = nil
	dis_reverse(dis)
	dis.tcp.th_flags = TH_RST
	dis.tcp.options = nil
	DLOG("vt_long_reset: "..pos.."+"..n.." > "..(st.vt_long or "-")..", RST")
	rawsend_dissect(dis, {ifout = desync.ifin})
	st.vt_rst = true
end
