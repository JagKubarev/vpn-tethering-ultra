**Заголовок:** nfqws2: ClientHello длиннее одного пакета + TLS 1.3 early data — reasm срывается, ClientHello уходит без desync

**Версия:** v1.0.9, Android arm64 и armv7. Код `ReasmFeed` в `nfq2/conntrack.c`.

**Что происходит.** Клиент возобновляет сессию TLS 1.3 и шлёт 0-RTT сразу за ClientHello, одним `write()`. Если ClientHello не влезает в один
сегмент, его последний сегмент содержит и начало early data. Пример (приложение Facebook, `edge-mqtt.facebook.com`): запись ClientHello 1568 байт,
всего 3112 байт в сегментах 1348 + 1348 + 416.

1. Первый сегмент начинает сборку: `reasm->size = TLSRecordLen()` = 1568.
2. Второй сегмент выходит за 1568, `ReasmFeed` возвращает `false` (`buffer overflow`).
3. `reasm_feed` пишет `reassemble session failed` и через `send_delayed` отпускает задержанные пакеты как есть.

ClientHello уходит целиком без desync. Это случай из комментария `UNSOLVED: if reasm is cancelled all packets except the last are passed as is
without lua desync`. На ретрансмиссии desync срабатывает, но DPI имя уже видел.

**Воспроизведение.** Своя утилита шлёт одним `write()` ClientHello заданной длины и за ним запись application data. Одни и те же аргументы nfqws2,
сборки отличаются только патчем. Ответил ли сервер (ServerHello или alert):

| ClientHello + хвост | arm64, без патча | arm64, с патчем | armv7, без патча | armv7, с патчем |
|---|---|---|---|---|
| 1568 + 1544 | 12/20 (≈760 мс, после ретрансмиссии) | 18/18 (≈200 мс) | 0/18 | 19/19 |
| 1568 + 0 | 20/20 | 20/20 | 19/19 | 18/18 |
| 664 + 760 (один сегмент) | 20/20 | 20/20 | 18/18 | 19/19 |

Это две разные сети и две разные стратегии, сравнивать можно только «без патча / с патчем». В `--debug` на armv7: без патча 18 из 37 сборок закончились
`reassemble session failed`, с патчем — ни одной.

**Предложение.** Не отменять сборку, а расширять буфер до конца пришедшего сегмента. Обрезать хвост нельзя: функции, которые после первого куска replay
отбрасывают остальные, отправляют только `reasm_data`, и early data из последнего сегмента потерялись бы до ретрансмиссии. С расширением Lua получает
ClientHello вместе с хвостом — так же, как сейчас бывает, когда всё помещается в один сегмент.

```diff
--- a/nfq2/conntrack.c
+++ b/nfq2/conntrack.c
@@ -427,8 +427,16 @@
 	if (szignore>=len) return true; // everyting is before the starting pos
 	szcopy = len - szignore;
 	neg_overlap -= szignore;
-	if ((reasm->size_present - neg_overlap + szcopy) > reasm->size)
-		return false; // buffer overflow
+	size_t need = reasm->size_present - neg_overlap + szcopy;
+	if (need > reasm->size)
+	{
+		// the last piece may carry data beyond the message : TLS 1.3 early data right after ClientHello
+		// keep it. lua desync functions drop replayed pieces and resend only what is in reasm
+		uint8_t *packet = realloc(reasm->packet, need);
+		if (!packet) return false;
+		reasm->packet = packet;
+		reasm->size = need;
+	}
 	// in case of seq overlap new data replaces old - unix behavior
 	memcpy(reasm->packet + reasm->size_present - neg_overlap, (const uint8_t*)payload + szignore, szcopy);
 	if (szcopy>neg_overlap)
```

QUIC не затронут: там перед `ReasmFeed` стоит `ReasmHasSpace`. Комментарий к `size` в `conntrack.h` («exactly size bytes») тогда стоит уточнить.

---

**Ответ на 4f73c047b (отправлен 24.12: https://github.com/bol-van/zapret2/issues/400#issuecomment-8023970091):**

Спасибо за быстрое исправление. Проверил v1.0.9 + 4f73c047b на Android arm64: с 0-RTT сборка больше не срывается, хвост сохраняется.

Но появился побочный эффект. `reasm_client_start` сравнивает `winsize_calc` с `sz`, а `sz` теперь всегда `TCP_MAX_REASM`, а не `TLSRecordLen()`. Если окно в
SYN,ACK меньше 16384, reasm не начинается вообще, даже без 0-RTT. Пример — habr.com, окно 5792, ClientHello 1568 байт:

`reasm cancelled because server window size 5792 is smaller than expected reasm size 16384`

20 из 20 соединений; на v1.0.9 на тех же запросах 0. Таких серверов мало: 1 из 140 проверенных.

Заодно для TLS перестала работать проверка `sz <= szMax` (unexpected large payload): обе величины теперь равны.

Может быть, сравнивать окно и максимум с `TLSRecordLen(dis->data_payload)`, а `TCP_MAX_REASM` использовать только как размер буфера?

**Ответ на a9db5ae5a (отправлен 24.12: https://github.com/bol-van/zapret2/issues/400#issuecomment-8025090507):**

Проверил v1.0.9 + 4f73c047b + a9db5ae5a на том же стенде: 59 сборок, ни одного срыва и ни одного отказа из-за окна, habr.com собирается, хвост 0-RTT на месте. Всё работает, спасибо!
Issue можно закрывать.
