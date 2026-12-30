# Имена из белого списка YOTA как запасные (30.12.2026, 13:31–13:48, 13T, YOTA; выход сегодня не сверял, накануне AS31133)

Список — https://www.yota.ru/whitelist (названия сервисов, доменов там нет; домены подобраны вручную, часть могла быть не той). Имена — `names.txt`.

## Знает ли фильтр имя (`qn.py`, MASQUE 162.159.198.2, порты 4443 и 8095, поток из 16 QUIC Initial, мимо обхода)
Два порта совпали полностью. 16 из 16 — имя знакомо, предела нет; 5 — незнакомо, поток обрывается на пятом пакете.
- **Знакомы:** ya.ru, ozon.ru, mail.ru, vk.com, www.google.com, bag.itunes.apple.com, www.gosuslugi.ru, dom.gosuslugi.ru, www.vtb.ru, alfabank.ru, www.gazprombank.ru, www.rzd.ru,
  trueconf.ru, kontur.ru, sbis.ru, 2gis.ru, tile2.maps.2gis.com, www.gismeteo.ru, www.wildberries.ru, www.avito.ru, samokat.ru, okko.tv, www.ivi.ru, **www.libreview.io** (FreeStyle Libre).
- **Незнакомы:** остальные CGM (icancgm, poctechcorp, syai, medtrum, yuwell, glutec), m-line, elta, medsi, mamadeti, nalog.gov.ru, cbr.ru, sbp.nspk.ru, mironline, moex, pochta, aeroflot,
  tutu, web.yota.ru, rustore, 1c, hh, lizaalert, 5ka, smotrim, kinopoisk, premier, 1tv, apteka.ru.

AWG на порту 4500: с apteka.ru и www.icancgm.com в I1 рукопожатия нет (0 из 2 у каждого), со знакомыми — есть всегда. Новые конфиги модуля уже с ya.ru.

## Потолок по UDP (`nm.sh`, свой AWG к 162.159.192.1:4500, имя в I1, окно 2,5 с; r-awg-1…4)
Держит только **vk.com: 1,1 / 3,2 / 3,0 / 2,9 Мбит/с**. У остальных знакомых 10–20, провалы в 13:37:48–13:38:06 были сразу на обоих туннелях (сеть).
www.libreview.io — 16,0 / 13,6 / 22,1 / 13,8; 2gis.ru — 15,2 / 2,0 (просадка сети) / 17,2 / 16,6; ya.ru — 12,4 / 17,9 / 8,8 / 18,1. bag.itunes.apple.com сегодня без потолка (12,7 и 15,5).

## Потолок по TCP (`tn.sh`, зеркало Яндекса с чужим именем в ClientHello, мимо обхода; r-tcp, r-tcp2, r-tcp3)
| | Мбит/с по прогонам |
|---|---|
| www.gosuslugi.ru | 21,5 24,5 19,8 21,4 8,1 26,9 |
| dom.gosuslugi.ru | 9,8 20,1 21,6 19,3 |
| 2gis.ru | 7,5 27,8 9,3 24,7 |
| tile2.maps.2gis.com | 12,7 20,8 23,9 18,8 |
| www.vtb.ru | 23,4 24,9 16,3 17,9 22,3 3,7 |
| alfabank.ru | 21,0 15,8 3,6 23,7 |
| www.google.com | 22,4 22,7 22,2 0,7 21,1 17,9 |
| mail.ru | 7,6 10,4 22,1 15,9 |
| okko.tv, www.ivi.ru, vk.com | 1,1–2,7 всегда |
| ya.ru | 18,5 0 2,8 2,6 2,6 2,6 |
| www.libreview.io | 17,0 1,8 2,3 2,5 2,6 2,7 |
| ozon.ru, www.wildberries.ru, www.avito.ru | первый прогон 22–23, дальше 1,8–3,8 |
| www.rzd.ru | 24,2 1,0 2,0 2,8 |

Второй прогон первого файла шёл двумя дорожками и делил канал. ya.ru, libreview, ozon и другие в первом прогоне были быстрыми, потом стабильно 2,3–2,8: почему включилось — не выяснено
(время или объём). Сервер один (Яндекс), на адресах Cloudflare потолок по TCP не проверялся.

## Вывод
- При белом списке имя не поможет: 11.11 список был по адресам, адреса WARP отвечали отказом с любым именем.
- Без белого списка запас для I1 и подделки MASQUE (UDP): `2gis.ru` и `www.libreview.io` — оба знакомы фильтру, потолка по UDP не видно. Для TCP — `2gis.ru`, `www.gosuslugi.ru`, `www.vtb.ru`.
- Замер одного дня; вечером и на мягком выходе не проверено. OVH с YOTA по TCP не открывается (адрес закрыт), стенд через него не годится.

## MASQUE: скорость живого туннеля по именам (`mqcap.sh`, 14:07–14:19, r-mqcap — порт 1701, r-mqcap2 — UDP 4443 и TCP 443)
usque на 13T, без страны выхода (HEL), окно 3 с, на каждом порту два круга, второй в обратном порядке. UDP — имя в подделке перед QUIC, TCP — имя HTTP/2. Мбит/с:

| Имя | UDP 1701 | UDP 4443 | TCP 1701 | TCP 443 |
|---|---|---|---|---|
| www.google.com | 35,4 19,0 | 22,2 20,2 | 11,3 29,2 | 30,0 46,6 |
| ya.ru | 8,6 22,8 | 24,9 12,8 | 40,1 25,1 | 26,9 5,6 |
| ozon.ru | 5,6 33,4 | 18,1 15,4 | 15,2 16,0 | 41,8 24,1 |
| 2gis.ru | 21,1 20,7 | 13,6 18,9 | 27,4 6,4 | 26,2 23,7 |
| www.libreview.io | 17,1 19,4 | 22,1 32,3 | 4,2 10,4 | 23,4 23,6 |
| www.apple.com | — | — | 10,4 29,1 | 28,6 13,9 |
| mail.ru | — | — | 8,8 16,5 | 20,5 17,2 |

Потолка ~2,5 Мбит/с нет ни у одного; разброс между кругами больше разницы между именами, выбирать лучшее по этим цифрам нельзя. Потолок по TCP у ya.ru, ozon.ru и libreview, что был
к зеркалу Яндекса, на адресах MASQUE не повторился. Рукопожатие TLS к 162.159.198.2 (`h2tls.sh`, порты 443 и 1701) — 6/6 у всех имён, и у имени Cloudflare (20.12 было 0/4).

Стенд: `curl --interface` с группой 3998 на 13T до Cloudflare не доходит (SYN на провод не выходит; похоже, перехват AdGuard) — для этих адресов брать uid и группу usque (`vtgid 3999 1000 3999`).

Внесено 30.12: 2gis.ru и www.libreview.io в конец `WARP_I1_ALTS`, `ZAPRET_MQ_FAKES` и перед `cf` в `WARP_MQ_H2SNIS`.
