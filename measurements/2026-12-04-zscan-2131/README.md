# 04.12 21:31 — подбор: «основная мертва»

Быстрый проход (73 стратегии, по алфавиту): у 10 подряд — rostelecom, simple_fake*, single_fake*, syndata,
universal_v12/13, vt_soft_crck, vt_soft_crck_clone — открылся только ya.ru (1–2 из 11, google.com тоже не открылся).
Сразу за ними vt_soft_crck_rnd — 9 из 11 (у vt_soft_crck отличие только tls_mod=rnd). z2r_rocket и z_attacker — 0, как
во всех подборах. rutracker.org (104.21.32.39) не открылся ни у кого: TLS есть, HTTP нет — адрес (как на стенде 20:13).
Сторож подбора записал «был сбой» (vpn_tether_zscan.wd).

Перепроверка 21:46 (recheck-2146.txt, varrep.sh, 4 круга × 7 сайтов × 2 ClientHello): vt_soft_crck, _rnd, _clone,
universal_v12, rnd_rep2_ts10k_noup — 56/56 у каждой. single_fake — 16/56 (не открывает Cloudflare, google.com и facebook,
YouTube открывает); в прошлых подборах — 10/11.

Вывод: несколько минут подбора пришлись на фазу ТСПУ, где не открывалось ничего, кроме .ru; алфавит поставил в неё блок
r…vt_soft_crck_clone. Что rnd «пережила» фазу, а не вышла после неё — не доказано (времени по стратегиям в результатах нет).
Стратегия не мертва. (rnd_rep2_ts10k_noup теперь vt_soft_crck_v6.) single_fake сейчас действительно не работает — отдельный вопрос.
