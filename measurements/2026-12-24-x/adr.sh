# adr.sh (запускать через vtgid 3999 — мимо AdGuard: root он перехватывает, и SYN 0,00 с) — все адреса имён X (A от 8.8.8.8 и 8.8.4.4, по 3 раза) + свежий TLS к каждому по 6 раз (через обход, как приложение); код|SYN|TLS|всё
T=/data/local/tmp/vtadr; mkdir -p $T; cd $T || exit 1; rm -f o.* a.*; ca=/apex/com.android.conscrypt/cacerts
for n in x.com api.x.com api.twitter.com twitter.com mobile.twitter.com abs.twimg.com pbs.twimg.com video.twimg.com ton.twimg.com upload.x.com upload.twitter.com chat-ws.x.com probe.twitter.com t.co grok.com ads-api.x.com; do (
 for r in 1 2 3; do for s in 8.8.8.8 8.8.4.4; do curl -s -m 6 --capath $ca "https://$s/resolve?name=$n&type=A"; done; done | grep -oE '"data":"[0-9.]+"' | grep -oE '[0-9]+\.[0-9.]+' | sort -u > a.$n
 while read a; do for i in 1 2 3 4 5 6; do curl -s -o /dev/null -m 8 --capath $ca --resolve $n:443:$a -w "$n $a %{http_code} %{time_connect} %{time_appconnect} %{time_total}\n" https://$n/; sleep 0.3; done; done < a.$n > o.$n ) & done; wait
cat o.* | awk '{k=$1" "$2; n[k]++; if($5>0){ok[k]++; if($4>c[k])c[k]=$4; if($5>t[k])t[k]=$5; s[k]+=$5}; h[k]=h[k]" "$3} END{for(k in n)printf "%-40s TLS %d/%d  худший SYN %.2f  TLS средн %.2f худш %.2f  коды%s\n",k,ok[k],n[k],c[k],ok[k]?s[k]/ok[k]:0,t[k],h[k]}' | sort
rm -f o.* a.*
