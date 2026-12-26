# mssrun.sh КРУГОВ файл "варианты" [pcap] — стойки из списка модуля (YOTA), имя googlevideo, /generate_204, варианты разом
export D=/data/local/tmp/mssb N=$1 OUT=$2 VARS="$3" PCAP=$4 PAR=5 TO=${TO:-4} H=rr1---sn-5go7yner.googlevideo.com
export RACKS="${RK:-173.194.151.69 173.194.160.163 173.194.164.210 173.194.164.245 74.125.104.199 74.125.108.101 74.125.110.138 74.125.111.117 74.125.154.197 74.125.99.101 74.125.13.132 173.194.6.137 173.194.18.138}"
date +%T; timeout 95 sh $D/fr.sh
iptables -t mangle -S | grep -cE 'gid-owner 39[67]'
awk '$1=="R"{n[$3]++; if($5=="204"){o[$3]++; s[$3]=s[$3]" "$7}} END{for(k in n){m=split(s[k],a," "); for(i=1;i<=m;i++)for(j=i+1;j<=m;j++)if(a[j]<a[i]){t=a[i];a[i]=a[j];a[j]=t}; printf "%-10s ответили %d из %d, TLS медиана %s\n",k,o[k],n[k],a[int((m+1)/2)]}}' $D/$OUT | sort
