import sys,re
# сколько после появления tun ещё шли пакеты клиента и как долго хвост после kill-switch
for d in sys.argv[1:]:
    rd=lambda f:open(d+'/'+f,encoding='utf8',errors='replace').read().replace('\r','').splitlines()
    st=[l.split(' ',1) for l in rd('st')]; st=[(float(a),b) for a,b in st]
    for i in range(1,len(st)):
        if 'guard=0' in st[i-1][1] and 'guard=0' not in st[i][1]:
            g=st[i][0]; tap=[float(l.split()[0]) for l in rd('act') if re.match(r'\d+\.\d+ (tap|sh)',l) and float(l.split()[0])<g][-1]; tun=[a for a,b in st if 'туннель=1' in b and a>=tap][:1]
            last={}
            for l in rd('pcap.txt'):
                m=re.match(r'(\d+\.\d+) IP 10\.209[\d.]+ > ([\d.]+?)\.443: (.*)',l)
                if not m or m[2].startswith('8.8.'): continue
                t=float(m[1]); 
                if not tap<t<g+8: continue
                if re.search(r'Flags \[[FR]',m[3]): continue
                k=('посторонний' if m[2] in('143.198.248.7','104.18.27.120') else 'гонка')+(' UDP' if 'UDP' in m[3] else ' TCP'); last[k]=round(t-tap,2)
                if '[S]' in m[3]: last['новый SYN '+k]=round(t-tap,2)
            print(d[-3:],'нажатие 0; tun виден',round(tun[0]-tap,2) if tun else '-','; kill-switch виден',round(g-tap,2),'; последний пакет:',last)
