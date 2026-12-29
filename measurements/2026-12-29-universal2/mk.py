P="--payload=tls_client_hello "; T=":tcp_ts=-10000:fool=fool_nots"; Q=":tcp_seq=-10000"
MD=" --lua-desync=multidisorder:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"; MS=" --lua-desync=multisplit:pos=midsld"
f=lambda b:f"--lua-desync=fake:blob={b}{T} --lua-desync=fake:blob={b}{Q} "
L=f"--lua-desync=vt_long_hello:blob=tls_max:len=4000{T}:repeats=2"; pad=lambda x="":f"--lua-desync=vt_pad:blob=tls_max{x}{T}:repeats=2"
bd=lambda h:f" --payload=all --lua-desync=vt_bound:hdr={h}{T}:repeats=2"
MK="--lua-desync=vt_mark "
V={"П3":P+L+MS,"П1":P+f("tls_max")+f("stun_fake")+MD,
"pad":P+pad()+MS,"pad17":P+pad()+MS+bd("1703034000"),"pad16":P+pad()+MS+bd("1603010fa0"),
"hs8":P+pad(":hs=7991")+MS+bd("1603010fa0"),"hs16":P+pad(":hs=15000")+MS+bd("1603010fa0"),"hs64":P+pad(":hs=60000")+MS+bd("1603010fa0"),
"L17":P+MK+L+MS+bd("1703034000"),"Lfrag":P+MK+L+MS+" --payload=all --lua-desync=vt_bound:frag","padfrag":P+pad()+MS+" --payload=all --lua-desync=vt_bound:frag"}
R=lambda x:f" --payload=all --lua-desync=vt_bound:{x}{T}:repeats=2"
V.update({"reS":P+pad()+MS+R("re=start"),"reSc":P+pad()+MS+R("re=start:blob=tls_max"),"reH":P+pad()+MS+R("re=here"),"reHc":P+pad()+MS+R("re=here:blob=tls_max"),
"L+T":P+L+" --lua-desync=fake:blob=tls_max"+Q+MS})
import sys
open("s2","w",encoding="utf8",newline="\n").write("".join(f"{k}|{V[k]}\n" for k in "П3 reS reSc reH reHc pad16 hs16".split()))
open("s3","w",encoding="utf8",newline="\n").write("".join(f"{k}|{V[k]}\n" for k in "П3 pad16 pad17 hs16".split()))
open("s1","w",encoding="utf8",newline="\n").write("".join(f"{k}|{V[k]}\n" for k in "П3 П1 pad pad17 pad16 hs8 hs16 hs64 L17 Lfrag".split()))

V.update({"ord":P+pad()+MS+R("ord"),"П1frag":P+MK+f("tls_max")+f("stun_fake")+MD+" --payload=all --lua-desync=vt_bound:frag"})
for n in (700,1200,2000,3000): V[f"p{n}"]=P+f"--lua-desync=vt_pad:blob=tls_max:len={n}{T}:repeats=2"+MS
for n in (700,1200): V[f"L{n}"]=P+f"--lua-desync=vt_long_hello:blob=tls_max:len={n}{T}:repeats=2"+MS
w=lambda fn,l:open(fn,"w",encoding="utf8",newline="\n").write("".join(f"{k}|{V[k]}\n" for k in l.split()))
w("s2","П3 reS reSc reH reHc ord П1frag"); w("s4","П1 p700 p1200 p2000 p3000 L700 L1200")
H=P+f("b_http")+f("tls_max")+MD
V.update({"П2":H,"TLS":P+f("tls_max")+MD,"md5":P+f"--lua-desync=fake:blob=tls_max:tcp_md5:fool=fool_nots:repeats=2"+MD,"4pda":P+f("tls_4pda")+f("stun_fake")+MD,
"hfs":P+f("tls_max")+f"--lua-desync=hostfakesplit:host=ya.ru:repeats=2{T}","TSHT":P+f("tls_max")+f("stun_fake")+f("b_http")+MD,"TLS+S":P+f("tls_max")+MS,
"L+Tq":P+L+" --lua-desync=fake:blob=tls_max"+Q+MD,"L+Sq":P+L+" --lua-desync=fake:blob=stun_fake"+Q+MD,"T+L":P+f("tls_max")+L+MD})
w("s5","П3 П1 П2 TLS md5 4pda hfs TSHT L+Tq L+Sq"); w("s6","П3 П1 pad pad17 pad16 hs16 reS ord L+Tq L+Sq")
for k,x in dict(eS="re=start:blob=tls_max",eH="re=here:blob=tls_max",eU="re=here:blob=stun_fake",eW="re=here:blob=b_http",eP="re=start",eSU="re=start:blob=stun_fake").items(): V[k]=P+pad()+MS+R("early:"+x)
w("s7","П3 eS eH eU eW eP eSU"); w("s8","П3 П1")
W=lambda n:f"--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize={n}:scale=1 "
V.update({"П3w1":W(1)+P+L+MS,"П3w2":W(2)+P+L+MS,"П3w40":W(40)+P+L+MS,"П1w1":W(1)+V["П1"],"wpad16":W(1)+V["pad16"],"weS":W(1)+V["eS"],"weH":W(1)+V["eH"]})
w("s9","П3 П1 П3w1 П1w1"); w("s10","П3w1 П3w2 П3w40 wpad16 П1 weS weH")
LN=lambda n,b="blob=tls_max:":f"--lua-desync=vt_long_hello:{b}len=4000{T}:repeats={n}"
V.update({"r1":P+LN(1),"r1s":P+LN(1)+MS,"r4s":P+LN(4)+MS,"r8s":P+LN(8)+MS,"own":P+LN(1,""),"П3req":f"--out-range=a --payload=all --lua-desync=vt_wssize_ramp:wsize=1:scale=1:req=32768 "+P+L+MS})
w("s11","П3 r1 r1s r4s r8s own П3req")
V["без"]="--lua-desync=pass"
w("s14","П3 без П1")
EV=lambda x:f" --payload=all --lua-desync=vt_every:{x}{T}:repeats=2"
V.update({"L4pda":P+"--lua-desync=vt_long_hello:blob=tls_4pda:len=4000"+T+":repeats=2"+MS,"Lhfs":P+L+f" --lua-desync=hostfakesplit:host=ya.ru:repeats=2{T}",
"ev16":P+L+MS+EV("hdr=1603010fa001000f9c0303"),"ev17":P+L+MS+EV("hdr=1703030100"),"ev0":P+L+MS+EV("hdr=00000000"),"cut":P+L+MS+" --payload=all --lua-desync=vt_every:cut=20",
"L1500":P+f"--lua-desync=vt_long_hello:blob=tls_max:len=1500{T}:repeats=2"+MS,"Lmd5":P+"--lua-desync=vt_long_hello:blob=tls_max:len=4000:tcp_md5:fool=fool_nots:repeats=2"+MS,"w1cut":W(1)+P+L+MS+" --payload=all --lua-desync=vt_every:cut=20"})
w("s15","П3 L4pda Lhfs ev16 ev17 ev0 cut L1500 Lmd5 w1cut")
SA=lambda x="":f"--payload=empty --lua-desync=synack:repeats=2{x} "
CL=lambda x:f" --payload=all --lua-desync=vt_close:{x}:repeats=2"
V.update({"saП3":SA()+V["П3"],"sa7П3":SA(":ip_ttl=7")+V["П3"],"saП1":SA()+V["П1"],"saП3w1":SA()+V["П3w1"],"rst8":V["П3"]+CL("fl=rst:ip_ttl=8"),"fin8":V["П3"]+CL("fl=fin,ack:ip_ttl=8"),"rstTs":V["П3"]+CL("fl=rst,ack:tcp_ts=-10000"),"finTs":V["П3"]+CL("fl=fin,ack:tcp_ts=-10000"),"syn8":V["П3"]+CL("fl=syn:ip_ttl=8")})
w("s16","П3 saП3 sa7П3 saП1 saП3w1 rst8 fin8 rstTs finTs syn8")
w("s17","П3 П1 pad17 Lhfs")
# волна Google 29.12, 18:19: имя или заготовка первой TLS-подделки (g — подделка с подменой имени)
g=lambda b,n="":(lambda m:f"--lua-desync=fake:blob={b}{m}{T} --lua-desync=fake:blob={b}{m}{Q} ")(f":tls_mod=sni={n}" if n else "")
V.update({"4pda1":P+g("tls_4pda")+MD,"max=4pda":P+g("tls_max","4pda.to")+f("stun_fake")+MD,"4pda=one":P+g("tls_4pda","www.onetrust.com")+f("stun_fake")+MD,
"max=ya":P+g("tls_max","ya.ru")+f("stun_fake")+MD,"max=goog":P+g("tls_max","www.google.com")+f("stun_fake")+MD})
w("gs3","П3 П1 4pda 4pda1 max=4pda 4pda=one max=ya")
w("gs4","П1 4pda max=4pda 4pda=one max=ya max=goog 4pda1"); w("gs0","П1 П3")
V.update({"HTTP+4":P+f("b_http")+g("tls_4pda")+MD,"4pda+H":P+g("tls_4pda")+f("b_http")+MD,"STUN4":P+f("stun_fake")+g("tls_4pda")+MD})
w("gs5","П1 4pda 4pda1 П2 П3 4pda+H HTTP+4")
w("gs6","П1 4pda max=4pda 4pda1 П2")
# подделка с TTL 8 до сервера не доходит: что от ТСПУ, а что от сервера
t8=lambda n:"".join(f"--lua-desync=fake:blob=tls_max:tls_mod=sni={n}:ip_ttl=8{x} " for x in (T,Q))
V.update({"one8":P+t8("www.onetrust.com")+MD,"4pda8":P+t8("4pda.to")+MD})
for n in ("ya.ru","www.google.com","dzen.ru","mail.ru","ozon.ru","www.sferum.ru","www.hetzner.com","rutracker.org","habr.com"): V["n="+n]=P+g("tls_max",n)+f("stun_fake")+MD
w("gs7","П1 max=4pda one8 4pda8"); w("gs8","П1 n=ya.ru n=dzen.ru n=ozon.ru n=www.google.com n=www.hetzner.com n=habr.com")
w("gsg","П1 4pda П2")
# строгий выход, вечер 29.12: имя для Google и третий приём с малым окном на закрытых по IP
w("gsg","П3 П1 4pda П2"); w("s20","П3 П1 П3w1 П3w2 П3w40 П3req")
w("s21","П3 П1 П3w1")
