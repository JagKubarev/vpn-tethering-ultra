// Щуп «проходит ли TCP к закрытому адресу»: формы SYN и пакеты без SYN, сырьём через AF_PACKET (мимо netfilter, defrag и AdGuard).
// synp <iface> <src> <base> <reps> <port> ip...        — таблица «форма × адрес»: SA = SYN-ACK, R = RST, U/T = ICMP
// synp <iface> <src> <base> ttl <port> ip...           — по хопам: SYN, ACK, UDP, ICMP
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <sys/socket.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
static int S; static struct sockaddr_ll L; static u32 SRC; static u16 IDN = 4000;
static u32 sum(const void *p, int n, u32 s){ const u8 *b=p; for(;n>1;n-=2,b+=2) s+=(b[0]<<8)|b[1]; if(n) s+=b[0]<<8; return s; }
static u16 fin(u32 s){ while(s>>16) s=(s&0xffff)+(s>>16); return ~s; }
static long ms(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (t.tv_sec%1000000)*1000L+t.tv_nsec/1000000; }
enum { FIN=1,SYN=2,RST=4,PSH=8,ACK=16,URG=32,ECE=64,CWR=128 };
static struct { int ttl,tos,evil,ipopt,frag,rev,bad; } O;
static void ipsend(u32 dst,int proto,const u8 *pl,int n){
  int hl=20+(O.ipopt?4:0), off=0, parts=0; static u8 b[4][1600]; int bl[4]; u16 id=IDN++;
  do { int c=n-off, mf=0; if(O.frag && parts==0 && O.frag<n){ c=O.frag; mf=1; }
    u8 *p=b[parts]; memset(p,0,hl); p[0]=0x40|(hl/4); p[1]=O.tos; int t=hl+c; p[2]=t>>8; p[3]=t; p[4]=id>>8; p[5]=id;
    int fo=off/8; p[6]=(mf?0x20:0)|(O.frag?0:0x40)|(O.evil?0x80:0)|(fo>>8); p[7]=fo; p[8]=O.ttl?O.ttl:64; p[9]=proto;
    memcpy(p+12,&SRC,4); memcpy(p+16,&dst,4);
    if(O.ipopt==1) memset(p+20,1,4); if(O.ipopt==2){ p[20]=0x94; p[21]=4; }
    u16 s=fin(sum(p,hl,0)); p[10]=s>>8; p[11]=s; memcpy(p+hl,pl+off,c); bl[parts++]=t; off+=c; } while(off<n);
  for(int i=0;i<parts;i++){ int k=O.rev?parts-1-i:i; if(sendto(S,b[k],bl[k],0,(void*)&L,sizeof L)<0) perror("send"); }
}
static void tcp(u32 dst,int sp,int dp,u32 seq,u32 ack,int fl,int opts,int dlen,int res){
  u8 p[256]; memset(p,0,sizeof p); int ol=0; p[0]=sp>>8;p[1]=sp;p[2]=dp>>8;p[3]=dp; u32 a=htonl(seq); memcpy(p+4,&a,4); a=htonl(ack); memcpy(p+8,&a,4);
  p[13]=fl; p[14]=0xff; p[15]=0xff; u8 *o=p+20;
  if(opts){ u8 q[]={2,4,5,0x50,4,2,8,10,0,1,2,3,0,0,0,0,1,3,3,8}; memcpy(o,q,20); ol=20; }
  if(opts==2){ o[20]=19;o[21]=18; memset(o+22,0x5a,16); o[38]=1;o[39]=1; ol=40; }
  p[12]=((20+ol)/4)<<4|res; int n=20+ol; for(int i=0;i<dlen;i++) p[n+i]='A'+i%26; n+=dlen;
  u32 s=sum(&SRC,4,0); s=sum(&dst,4,s); s+=6+n; s=fin(sum(p,n,s)); if(O.bad) s^=0x1234; p[16]=s>>8;p[17]=s; ipsend(dst,6,p,n);
}
static void udp(u32 dst,int sp,int dp,int n){ u8 p[600]; memset(p,0x40,sizeof p); int t=8+n; p[0]=sp>>8;p[1]=sp;p[2]=dp>>8;p[3]=dp;p[4]=t>>8;p[5]=t;p[6]=p[7]=0;
  u32 s=sum(&SRC,4,0); s=sum(&dst,4,s); s+=17+t; s=fin(sum(p,t,s)); p[6]=s>>8;p[7]=s; ipsend(dst,17,p,t); }
static void icmp(u32 dst,int id){ u8 p[40]; memset(p,0x33,40); p[0]=8;p[1]=p[2]=p[3]=0;p[4]=id>>8;p[5]=id;p[6]=0;p[7]=1; u16 s=fin(sum(p,40,0)); p[2]=s>>8;p[3]=s; ipsend(dst,1,p,40); }
#define TT(x) do{ O.ttl=NEAR; x; O.ttl=0; }while(0)
static int NEAR=7;
static const char *V[]={"syn","syn-без-опций","synack7+syn","synack+syn","synack7+1с+syn","ack7+syn","rst7+syn","rstack7+syn","syn7-чужой-seq+syn","syn+данные","syn-ece-cwr","syn-psh","syn-urg","syn-fin","syn-reserved","syn-evil","frag8","frag24","frag8-обратно","ipopt-nop","ipopt-ra","sport-низкий","sport443","sport179","tos-b8","syn-md5opt","syn-ttl255","finack7+syn","данные7+syn","syn-badsum+syn","ТОЛЬКО-ack","ТОЛЬКО-synack","ТОЛЬКО-данные","ТОЛЬКО-finack","udp","icmp",0};
static void go(int v,u32 d,int sp,int dp,int phase){
  u32 q=0x11000000u+sp*977u; memset(&O,0,sizeof O);
  if(phase==1){ if(v==4) tcp(d,sp,dp,q,0,SYN,1,0,0); return; }
  switch(v){
  case 0: tcp(d,sp,dp,q,0,SYN,1,0,0); break; case 1: tcp(d,sp,dp,q,0,SYN,0,0,0); break;
  case 2: TT(tcp(d,sp,dp,q-1,0x5000,SYN|ACK,1,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 3: tcp(d,sp,dp,q-1,0x5000,SYN|ACK,1,0,0); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 4: TT(tcp(d,sp,dp,q-1,0x5000,SYN|ACK,1,0,0)); break;
  case 5: TT(tcp(d,sp,dp,q,0x5000,ACK,0,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 6: TT(tcp(d,sp,dp,q,0,RST,0,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 7: TT(tcp(d,sp,dp,q,0x5000,RST|ACK,0,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 8: TT(tcp(d,sp,dp,q-70000,0,SYN,1,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 9: tcp(d,sp,dp,q,0,SYN,1,60,0); break; case 10: tcp(d,sp,dp,q,0,SYN|ECE|CWR,1,0,0); break;
  case 11: tcp(d,sp,dp,q,0,SYN|PSH,1,0,0); break; case 12: tcp(d,sp,dp,q,0,SYN|URG,1,0,0); break;
  case 13: tcp(d,sp,dp,q,0,SYN|FIN,1,0,0); break; case 14: tcp(d,sp,dp,q,0,SYN,1,0,0x0e); break;
  case 15: O.evil=1; tcp(d,sp,dp,q,0,SYN,1,0,0); break; case 16: O.frag=8; tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 17: O.frag=24; tcp(d,sp,dp,q,0,SYN,1,0,0); break; case 18: O.frag=8;O.rev=1; tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 19: O.ipopt=1; tcp(d,sp,dp,q,0,SYN,1,0,0); break; case 20: O.ipopt=2; tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 21: case 22: case 23: case 0x99: tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 24: O.tos=0xb8; tcp(d,sp,dp,q,0,SYN,1,0,0); break; case 25: tcp(d,sp,dp,q,0,SYN,2,0,0); break;
  case 26: O.ttl=255; tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 27: TT(tcp(d,sp,dp,q,0x5000,FIN|ACK,0,0,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 28: TT(tcp(d,sp,dp,q,0x5000,PSH|ACK,0,60,0)); usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 29: O.bad=1; tcp(d,sp,dp,q-9,0x5000,SYN|ACK,1,0,0); O.bad=0; usleep(3000); tcp(d,sp,dp,q,0,SYN,1,0,0); break;
  case 30: tcp(d,sp,dp,q,0x5000,ACK,0,0,0); break; case 31: tcp(d,sp,dp,q,0x5000,SYN|ACK,1,0,0); break;
  case 32: tcp(d,sp,dp,q,0x5000,PSH|ACK,0,60,0); break; case 33: tcp(d,sp,dp,q,0x5000,FIN|ACK,0,0,0); break;
  case 34: udp(d,sp,dp,40); break; case 35: icmp(d,sp); break; }
}
struct pr { u32 d; int sp; short v,ip,ttl,rep; char r[12]; u32 hop; long t,rt; } P[8000]; static int NP;
static void hit(u32 d,int sp,const char *r,u32 hop){ for(int i=0;i<NP;i++) if(P[i].d==d&&P[i].sp==sp){ if(!strstr(P[i].r,r)&&strlen(P[i].r)<9) strcat(P[i].r,r); if(!P[i].hop){P[i].hop=hop;P[i].rt=ms()-P[i].t;} return; } }
static void rx(int wait){ long e=ms()+wait; u8 b[2048]; struct pollfd f={S,POLLIN,0};
  for(;;){ long w=e-ms(); if(w<0) return; if(poll(&f,1,w)<=0) return; struct sockaddr_ll a; socklen_t al=sizeof a; int n=recvfrom(S,b,sizeof b,0,(void*)&a,&al);
    if(n<28||a.sll_pkttype==PACKET_OUTGOING) continue; int h=(b[0]&15)*4; u32 s; memcpy(&s,b+12,4); u8 *t=b+h;
    if(b[9]==6){ int fl=t[13]; hit(s,t[2]<<8|t[3],(fl&RST)?"R":(fl&(SYN|ACK))==(SYN|ACK)?"SA":"a",s); }
    else if(b[9]==17) hit(s,t[2]<<8|t[3],"u",s);
    else if(b[9]==1){ if(t[0]==0) hit(s,t[4]<<8|t[5],"P",s);
      else if((t[0]==11||t[0]==3)&&n>=h+8+28){ u8 *q=t+8; int qh=(q[0]&15)*4; u32 d; memcpy(&d,q+16,4); u8 *k=q+qh; int sp=q[9]==1?(k[4]<<8|k[5]):(k[0]<<8|k[1]); char z[4]={t[0]==11?'T':'U',0}; if(t[0]==3){z[1]='0'+t[1]%10;} hit(d,sp,z,s); } } } }
int main(int c,char **v){
  if(c<7) return 1; setvbuf(stdout,0,_IOLBF,0); if(getenv("NEAR")) NEAR=atoi(getenv("NEAR"));
  S=socket(AF_PACKET,SOCK_DGRAM,htons(ETH_P_IP)); memset(&L,0,sizeof L); L.sll_family=AF_PACKET; L.sll_protocol=htons(ETH_P_IP); L.sll_ifindex=if_nametoindex(v[1]);
  if(S<0||bind(S,(void*)&L,sizeof L)<0){ perror("packet"); return 1; }
  SRC=inet_addr(v[2]); int base=atoi(v[3]), dp=atoi(v[5]), low=100;
  if(!strcmp(v[4],"ttl")){
    const char *K[]={"SYN","ACK","UDP","ICMP"};
    for(int a=6;a<c;a++) for(int k=0;k<4;k++) for(int t=1;t<=20;t++){ struct pr *p=&P[NP++]; p->d=inet_addr(v[a]);p->sp=base+NP;p->v=k;p->ip=a;p->ttl=t;p->t=ms(); memset(&O,0,sizeof O); O.ttl=t;
      u32 q=p->sp*977u; if(k==0)tcp(p->d,p->sp,dp,q,0,SYN,1,0,0); if(k==1)tcp(p->d,p->sp,dp,q,1,ACK,0,0,0); if(k==2)udp(p->d,p->sp,dp,40); if(k==3)icmp(p->d,p->sp); rx(25); }
    rx(3000);
    for(int i=0;i<NP;i++){ if(i%20==0) printf("\n%s %s:",v[P[i].ip],K[P[i].v]); struct in_addr h={P[i].hop}; if(P[i].r[0]) printf(" %d=%s:%s",P[i].ttl,P[i].r,P[i].r[0]=='T'?inet_ntoa(h):"цель"); else printf(" %d=-",P[i].ttl); } puts(""); return 0; }
  int reps=atoi(v[4]);
  for(int r=0;r<reps;r++) { int n0=NP;
    for(int x=0;V[x];x++) for(int a=6;a<c;a++){ struct pr *p=&P[NP++]; p->d=inet_addr(v[a]); p->v=x;p->ip=a;p->rep=r;p->t=ms();
      p->sp= x==21?low++ : x==22?443 : x==23?179 : base+NP; if((x==22||x==23)&&r){ NP--; continue; } go(x,p->d,p->sp,dp,0); rx(12); }
    rx(1000); for(int i=n0;i<NP;i++) if(P[i].v==4) go(4,P[i].d,P[i].sp,dp,1);
    rx(2500); }
  for(int x=0;V[x];x++){ printf("%-20s",V[x]); for(int a=6;a<c;a++){ printf(" | "); for(int i=0;i<NP;i++) if(P[i].v==x&&P[i].ip==a) printf("%s ",P[i].r[0]?P[i].r:"-"); } puts(""); }
}
