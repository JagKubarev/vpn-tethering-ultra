// ClientHello заданной длины (запись TLS целиком) и сразу за ним хвост «0-RTT» одним write(), как у приложений Meta.
// chtail IP имя порт_источника длина_записи длина_хвоста -> hello (ответил сервер) | alert | http (заглушка) | rst | молчит
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static unsigned char b[8192]; static int n;
static void u8(int v){b[n++]=v;} static void u16(int v){u8(v>>8);u8(v&255);}
static void rnd(int l){int f=open("/dev/urandom",O_RDONLY); read(f,b+n,l); close(f); n+=l;}
static void raw(const char*s,int l){memcpy(b+n,s,l);n+=l;}
int main(int c,char**v){
 if(c<6)return 2; const char*h=v[2]; int hl=strlen(h),rec=atoi(v[4]),tail=atoi(v[5]);
 u8(0x16);u16(0x301);u16(rec-5);u8(1);u8(0);u16(rec-9);u16(0x303);rnd(32);u8(32);rnd(32);
 u16(6);u16(0x1301);u16(0x1302);u16(0x1303);u8(1);u8(0);int e=n;u16(0);
 u16(0);u16(hl+5);u16(hl+3);u8(0);u16(hl);raw(h,hl);
 u16(43);u16(3);u8(2);u16(0x304);
 u16(10);u16(4);u16(2);u16(29);
 u16(13);u16(10);u16(8);u16(0x403);u16(0x804);u16(0x401);u16(0x503);
 u16(51);u16(38);u16(36);u16(29);u16(32);rnd(32);
 int p=rec-n-4; if(p<0)return 2; u16(21);u16(p);n+=p; int el=n-e-2; b[e]=el>>8;b[e+1]=el&255;
 if(tail>5){u8(0x17);u16(0x303);u16(tail-5);rnd(tail-5);}
 int s=socket(AF_INET,SOCK_STREAM,0),one=1; setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
 struct sockaddr_in l={0},d={0}; l.sin_family=AF_INET; l.sin_port=htons(atoi(v[3])); if(bind(s,(void*)&l,sizeof l)){puts("bind");return 1;}
 struct timeval t={3,0}; setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t); setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
 d.sin_family=AF_INET; d.sin_port=htons(443); inet_pton(AF_INET,v[1],&d.sin_addr);
 if(connect(s,(void*)&d,sizeof d)){puts("нет-tcp");return 1;}
 struct timeval a,z; gettimeofday(&a,0); if(write(s,b,n)!=n){puts("write");return 1;}
 unsigned char r[16]; int k=recv(s,r,sizeof r,0); int er=errno; gettimeofday(&z,0);
 double ms=(z.tv_sec-a.tv_sec)*1e3+(z.tv_usec-a.tv_usec)/1e3;
 printf("%s %.0f\n",k<=0?(k==0?"закрыл":er==ECONNRESET?"rst":"молчит"):r[0]==0x16?"hello":r[0]==0x15?"alert":r[0]=='H'?"http":"другое",ms); return 0;}
