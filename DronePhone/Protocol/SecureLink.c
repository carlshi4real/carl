#include "SecureLink.h"
#include <string.h>
#include <limits.h>

static void put32(uint8_t *p, uint32_t n)
{ p[0]=(uint8_t)n; p[1]=(uint8_t)(n>>8); p[2]=(uint8_t)(n>>16); p[3]=(uint8_t)(n>>24); }
static uint32_t get32(const uint8_t *p)
{ return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
static void mac_block(const struct AES_ctx *a, uint8_t x[16], const uint8_t b[16])
{ unsigned i; for(i=0;i<16;i++) x[i]^=b[i]; AES_ECB_encrypt(a,x); }
static void ccm_mac(const struct AES_ctx *a, const uint8_t n[13],
                    const uint8_t h[9], const uint8_t p[15], uint8_t x[16])
{
    uint8_t b[16];
    memset(x,0,16); memset(b,0,16);
    b[0]=0x59; memcpy(b+1,n,13); b[15]=15; mac_block(a,x,b);
    memset(b,0,16); b[1]=9; memcpy(b+2,h,9); mac_block(a,x,b);
    memset(b,0,16); memcpy(b,p,15); mac_block(a,x,b);
}
static void stream(const struct AES_ctx *a, const uint8_t n[13], uint8_t counter, uint8_t b[16])
{ memset(b,0,16); b[0]=1; memcpy(b+1,n,13); b[15]=counter; AES_ECB_encrypt(a,b); }
void SL_CCM_Seal(const struct AES_ctx *a,const uint8_t n[13],const uint8_t h[9],
                 const uint8_t p[15],uint8_t out[23])
{
    uint8_t mac[16],b[16]; unsigned i;
    ccm_mac(a,n,h,p,mac); stream(a,n,0,b);
    for(i=0;i<8;i++) out[15+i]=mac[i]^b[i];
    stream(a,n,1,b); for(i=0;i<15;i++) out[i]=p[i]^b[i];
}
int SL_CCM_Open(const struct AES_ctx *a,const uint8_t n[13],const uint8_t h[9],
                const uint8_t in[23],uint8_t p[15])
{
    uint8_t tmp[15],mac[16],b[16]; unsigned i; volatile uint8_t diff=0;
    stream(a,n,1,b); for(i=0;i<15;i++) tmp[i]=in[i]^b[i];
    ccm_mac(a,n,h,tmp,mac); stream(a,n,0,b);
    for(i=0;i<8;i++) diff|=(uint8_t)(in[15+i]^mac[i]^b[i]);
    if(diff) { memset(tmp,0,sizeof(tmp)); return 0; }
    memcpy(p,tmp,15); memset(tmp,0,sizeof(tmp)); return 1;
}
static void nonce(uint8_t n[13], uint8_t type,uint32_t r,uint32_t d,uint32_t seq)
{ put32(n,r); put32(n+4,d); put32(n+8,seq); n[12]=type; }
static void seal(SL_Context *s,uint8_t type,uint32_t r,uint32_t d,uint32_t seq,
                 const uint8_t p[15],uint8_t out[32])
{
    uint8_t n[13]; out[0]=type; put32(out+1,r);
    put32(out+5,type==SL_WELCOME?d:seq);
    nonce(n,type,r,d,seq); SL_CCM_Seal(&s->aes,n,out,p,out+9);
}
static int open_packet(SL_Context *s,const uint8_t in[32],uint32_t d,uint32_t seq,uint8_t p[15])
{
    uint8_t n[13]; nonce(n,in[0],get32(in+1),d,seq);
    return SL_CCM_Open(&s->aes,n,in,in+9,p);
}
static int zero_payload(const uint8_t p[15])
{ unsigned i; uint8_t x=0; for(i=0;i<15;i++) x|=p[i]; return x==0; }
static int valid_control(const uint8_t p[15])
{
    unsigned i;
    if(p[0]!=0x10 && p[0]!=0x11) return 0;
    for(i=1;i<5;i++) if((int8_t)p[i]<-100 || (int8_t)p[i]>100) return 0;
    if(p[5]>12) return 0;
    for(i=6;i<15;i++) if(p[i]) return 0;
    return 1;
}
int SL_Init(SL_Context *s,const uint8_t key[16],uint32_t boot)
{
    memset(s,0,sizeof(*s));
    if(!boot) return 0;
    AES_init_ctx(&s->aes,key); s->local_boot=boot; s->ready=1; return 1;
}
int SL_RemoteBuild(SL_Context *s,const uint8_t control[6],uint8_t out[32])
{
    uint8_t p[15]={0};
    if(!s->ready) return 0;
    if(!s->bound) { seal(s,SL_HELLO,s->local_boot,0,0,p,out); return 1; }
    memcpy(p,control,6);
    if(!valid_control(p) || s->tx_sequence==UINT32_MAX) return 0;
    ++s->tx_sequence;
    seal(s,SL_CONTROL,s->local_boot,s->drone_boot,s->tx_sequence,p,out); return 1;
}
int SL_DroneReceive(SL_Context *s,const uint8_t in[32],int stopped,
                    uint8_t control[6],uint8_t reply[32])
{
    uint8_t p[15],z[15]={0}; uint32_t r=get32(in+1),seq=get32(in+5);
    if(!s->ready || !r) return 0;
    if(in[0]==SL_HELLO) {
        /* A duplicate HELLO may resend the identical WELCOME, but NEVER resets counters. */
        if(seq || !open_packet(s,in,0,0,p) || !zero_payload(p)) return 0;
        if(s->bound && r!=s->remote_boot && (!stopped || r<s->remote_boot)) return 0;
        if(!s->bound && !stopped) return 0;
        if(!s->bound || r!=s->remote_boot) {
            s->remote_boot=r; s->drone_boot=s->local_boot;
            s->rx_sequence=0; s->telemetry_sequence=0; s->bound=1;
        }
        seal(s,SL_WELCOME,r,s->drone_boot,0,z,reply); return 2;
    }
    if(in[0]!=SL_CONTROL || !s->bound || r!=s->remote_boot || !seq || seq<=s->rx_sequence) return 0;
    if(!open_packet(s,in,s->drone_boot,seq,p) || !valid_control(p)) return 0;
    s->rx_sequence=seq; memcpy(control,p,6); return 1;
}
int SL_DroneTelemetry(SL_Context *s,const uint8_t p[15],uint8_t out[32])
{
    if(!s->ready || !s->bound || !s->rx_sequence || s->rx_sequence<=s->telemetry_sequence) return 0;
    s->telemetry_sequence=s->rx_sequence;
    seal(s,SL_TELEMETRY,s->remote_boot,s->drone_boot,s->rx_sequence,p,out); return 1;
}
int SL_RemoteReceive(SL_Context *s,const uint8_t in[32],uint8_t data[15])
{
    uint8_t p[15]; uint32_t seq=get32(in+5);
    if(!s->ready || get32(in+1)!=s->local_boot) return 0;
    if(in[0]==SL_WELCOME) {
        if(s->bound || !seq || !open_packet(s,in,seq,0,p) || !zero_payload(p)) return 0;
        s->drone_boot=seq; s->bound=1; return 2;
    }
    if(in[0]!=SL_TELEMETRY || !s->bound || !seq || seq>s->tx_sequence || seq<=s->rx_sequence) return 0;
    if(!open_packet(s,in,s->drone_boot,seq,p)) return 0;
    s->rx_sequence=seq; memcpy(data,p,15); return 1;
}
