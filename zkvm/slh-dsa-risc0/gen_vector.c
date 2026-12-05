#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void hex(const char*n,const uint8_t*b,size_t l){printf("%s=",n);for(size_t i=0;i<l;i++)printf("%02x",b[i]);printf("\n");}
int main(int argc,char**argv){
 OQS_SIG*s=OQS_SIG_new("SLH_DSA_PURE_SHA2_128S");
 if(!s){fprintf(stderr,"no alg\n");return 1;}
 uint8_t msg[32]={0};
 const char*h="bd921e9db745151125114294a206e4985fc2b446a8cceb486c56e1fe994ba387";
 for(int i=0;i<32;i++){unsigned v;sscanf(h+2*i,"%2x",&v);msg[i]=v;}
 uint8_t*pk=malloc(s->length_public_key),*sk=malloc(s->length_secret_key),*sig=malloc(s->length_signature);size_t sl;
 OQS_SIG_keypair(s,pk,sk);
 OQS_SIG_sign(s,sig,&sl,msg,32,sk);
 printf("verify=%d siglen=%zu\n",OQS_SIG_verify(s,msg,32,sig,sl,pk),sl);
 hex("pk",pk,s->length_public_key);hex("msg",msg,32);hex("sig",sig,sl);
 return 0;}
