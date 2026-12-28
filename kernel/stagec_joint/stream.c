// SPDX-License-Identifier: GPL-2.0
#include "stream.h"
int stream_slice(sc_u64 pos,unsigned long remaining,struct stream_slice *s)
{
 unsigned int i;sc_u64 base=0;
 if(pos>=STREAM_BYTES || !remaining)return 0;
 for(i=0;i<SC_BLOCKS;i++) {
  sc_u64 cap=sc_requests[i].pages*SC_PAGE;
  if(pos-base<cap) {
   sc_u64 local=pos-base,room=SC_PAGE-(local%SC_PAGE);
   s->role=i;s->page=(unsigned long)(local/SC_PAGE);s->offset=(unsigned long)(local%SC_PAGE);
   s->bytes=(unsigned long)(room<remaining?room:remaining);
   return s->bytes>0;
  }
  base+=cap;
 }
 return 0;
}
int stream_write_allowed(int held,int failed,sc_u64 written,sc_u64 pos,unsigned long bytes)
{
 return held && !failed && written<=STREAM_BYTES && pos==written && bytes<=STREAM_BYTES-written;
}
