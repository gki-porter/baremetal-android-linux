// SPDX-License-Identifier: GPL-2.0
#include "custody.h"
const struct sc_request sc_requests[SC_BLOCKS] = {
 {"kernel",10272,9}, {"initrd",2131,0}, {"dtb",227,0}, {"aux",596,0}
};
void sc_init(struct sc_context *c)
{
 unsigned int i; c->state=SC_IDLE;c->attempted=0;c->pinned=0;
 for(i=0;i<SC_BLOCKS;i++){c->block[i].handle=0;c->block[i].pa=0;}
}
/* Caller serializes every call. Addresses are observations of held allocations,
 * never inputs to allocation or release. Scope is current 4KiB target only. */
static int verify_blocks(struct sc_context *c,const struct sc_ops *o,void *v)
{
 unsigned int i,j;
 for(i=0;i<SC_BLOCKS;i++) {
  sc_u64 pa,end,size=sc_requests[i].pages*SC_PAGE;
  if(!c->block[i].handle)continue;
  if(!o->inspect(v,i,c->block[i].handle,&pa))return SC_ECHECK;
  if(!pa || pa>~0ULL-size || (pa&((SC_PAGE<<sc_requests[i].align)-1)))return SC_ECHECK;
  if(c->block[i].pa && c->block[i].pa!=pa)return SC_ECHECK;
  c->block[i].pa=pa;end=pa+size;
  for(j=0;j<i;j++) {
   sc_u64 other_end;
   if(!c->block[j].handle)continue;
   other_end=c->block[j].pa+sc_requests[j].pages*SC_PAGE;
   if(pa<other_end && c->block[j].pa<end)return SC_ECHECK;
  }
 }
 /* Conservative 1GiB common window for this board (boot protocol permits wider).
  * Refuse unsupported placement instead of silently assuming adjacency. */
 if(c->block[0].handle && c->block[1].handle) {
  sc_u64 w=c->block[0].pa&~((1ULL<<30)-1),end=w+(1ULL<<30);
  if(end<w || c->block[0].pa+sc_requests[0].pages*SC_PAGE>end ||
     c->block[1].pa<w || c->block[1].pa+sc_requests[1].pages*SC_PAGE>end)return SC_ECHECK;
 }
 return SC_OK;
}
static int free_blocks(struct sc_context *c,const struct sc_ops *o,void *v)
{
 int i;
 /* Inspect every remaining allocation before the first irreversible release. */
 if(verify_blocks(c,o,v)){c->state=SC_QUARANTINED;return SC_ECHECK;}
 for(i=SC_BLOCKS-1;i>=0;i--) {
  if(!c->block[i].handle)continue;
  if(!o->release(v,(unsigned int)i,c->block[i].handle)) {
   c->state=SC_QUARANTINED;return SC_EFREE;
  }
  c->block[i].handle=0; /* released objects never inspected again */
 }
 c->state=SC_RELEASED;
 if(c->pinned){c->pinned=0;o->unpin(v);}
 return SC_OK;
}
int sc_acquire(struct sc_context *c,const struct sc_ops *o,void *v)
{
 unsigned int i;int ret;
 if(c->attempted || c->state!=SC_IDLE)return SC_ESTATE;
 c->attempted=1;c->state=SC_ACQUIRING;
 if(!o->pin(v)){c->state=SC_FAILED;return SC_EPIN;}
 c->pinned=1;
 for(i=0;i<SC_BLOCKS;i++) {
  c->block[i].handle=o->alloc(v,i);
  if(!c->block[i].handle) {
   ret=free_blocks(c,o,v);
   return ret?ret:SC_EALLOC;
  }
  if(verify_blocks(c,o,v)){c->state=SC_QUARANTINED;return SC_ECHECK;}
 }
 c->state=SC_HELD;return SC_OK;
}
int sc_verify(struct sc_context *c,const struct sc_ops *o,void *v)
{
 if(c->state!=SC_HELD)return SC_ESTATE;
 if(verify_blocks(c,o,v)){c->state=SC_QUARANTINED;return SC_ECHECK;}
 return SC_OK;
}
int sc_release(struct sc_context *c,const struct sc_ops *o,void *v)
{
 if(c->state!=SC_HELD)return SC_ESTATE;
 return free_blocks(c,o,v);
}
