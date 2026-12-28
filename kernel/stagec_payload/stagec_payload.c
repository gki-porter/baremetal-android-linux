// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/cma.h>
#include <linux/mm.h>
#include <linux/page_ref.h>
#include <linux/random.h>
#include "custody.h"
#include "stream.h"
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#define TAG "stagec_payload: "
#define TARGET "non_secure_display_region"
/* These are rejection bounds from the current boot's read-only CMA inventory.
 * They never grant ownership or select an address for allocation. */
#define AREA_START 0xe2400000ULL
#define AREA_END   0xeec00000ULL
static DEFINE_MUTEX(lock);
static struct sc_context ctx;
static struct cma *area;
static bool ready;
static sc_u64 written;
static unsigned int active_fds;
static bool io_failed;
static unsigned int nonce[4];
static const char *states[]={"IDLE","ACQUIRING","HELD","RELEASED","FAILED","QUARANTINED"};
_Static_assert(PAGE_SIZE==4096,"Only verified 4KiB target");
_Static_assert(sizeof(phys_addr_t)==8,"PA must be 64bit");
static int choose(struct cma *a,void *unused)
{
 const char *s=cma_get_name(a);(void)unused;
 if(s && !strcmp(s,TARGET)){area=a;return 1;}return 0;
}
static int pin_backend(void *v){(void)v;return try_module_get(THIS_MODULE);}
static void unpin_backend(void *v){(void)v;module_put(THIS_MODULE);}
static void *allocate_backend(void *v,unsigned int i)
{
 (void)v;return cma_alloc(area,sc_requests[i].pages,sc_requests[i].align,true);
}
static int inspect_backend(void *v,unsigned int i,void *h,sc_u64 *pa)
{
 struct page *p=h;unsigned long j;phys_addr_t start=page_to_phys(p);
 sc_u64 bytes=sc_requests[i].pages*SC_PAGE;
 (void)v;
 if(start<AREA_START || start>=AREA_END || bytes>AREA_END-start)return 0;
 for(j=0;j<sc_requests[i].pages;j++) {
  if(page_to_phys(p+j)!=start+j*PAGE_SIZE || page_ref_count(p+j)!=1 ||
     page_mapped(p+j) || PageSlab(p+j) || PageReserved(p+j) || PageBuddy(p+j))return 0;
 }
 *pa=start;return 1;
}
static int release_backend(void *v,unsigned int i,void *h)
{(void)v;return cma_release(area,h,sc_requests[i].pages);}
static const struct sc_ops ops={pin_backend,unpin_backend,allocate_backend,inspect_backend,release_backend};
static int command_set(const char *s,const struct kernel_param *kp)
{
 unsigned int want;int ret;(void)kp;
 if(kstrtouint(s,10,&want) || want<1 || want>3)return -EINVAL;
 mutex_lock(&lock);
 if(!ready){mutex_unlock(&lock);return -EAGAIN;}
 switch(want){
 case 1:ret=sc_acquire(&ctx,&ops,NULL);break;
 case 2:ret=sc_verify(&ctx,&ops,NULL);break;
 default:
  if(active_fds){mutex_unlock(&lock);return -EBUSY;}
  ret=sc_release(&ctx,&ops,NULL);break;
 }
 pr_info(TAG "CMD op=%u rc=%d state=%s attempted=%d pinned=%d nonce=%08x%08x%08x%08x\n",
 want,ret,states[ctx.state],ctx.attempted,ctx.pinned,nonce[0],nonce[1],nonce[2],nonce[3]);
 mutex_unlock(&lock);
 switch(ret){case SC_OK:return 0;case SC_EALLOC:return -ENOMEM;case SC_ESTATE:return -EPERM;default:return -EIO;}
}
static int command_get(char *buf,const struct kernel_param *kp)
{
 unsigned int i;int n;(void)kp;mutex_lock(&lock);
 if(!ready){mutex_unlock(&lock);return -EAGAIN;}
 n=scnprintf(buf,PAGE_SIZE,"state=%s attempted=%d pinned=%d nonce=%08x%08x%08x%08x generation=1 area=%s\n",
 states[ctx.state],ctx.attempted,ctx.pinned,nonce[0],nonce[1],nonce[2],nonce[3],TARGET);
 for(i=0;i<SC_BLOCKS;i++)
  n+=scnprintf(buf+n,PAGE_SIZE-n,"role=%s pages=%lu pa=0x%llx live=%u\n",
     sc_requests[i].name,sc_requests[i].pages,ctx.block[i].pa,ctx.block[i].handle!=NULL);
 n+=scnprintf(buf+n,PAGE_SIZE-n,"stream_bytes=%llu written=%llu complete=%u io_failed=%u open_fds=%u\n",
 STREAM_BYTES,written,written==STREAM_BYTES && !io_failed,io_failed,active_fds);
 mutex_unlock(&lock);return n;
}
static const struct kernel_param_ops cmd_ops={.set=command_set,.get=command_get};
module_param_cb(command,&cmd_ops,NULL,0600);
MODULE_PARM_DESC(command,"1=acquire once 2=verify current held layout 3=release; read gives state and PA");
/* The same custody lock serializes stream I/O and release. fops.owner pins
 * the module across opens; explicit release additionally refuses active FDs. */
static int payload_open(struct inode *ino,struct file *f)
{
 int rc=0;(void)ino;mutex_lock(&lock);
 if(!ready || ctx.state!=SC_HELD)rc=-EAGAIN;
 else if(active_fds)rc=-EBUSY;
 else if(io_failed)rc=-EIO;
 else if((f->f_mode&FMODE_WRITE) && ((f->f_mode&FMODE_READ) || written))rc=-EPERM;
 else if(!(f->f_mode&FMODE_WRITE) && written!=STREAM_BYTES)rc=-ENODATA;
 else {active_fds++;f->private_data=(void *)1;}
 mutex_unlock(&lock);return rc;
}
static int payload_close(struct inode *ino,struct file *f)
{
 (void)ino;mutex_lock(&lock);
 if(f->private_data){active_fds--;f->private_data=NULL;}
 mutex_unlock(&lock);return 0;
}
static ssize_t payload_write(struct file *f,const char __user *u,size_t n,loff_t *ppos)
{
 size_t todo,done=0;ssize_t ret;(void)f;
 mutex_lock(&lock);
 if(*ppos<0 || !stream_write_allowed(ctx.state==SC_HELD,io_failed,written,(sc_u64)*ppos,n)) {ret=-EINVAL;goto out;}
 todo=n>STREAM_CHUNK?STREAM_CHUNK:n;
 while(done<todo) {
  struct stream_slice s;void *dst;
  if(!stream_slice((sc_u64)*ppos+done,todo-done,&s) || !ctx.block[s.role].handle){io_failed=true;ret=-EIO;goto out;}
  dst=(char *)page_address((struct page *)ctx.block[s.role].handle+s.page)+s.offset;
  if(copy_from_user(dst,u+done,s.bytes)){io_failed=true;ret=-EFAULT;goto out;}
  done+=s.bytes;
 }
 written+=done;*ppos+=done;ret=done;
 out:mutex_unlock(&lock);return ret;
}
static ssize_t payload_read(struct file *f,char __user *u,size_t n,loff_t *ppos)
{
 size_t todo,done=0;ssize_t ret;(void)f;
 mutex_lock(&lock);
 if(ctx.state!=SC_HELD || io_failed || written!=STREAM_BYTES || *ppos<0 || (sc_u64)*ppos>STREAM_BYTES){ret=-EPERM;goto out;}
 todo=n>STREAM_CHUNK?STREAM_CHUNK:n;
 if(todo>STREAM_BYTES-(sc_u64)*ppos)todo=STREAM_BYTES-(sc_u64)*ppos;
 while(done<todo) {
  struct stream_slice s;const void *src;
  if(!stream_slice((sc_u64)*ppos+done,todo-done,&s) || !ctx.block[s.role].handle){ret=-EIO;goto out;}
  src=(char *)page_address((struct page *)ctx.block[s.role].handle+s.page)+s.offset;
  if(copy_to_user(u+done,src,s.bytes)){ret=-EFAULT;goto out;}
  done+=s.bytes;
 }
 *ppos+=done;ret=done;
 out:mutex_unlock(&lock);return ret;
}
static const struct file_operations payload_ops={.owner=THIS_MODULE,.open=payload_open,.release=payload_close,.write=payload_write,.read=payload_read};
static struct miscdevice payload_dev={.minor=MISC_DYNAMIC_MINOR,.name="stagec_payload",.fops=&payload_ops,.mode=0600};
static int __init start(void)
{
 int ret;sc_init(&ctx);get_random_bytes(nonce,sizeof(nonce));
 ret=cma_for_each_area(choose,NULL);
 if(ret!=1 || !area)return -ENODEV;
 ret=misc_register(&payload_dev);if(ret)return ret;
 mutex_lock(&lock);ready=true;mutex_unlock(&lock);
 pr_info(TAG "READY allocation=0 payload_transport=1 native_jump=0\n");return 0;
}
static void __exit stop(void)
{
 /* Module pin prevents exit while allocations survive. Never guess a free here. */
 misc_deregister(&payload_dev);
 pr_info(TAG "UNLOADED state=%s pinned=%d\n",states[ctx.state],ctx.pinned);
}
module_init(start);module_exit(stop);MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Bounded CMA payload transport; no execute or permission/cache changes");
