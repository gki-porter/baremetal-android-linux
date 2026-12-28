// SPDX-License-Identifier: GPL-2.0
/*
 * ram16g_ro_ledger: 100% read-only Stock physical-page ledger diagnostic.
 *
 * Scope / hard safety boundaries:
 *   - Zero writes to any physical page content.  No page-table / TTBR /
 *     SCTLR / MMU register writes.  No qcom_scm / gh_rm / secure_buffer calls.
 *     No DTB access or modification.  No allocation of target pages.
 *   - Reads Stock kernel/module metadata only through copy_from_kernel_nofault()
 *     after address/range/ABI validation, with hard loop and count limits.
 *     The only writes are module-local stack/BSS, the /proc seq_file buffer,
 *     and the lock-state words of the target locks we acquire exactly like the
 *     vendor readers do (mutex_lock / spin_lock_irqsave).
 *   - Exposes only /proc/ram16g_ro_ledger (0444).  rmmod calls proc_remove()
 *     and leaves no resident callback/hook.  The kprobe lookups of
 *     kallsyms_lookup_name and module_kallsyms_lookup_name are registered and
 *     unregistered synchronously in module_init; they are never resident.
 *   - Symbol resolution is by exact live module symbol name
 *     ("module:symbol" via module_kallsyms_lookup_name, falling back to
 *     kallsyms_lookup_name).  Both resolver function pointers are verified
 *     against their KCFI type markers before first use, and every resolved
 *     data symbol is checked for non-NULL, vmalloc/module range and 8-byte
 *     alignment.  Each symbol records an exact status code: ok, not_found,
 *     range_reject, unaligned, or kcfi_fail.  No archived offset is used to
 *     guess a live symbol address.  Structure offsets below are validated
 *     against the archived Stock proxy module disassembly and checked at
 *     compile time with _Static_assert; every dereference is additionally
 *     range-checked and performed with copy_from_kernel_nofault().
 *
 * v1.2.0-20261221 additions (still 100% read-only):
 *   - bounded SG_CHAIN traversal using the standard scatterlist
 *     page_link & ~SG_PAGE_LINK_MASK jump, with cycle/length/range caps;
 *   - per-object SGL coverage accounting (walked_entries, sgl_bytes_sum,
 *     coverage_gap_bytes) and correct range merging for non-monotonic page
 *     order (v1.1 silently dropped ranges below the current pending end);
 *   - exact PFN/PA dump for qcom_iommu_util page_pool_xa when the cached
 *     page count is <= R16_POOL_PFN_DUMP_MAX (2048 pages), plus optional
 *     fail-soft read of mem_buf_dev:current_vmid (u32).
 *
 * v1.3.1-20261221 additions (calibrated against live Stock msm_kgsl.ko):
 *   - Non-secure (flags & 0x10 clear) global memdescs with sgt == NULL
 *     (system-paged/MMIO/carveout entries) are legal: record sgt_null=1
 *     and keep walking the global list.  Secure globals (flags & 0x10)
 *     still require a valid sgt pointer, complete SG traversal, gap == 0.
 *   - Every candidate global emits a compact kgsl_global_diag line with
 *     idx/name/size/flags/sgt_raw before validation, so any later
 *     fail-closed error is attributable instead of a blind idx.
 *
 * v1.3.2-20261221 additions (still 100% read-only, fail-closed):
 *   - After the existing 512 KiB BSS heap sort merges contiguous secure
 *     KGSL physical-page runs, emit a bounded list (at most
 *     R16_MAX_KGSL_RUN_OUT = 512 lines) of exact per-run intervals:
 *       kgsl_secure_run=idx=N start=0x... end=0x... pages=N bytes=N excl_mask=N
 *     Designed for Tier-2 minimal-envelope dynamic DTB generation.  If the
 *     run count ever exceeds the output bound, only 512 lines are emitted
 *     and the module fails closed with kgsl_status=TRUNCATED /
 *     kgsl_error=code=secure_run_output_limit.
 *
 * v1.3.0-20261221 additions (still 100% read-only, fail-closed):
 *   - resolve msm_kgsl:kgsl_driver through module_kallsyms_lookup_name()
 *     (same vmalloc/module-range and 8-byte alignment checks as v1.2);
 *   - read kgsl_driver+0x438 (active kgsl_device pointer), validate the
 *     device id at dev+0x10 == 0 (kgsl-3d0), then walk the global memdesc
 *     list at dev+0x3938 (list_head) with node at memdesc+0x108;
 *   - validate every global's name (printable ASCII), size (4 KiB aligned
 *     and > 0), sgt pointer, sg_table nents/orig_nents and every SG entry
 *     through copy_from_kernel_nofault() with hard traversal caps;
 *   - bounded SG_CHAIN support for KGSL SGTs; expand each SG segment into
 *     exact 4 KiB PAs and, for flags & 0x10 (secure) globals, emit:
 *       kgsl_secure_bucket=... (256 MiB buckets),
 *       kgsl_secure_runs=count=... (merged contiguous PA runs),
 *       kgsl_secure_summary=... (exclusion/baseline counts + bad/truncated);
 *   - any unresolved symbol / layout mismatch / cap hit marks
 *     kgsl_driver=not_found / kgsl_status=LAYOUT_MISMATCH / TRUNCATED and
 *     never reports a fake clean zero-hit result.
 *
 * Reference disassembly (archive proxy vermagic gd6de13f68692; live Stock
 * kernel is g0a092cc0037a, so all live symbols are resolved by name):
 *   mem_buf_dev.ko:
 *     vmperm_list      .data+0x4138 (list_head, 16 B)
 *     vmperm_xa        .bss +0x0050 (struct xarray, 16 B)
 *     vmperm_list_lock .data+0x4068 (struct mutex, 48 B)
 *     summary_show: mutex_lock(vmperm_list_lock); walk list at [head];
 *       for each object: state=[+0x10], cur_perm=[+0x14],
 *       vmids=[+0x20], perms=[+0x28], num=[+0x30], max=[+0x34],
 *       sgt=[+0x40], size=[+0x48], handle=[+0x50], mutex=[+0x58];
 *       sg entries sum sg->length into [+0x48].
 *     vmperm_rcu_cb frees arrays [+0x20],[+0x28] after call_rcu([+0xa8]).
 *     mem_buf_vmperm_alloc_flags: ksize 0xb8, __xa_insert(&vmperm_xa,
 *       handle, obj, ...), list_add under vmperm_list_lock; handle stored
 *       at +0x50; state bits at +0x10.
 *   qcom_iommu_util.ko:
 *     page_pool_xa      .bss +0x0078 (struct xarray, 16 B)
 *     page_pool_xa_lock .data+0x01e8 (struct mutex, 48 B)
 *     page_pool_count   .bss +0x0090 (8 B)
 *     qcom_io_pgtable_alloc_page: xa_load(page_pool_xa, vmid) -> alloc;
 *       spinlock at alloc+0x08; list head at alloc+0x10; list node is
 *       struct page + offsetof(lru)=+8; page+0x28 holds vmid.
 *     qcom_io_pgtable_allocator_register: ksize 0x20, vmid=[0x00],
 *       refcount=[0x04], lock=[0x08], pages=[0x10].
 *     io_pgtable_alloc_scan_objects: mutex_lock(page_pool_xa_lock),
 *       xa_find/xa_find_after over page_pool_xa, spin_lock(alloc+8),
 *       walk list at alloc+0x10.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/types.h>
#include <linux/limits.h>
#include <linux/stddef.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/xarray.h>
#include <linux/scatterlist.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/vmalloc.h>
#include <asm/memory.h>
#include <asm/page.h>
#include <asm/pgtable.h>

/*
 * Module dependency pins: these references are never called/dereferenced.
 * They make the module loader resolve real exported symbols from the two
 * target modules and pin both modules against unload while this module is
 * loaded.  CRCs are supplied in __versions by the build script.
 */
extern void mem_buf_vmperm_alloc(void);
extern bool qcom_dma_iommu_is_ready(void);
static void (*const r16_pin_mem_buf)(void) __used = mem_buf_vmperm_alloc;
static bool (*const r16_pin_qcom_iommu)(void) __used =
	qcom_dma_iommu_is_ready;

/* Filled in by build_ram16g_ro_ledger.py via -DR16_LOOKUP_KCFI=0x.... */
#ifndef R16_LOOKUP_KCFI
#define R16_LOOKUP_KCFI 0U
#endif
/*
 * module_kallsyms_lookup_name() has the exact same prototype as
 * kallsyms_lookup_name(): unsigned long fn(const char *name).  The build
 * script extracts the KCFI marker for both probe signatures and refuses to
 * build unless they match; the runtime verifies each resolver's marker
 * separately before calling it.
 */
#ifndef R16_MOD_LOOKUP_KCFI
#define R16_MOD_LOOKUP_KCFI R16_LOOKUP_KCFI
#endif

#define R16_VERSION "1.3.2-20261221"
#define R16_PROC_NAME "ram16g_ro_ledger"

#define R16_MAX_VMPERMS 4096UL
#define R16_MAX_VMIDS 64U
#define R16_MAX_VMIDS_SANE 4096U
#define R16_MAX_SG_ENTRIES 65536U
#define R16_MAX_XA_ENTRIES 8192UL
#define R16_MAX_POOL_ALLOCS 512UL
#define R16_MAX_POOL_PAGES 262144UL /* 1 GiB of 4 KiB order-0 pages */
#define R16_MAX_SG_CHAIN_JUMPS 4096UL
#define R16_POOL_PFN_DUMP_MAX 2048UL
#define R16_MAX_READ 64UL
#define R16_MAX_RANGE (4UL << 20)
#define R16_BUCKET_SHIFT 28U /* 256 MiB */
#define R16_BUCKET_SIZE (1ULL << R16_BUCKET_SHIFT)
#define R16_BUCKETS 256U /* 0 .. 64 GiB */

/* KGSL global memdesc enumeration caps and live Stock msm_kgsl layout offsets */
#define R16_MAX_KGSL_GLOBALS 256UL
#define R16_MAX_KGSL_SG_ENTRIES 65536UL
#define R16_MAX_KGSL_PAGES 65536UL
#define R16_MAX_KGSL_RUN_OUT 512UL
#define R16_KGSL_NAME_MAX 64UL
#define R16_KGSL_DRIVER_DEV_OFF 0x438UL
#define R16_KGSL_DEV_ID_OFF 0x10UL
#define R16_KGSL_DEV_LIST_OFF 0x3938UL
#define R16_KGSL_DEV_MIN_SIZE (R16_KGSL_DEV_LIST_OFF + 16UL)
#define R16_KGSL_MEMDESC_SIZE_OFF 0x28UL
#define R16_KGSL_MEMDESC_FLAGS_OFF 0x30UL
#define R16_KGSL_MEMDESC_SGT_OFF 0x38UL
#define R16_KGSL_MEMDESC_NAME_OFF 0x100UL
#define R16_KGSL_MEMDESC_LIST_OFF 0x108UL
#define R16_KGSL_MEMDESC_OBJ_SIZE 0x118UL
#define R16_KGSL_SECURE_FLAG 0x10U

/* Exact DTB reserved-memory exclusion intervals from the frozen baseline (read-only). */
#define R16_EX_84A_START 0x0000000084a00000ULL
#define R16_EX_84A_END   0x000000008aa00000ULL
#define R16_EX_880_START 0x0000000880000000ULL
#define R16_EX_880_END   0x00000008af6fd000ULL
#define R16_EX_8C_START  0x00000008c0000000ULL
#define R16_EX_8C_END    0x0000000a00000000ULL
#define R16_EX_BC_START  0x0000000bc0000000ULL
#define R16_EX_BC_END    0x0000000c00000000ULL

/* mem_buf_dev struct mem_buf_vmperm offsets (validated by static asserts) */
#define R16_MV_STATE_OFF 0x10UL
#define R16_MV_CUR_PERM_OFF 0x14UL
#define R16_MV_VMIDS_PTR_OFF 0x20UL
#define R16_MV_PERMS_PTR_OFF 0x28UL
#define R16_MV_NUM_VMIDS_OFF 0x30UL
#define R16_MV_MAX_VMIDS_OFF 0x34UL
#define R16_MV_SGT_PTR_OFF 0x40UL
#define R16_MV_SIZE_OFF 0x48UL
#define R16_MV_HANDLE_OFF 0x50UL
#define R16_MV_LOCK_OFF 0x58UL
#define R16_MV_OBJ_SIZE 0xb8UL

/* qcom_iommu_util page-pool allocator offsets */
#define R16_POOL_VMID_OFF 0x00UL
#define R16_POOL_REFS_OFF 0x04UL
#define R16_POOL_LOCK_OFF 0x08UL
#define R16_POOL_LIST_OFF 0x10UL
#define R16_POOL_OBJ_SIZE 0x20UL

_Static_assert(sizeof(struct mutex) == 0x30, "r16: struct mutex ABI drift");
_Static_assert(sizeof(struct xarray) == 0x10, "r16: struct xarray ABI drift");
_Static_assert(offsetof(struct xarray, xa_head) == 0x8, "r16: xarray head drift");
_Static_assert(sizeof(struct page) == 64, "r16: struct page ABI drift");
_Static_assert(offsetof(struct page, lru) == 0x8, "r16: page.lru drift");
_Static_assert(offsetof(struct page, private) == 0x28, "r16: page.private drift");
_Static_assert(sizeof(struct scatterlist) == 32, "r16: scatterlist drift");
_Static_assert(offsetof(struct scatterlist, page_link) == 0x0, "r16: sg.page_link drift");
_Static_assert(offsetof(struct scatterlist, offset) == 0x8, "r16: sg.offset drift");
_Static_assert(offsetof(struct scatterlist, length) == 0xc, "r16: sg.length drift");
_Static_assert(sizeof(struct sg_table) == 16, "r16: sg_table drift");
_Static_assert(offsetof(struct sg_table, sgl) == 0x0, "r16: sgt.sgl drift");
_Static_assert(offsetof(struct sg_table, nents) == 0x8, "r16: sgt.nents drift");
_Static_assert(offsetof(struct sg_table, orig_nents) == 0xc, "r16: sgt.orig_nents drift");

/* ------------------------------------------------------------------ */
/* live symbol resolution (transient kprobe -> kallsyms helpers)       */
/* ------------------------------------------------------------------ */

static noinline __used unsigned long r16_lookup_sig(const char *name)
{
	return 0;
}

static typeof(&r16_lookup_sig) const __used r16_lookup_sig_ptr = r16_lookup_sig;

/*
 * Distinct function body (not just a copy) so the linker/compiler cannot
 * merge the two signature probes, while keeping the exact prototype of
 * module_kallsyms_lookup_name().
 */
static noinline __used unsigned long r16_mod_lookup_sig(const char *name)
{
	return name ? 1UL : 0UL;
}

static typeof(&r16_mod_lookup_sig) const __used r16_mod_lookup_sig_ptr =
	r16_mod_lookup_sig;

static unsigned long (*r16_lookup_fn)(const char *name);
static unsigned long (*r16_mod_lookup_fn)(const char *name);
static const char *r16_resolver_state = "not_run";
static const char *r16_mod_resolver_state = "not_run";
static u32 r16_lookup_kcfi_seen;
static u32 r16_mod_lookup_kcfi_seen;

static unsigned long r16_vmperm_list_addr;
static unsigned long r16_vmperm_xa_addr;
static unsigned long r16_vmperm_list_lock_addr;
static unsigned long r16_page_pool_xa_addr;
static unsigned long r16_page_pool_lock_addr;
static unsigned long r16_page_pool_count_addr;
static unsigned long r16_current_vmid_addr; /* optional, fail-soft */
static unsigned long r16_kgsl_driver_addr;

enum r16_sym_status {
	R16_SYM_OK = 0,
	R16_SYM_NOT_FOUND,
	R16_SYM_RANGE_REJECT,
	R16_SYM_UNALIGNED,
	R16_SYM_KCFI_FAIL,
};

enum r16_sym_index {
	R16_SYM_VMPERM_LIST = 0,
	R16_SYM_VMPERM_XA,
	R16_SYM_VMPERM_LIST_LOCK,
	R16_SYM_PAGE_POOL_XA,
	R16_SYM_PAGE_POOL_XA_LOCK,
	R16_SYM_PAGE_POOL_COUNT,
	R16_SYM_KGSL_DRIVER,
	R16_SYM_COUNT,
};

struct r16_sym_slot {
	const char *label;
	const char *mod;
	const char *qual;
	const char *plain;
	unsigned long *addr;
	enum r16_sym_status status;
	const char *via;
};

static struct r16_sym_slot r16_sym_slots[R16_SYM_COUNT] = {
	[R16_SYM_VMPERM_LIST] = {
		"vmperm_list", "mem_buf_dev", "mem_buf_dev:vmperm_list",
		"vmperm_list", &r16_vmperm_list_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_VMPERM_XA] = {
		"vmperm_xa", "mem_buf_dev", "mem_buf_dev:vmperm_xa",
		"vmperm_xa", &r16_vmperm_xa_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_VMPERM_LIST_LOCK] = {
		"vmperm_list_lock", "mem_buf_dev",
		"mem_buf_dev:vmperm_list_lock", "vmperm_list_lock",
		&r16_vmperm_list_lock_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_PAGE_POOL_XA] = {
		"page_pool_xa", "qcom_iommu_util",
		"qcom_iommu_util:page_pool_xa", "page_pool_xa",
		&r16_page_pool_xa_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_PAGE_POOL_XA_LOCK] = {
		"page_pool_xa_lock", "qcom_iommu_util",
		"qcom_iommu_util:page_pool_xa_lock", "page_pool_xa_lock",
		&r16_page_pool_lock_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_PAGE_POOL_COUNT] = {
		"page_pool_count", "qcom_iommu_util",
		"qcom_iommu_util:page_pool_count", "page_pool_count",
		&r16_page_pool_count_addr, R16_SYM_NOT_FOUND, "none"
	},
	[R16_SYM_KGSL_DRIVER] = {
		"kgsl_driver", "msm_kgsl", "msm_kgsl:kgsl_driver",
		"kgsl_driver", &r16_kgsl_driver_addr,
		R16_SYM_NOT_FOUND, "none"
	},
};

static inline unsigned long r16_canon(unsigned long a)
{
	/* Equivalent to arm64 __untagged_addr(): sign-extend bit 55. */
	if (a & (1UL << 55))
		return a | 0xff00000000000000UL;
	return a & 0x00ffffffffffffffUL;
}

static bool r16_kaddr_ok(unsigned long a, size_t len)
{
	unsigned long s = r16_canon(a);

	if (!s || !len || len > R16_MAX_RANGE)
		return false;
	if (s < (unsigned long)PAGE_OFFSET)
		return false;
	if (s + len < s)
		return false;
	return true;
}

static bool r16_in_module(unsigned long a)
{
	unsigned long s = r16_canon(a);

	if (!s)
		return false;
	/*
	 * Stock 6.12 arm64 has VA_BITS=39, MODULES_VADDR=0xffffffc000000000,
	 * MODULES_END/VMALLOC_START=0xffffffc080000000 and
	 * VMALLOC_END=VMEMMAP_START-8M.  module_alloc() lives in the
	 * [MODULES_VADDR, MODULES_END) region (distinct from vmalloc) and may
	 * fall back to vmalloc.  is_vmalloc_or_module_addr() is the kernel's
	 * own exported predicate covering both regions.
	 */
	return is_vmalloc_or_module_addr((const void *)s) != 0;
}

static bool r16_linear_ok(unsigned long a, size_t len)
{
	unsigned long s = r16_canon(a);
	unsigned long e;

	if (!s || !len || len > R16_MAX_RANGE)
		return false;
	if (s + len < s)
		return false;
	if (!virt_addr_valid((const void *)s))
		return false;
	e = s + len - 1;
	if (!virt_addr_valid((const void *)e))
		return false;
	return true;
}

static bool r16_vmalloc_ok(unsigned long a, size_t len)
{
	unsigned long s = r16_canon(a);
	unsigned long vs = (unsigned long)VMALLOC_START;
	unsigned long ve = (unsigned long)VMALLOC_END;

	if (!s || !len || len > R16_MAX_RANGE || s + len < s)
		return false;
	if (s < vs || s + len > ve)
		return false;
	return true;
}

static bool r16_kheap_ok(unsigned long a, size_t len)
{
	return r16_linear_ok(a, len) || r16_vmalloc_ok(a, len);
}

static bool r16_page_ok(unsigned long page_addr)
{
	unsigned long s = r16_canon(page_addr);
	unsigned long base = (unsigned long)VMEMMAP_START;
	unsigned long end = (unsigned long)VMEMMAP_END;

	if (!s || s < base || s >= end)
		return false;
	if ((s - base) % sizeof(struct page) != 0)
		return false;
	if (end - s < sizeof(struct page))
		return false;
	return true;
}

/* ------------------------------------------------------------------ */
/* safe nofault reads                                                   */
/* ------------------------------------------------------------------ */

struct r16_ctx {
	unsigned long nofault_errors;
	unsigned long limit_hits;
	unsigned long anomalies;
	unsigned long missing_symbols;
	unsigned long vmperm_list_count;
	unsigned long vmperm_xa_count;
	unsigned long vmperm_bad_count;
	unsigned long vmperm_sg_entries;
	unsigned long vmperm_sg_ranges;
	unsigned long pool_alloc_count;
	unsigned long pool_page_count;
	unsigned long pool_bad_count;
	unsigned long pool_bucket_overflow;
	unsigned long long vmperm_total_bytes;
	unsigned long long bucket_pages[R16_BUCKETS];
	/* v1.3 KGSL global enumeration state (all reads via nofault) */
	unsigned long kgsl_globals;
	unsigned long kgsl_secure_globals;
	unsigned long kgsl_secure_pages;
	unsigned long kgsl_excl_pages[4];
	unsigned long kgsl_baseline_safe;
	unsigned long kgsl_bad;
	unsigned long kgsl_truncated;
	unsigned long kgsl_total_walked_pages;
	unsigned long kgsl_bucket_pages[R16_BUCKETS];
	unsigned long kgsl_run_count;
	unsigned long kgsl_run_max_pages;
	u64 kgsl_run_max_bytes;
	unsigned int kgsl_state;
};

static int r16_read_raw(struct r16_ctx *c, void *dst, unsigned long src, size_t len)
{
	unsigned long s = r16_canon(src);

	if (!s || !len || len > R16_MAX_READ || s < (unsigned long)PAGE_OFFSET ||
	    s + len < s) {
		if (c)
			c->nofault_errors++;
		return -EFAULT;
	}
	if (copy_from_kernel_nofault(dst, (const void *)s, len) != 0) {
		if (c)
			c->nofault_errors++;
		return -EFAULT;
	}
	return 0;
}

static int r16_rd32(struct r16_ctx *c, unsigned long a, u32 *out)
{
	return r16_read_raw(c, out, a, sizeof(*out));
}

static int r16_rd64(struct r16_ctx *c, unsigned long a, u64 *out)
{
	return r16_read_raw(c, out, a, sizeof(*out));
}

static int r16_rdul(struct r16_ctx *c, unsigned long a, unsigned long *out)
{
	u64 v = 0;
	int ret = r16_rd64(c, a, &v);

	if (!ret)
		*out = (unsigned long)v;
	return ret;
}

static int r16_page_pfn(struct r16_ctx *c, unsigned long page_addr,
			unsigned long *pfn, unsigned long *pa)
{
	unsigned long s = r16_canon(page_addr);

	if (!r16_page_ok(s)) {
		c->anomalies++;
		return -EINVAL;
	}
	*pfn = page_to_pfn((struct page *)s);
	if (*pfn > (ULONG_MAX >> PAGE_SHIFT)) {
		c->anomalies++;
		return -ERANGE;
	}
	*pa = *pfn << PAGE_SHIFT;
	return 0;
}

static unsigned int r16_excl_mask(u64 start, u64 end)
{
	unsigned int m = 0;

	if (start < end) {
		if (start < R16_EX_84A_END && end > R16_EX_84A_START)
			m |= 1U;
		if (start < R16_EX_880_END && end > R16_EX_880_START)
			m |= 2U;
		if (start < R16_EX_8C_END && end > R16_EX_8C_START)
			m |= 4U;
		if (start < R16_EX_BC_END && end > R16_EX_BC_START)
			m |= 8U;
	}
	return m;
}

static unsigned int r16_bucket_excl_mask(unsigned int bucket)
{
	u64 start = (u64)bucket << R16_BUCKET_SHIFT;

	return r16_excl_mask(start, start + R16_BUCKET_SIZE);
}

/* ------------------------------------------------------------------ */
/* symbol resolution                                                    */
/* ------------------------------------------------------------------ */

static const char *r16_sym_status_name(enum r16_sym_status st)
{
	switch (st) {
	case R16_SYM_OK:
		return "ok";
	case R16_SYM_NOT_FOUND:
		return "not_found";
	case R16_SYM_RANGE_REJECT:
		return "range_reject";
	case R16_SYM_UNALIGNED:
		return "unaligned";
	case R16_SYM_KCFI_FAIL:
		return "kcfi_fail";
	default:
		return "not_found";
	}
}

static bool r16_kcfi_state_failed(const char *st)
{
	return !strcmp(st, "kcfi_mismatch") ||
	       !strcmp(st, "marker_read_failed");
}

static void __init r16_resolve_one_fn(const char *sym_name, u32 expected_kcfi,
				      const char **state, u32 *marker_seen,
				      unsigned long (**out_fn)(const char *))
{
	struct kprobe kp = { .symbol_name = sym_name };
	unsigned long fn;
	u32 seen = 0;
	int ret;

	*out_fn = NULL;
	*state = "kprobe_failed";
	*marker_seen = 0;

	ret = register_kprobe(&kp);
	if (ret || !kp.addr) {
		if (!ret)
			unregister_kprobe(&kp);
		*state = ret ? "kprobe_failed" : "kprobe_null";
		return;
	}
	fn = r16_canon((unsigned long)kp.addr);
	unregister_kprobe(&kp);

	if (!r16_kaddr_ok(fn, 4) || (fn & 3UL)) {
		*state = "bad_resolver_addr";
		return;
	}
	if (copy_from_kernel_nofault(&seen, (const void *)(fn - 4), 4) != 0) {
		*state = "marker_read_failed";
		return;
	}
	*marker_seen = seen;
	if (seen != expected_kcfi) {
		*state = "kcfi_mismatch";
		return;
	}
	*out_fn = (unsigned long (*)(const char *))fn;
	*state = "ok";
}

static enum r16_sym_status r16_lookup_one(const char *qual, const char *plain,
					  unsigned long *out_addr,
					  const char **via)
{
	const char *cand[2] = { qual, plain };
	const char *mod_via[2] = { "module_qualified", "module_plain" };
	const char *kall_via[2] = { "kallsyms_qualified",
				    "kallsyms_plain" };
	enum r16_sym_status st = R16_SYM_NOT_FOUND;
	unsigned long a;
	int i;

	*out_addr = 0;
	*via = "none";

	/*
	 * Primary: module_kallsyms_lookup_name() resolves "modname:symname"
	 * and also scans loaded modules for a bare symbol name.  It never
	 * returns vmlinux symbols, so this is the correct resolver for
	 * module-local data symbols.
	 */
	if (r16_mod_lookup_fn) {
		for (i = 0; i < 2; i++) {
			if (!cand[i])
				continue;
			a = r16_mod_lookup_fn(cand[i]);
			if (!a)
				continue;
			a = r16_canon(a);
			if (!r16_in_module(a)) {
				st = R16_SYM_RANGE_REJECT;
				continue;
			}
			if (a & 7UL) {
				st = R16_SYM_UNALIGNED;
				continue;
			}
			*out_addr = a;
			*via = mod_via[i];
			return R16_SYM_OK;
		}
	}

	/*
	 * Fallback: kallsyms_lookup_name().  On Stock 6.12 this only checks
	 * the vmlinux image (it does not consult module kallsyms), but keep
	 * it in case a vendor backport wires the fallback in.
	 */
	if (r16_lookup_fn) {
		for (i = 0; i < 2; i++) {
			if (!cand[i])
				continue;
			a = r16_lookup_fn(cand[i]);
			if (!a)
				continue;
			a = r16_canon(a);
			if (!r16_in_module(a)) {
				if (st == R16_SYM_NOT_FOUND)
					st = R16_SYM_RANGE_REJECT;
				continue;
			}
			if (a & 7UL) {
				if (st == R16_SYM_NOT_FOUND)
					st = R16_SYM_UNALIGNED;
				continue;
			}
			*out_addr = a;
			*via = kall_via[i];
			return R16_SYM_OK;
		}
	}

	if (st == R16_SYM_NOT_FOUND &&
	    r16_kcfi_state_failed(r16_mod_resolver_state))
		st = R16_SYM_KCFI_FAIL;
	return st;
}

static void __init r16_resolve_symbols(void)
{
	unsigned int i;

	r16_resolve_one_fn("kallsyms_lookup_name", R16_LOOKUP_KCFI,
			   &r16_resolver_state, &r16_lookup_kcfi_seen,
			   &r16_lookup_fn);
	r16_resolve_one_fn("module_kallsyms_lookup_name", R16_MOD_LOOKUP_KCFI,
			   &r16_mod_resolver_state, &r16_mod_lookup_kcfi_seen,
			   &r16_mod_lookup_fn);

	for (i = 0; i < ARRAY_SIZE(r16_sym_slots); i++) {
		struct r16_sym_slot *sl = &r16_sym_slots[i];

		sl->status = r16_lookup_one(sl->qual, sl->plain, sl->addr,
					    &sl->via);
	}

	/*
	 * Optional diagnostic: mem_buf_dev:current_vmid (u32, .bss).
	 * mem_buf_current_vmid() in the archived mem_buf_dev.ko is simply
	 * adrp/ldr w0,[x8] from the current_vmid symbol (+0), so reading
	 * 4 bytes at the resolved symbol is the complete object.  Failure
	 * to resolve/read it never affects missing_symbols or status=OK.
	 */
	r16_current_vmid_addr = 0;
	if (r16_mod_lookup_fn) {
		unsigned long a =
			r16_mod_lookup_fn("mem_buf_dev:current_vmid");

		if (!a)
			a = r16_mod_lookup_fn("current_vmid");
		a = r16_canon(a);
		if (a && r16_in_module(a) && !(a & 7UL))
			r16_current_vmid_addr = a;
	}
}

static int r16_sym8_ok(unsigned long a)
{
	return a && r16_in_module(a) && !(a & 7UL);
}

static bool r16_resolvers_ok(void)
{
	return !strcmp(r16_resolver_state, "ok") ||
	       !strcmp(r16_mod_resolver_state, "ok");
}

/* ------------------------------------------------------------------ */
/* mem_buf_dev traversal                                                */
/* ------------------------------------------------------------------ */

struct r16_mv_snap {
	unsigned long addr;
	u32 state;
	u32 cur_perm;
	u32 num_vmids;
	u32 max_vmids;
	u32 handle;
	u32 nread;
	u32 truncated;
	u64 size;
	unsigned long vmids_ptr;
	unsigned long perms_ptr;
	unsigned long sgt;
	u32 vmids[R16_MAX_VMIDS];
	u32 perms[R16_MAX_VMIDS];
};

static int r16_mv_snapshot(struct r16_ctx *c, unsigned long addr,
			   struct r16_mv_snap *s)
{
	unsigned long base = r16_canon(addr);
	u64 p64 = 0, owner = 0, wl_next = 0, wl_prev = 0;
	u32 n = 0, m = 0, i = 0;
	size_t need;

	if (!base || (base & 7UL) || !r16_linear_ok(base, R16_MV_OBJ_SIZE)) {
		c->anomalies++;
		return -EINVAL;
	}
	if (r16_rd32(c, base + R16_MV_STATE_OFF, &s->state) ||
	    r16_rd32(c, base + R16_MV_CUR_PERM_OFF, &s->cur_perm) ||
	    r16_rd32(c, base + R16_MV_NUM_VMIDS_OFF, &n) ||
	    r16_rd32(c, base + R16_MV_MAX_VMIDS_OFF, &m) ||
	    r16_rd64(c, base + R16_MV_VMIDS_PTR_OFF, &p64)) {
		c->anomalies++;
		return -EINVAL;
	}
	s->vmids_ptr = r16_canon(p64);
	p64 = 0;
	if (r16_rd64(c, base + R16_MV_PERMS_PTR_OFF, &p64)) {
		c->anomalies++;
		return -EINVAL;
	}
	s->perms_ptr = r16_canon(p64);
	if (r16_rd64(c, base + R16_MV_SGT_PTR_OFF, &p64)) {
		c->anomalies++;
		return -EINVAL;
	}
	s->sgt = r16_canon(p64);
	if (r16_rd64(c, base + R16_MV_SIZE_OFF, &s->size) ||
	    r16_rd32(c, base + R16_MV_HANDLE_OFF, &s->handle)) {
		c->anomalies++;
		return -EINVAL;
	}
	if (n > m || m > R16_MAX_VMIDS_SANE || s->size > (1ULL << 42)) {
		c->anomalies++;
		return -EINVAL;
	}
	if (s->sgt && !r16_kheap_ok(s->sgt, sizeof(struct sg_table))) {
		c->anomalies++;
		return -EINVAL;
	}
	if (!s->sgt && s->size) {
		c->anomalies++;
		return -EINVAL;
	}
	/*
	 * Extra ABI/shape check for the embedded struct mutex before any
	 * mutex_lock(): unlocked owner==0 and self-linked wait_list, or a
	 * currently-held mutex with canonical kernel owner/wait pointers.
	 */
	if (r16_rd64(c, base + R16_MV_LOCK_OFF, &owner) ||
	    r16_rd64(c, base + R16_MV_LOCK_OFF + 0x10UL, &wl_next) ||
	    r16_rd64(c, base + R16_MV_LOCK_OFF + 0x18UL, &wl_prev)) {
		c->anomalies++;
		return -EINVAL;
	}
	owner &= ~7ULL;
	if ((owner && !r16_kaddr_ok((unsigned long)owner, 8)) ||
	    !r16_kaddr_ok((unsigned long)wl_next, 8) ||
	    !r16_kaddr_ok((unsigned long)wl_prev, 8)) {
		c->anomalies++;
		return -EINVAL;
	}
	s->addr = base;
	s->num_vmids = n;
	s->max_vmids = m;
	s->nread = 0;
	s->truncated = 0;
	if (n > R16_MAX_VMIDS) {
		c->limit_hits++;
		s->truncated = 1;
	}
	if (n == 0)
		return 0;
	s->nread = n > R16_MAX_VMIDS ? R16_MAX_VMIDS : n;
	need = (size_t)s->nread * sizeof(u32);
	if (!s->vmids_ptr || !s->perms_ptr ||
	    !r16_linear_ok(s->vmids_ptr, need) ||
	    !r16_linear_ok(s->perms_ptr, need)) {
		c->anomalies++;
		return -EINVAL;
	}
	for (i = 0; i < s->nread; i++) {
		u32 v = 0, p = 0;

		if (r16_rd32(c, s->vmids_ptr + (unsigned long)i * 4UL, &v) ||
		    r16_rd32(c, s->perms_ptr + (unsigned long)i * 4UL, &p)) {
			c->anomalies++;
			return -EINVAL;
		}
		s->vmids[i] = v;
		s->perms[i] = p;
	}
	return 0;
}

static void r16_print_merged_sgl(struct r16_ctx *c, struct seq_file *m,
				 unsigned int obj, u32 *range_no,
				 bool *have, u64 *start, u64 *end,
				 u64 *range_bytes_sum)
{
	if (!*have)
		return;
	seq_printf(m,
		   "membuf_sgl=obj=%u range=%u pa=0x%016llx-0x%016llx bytes=%llu excl_mask=%u\n",
		   obj, *range_no, (unsigned long long)*start,
		   (unsigned long long)*end,
		   (unsigned long long)(*end - *start),
		   r16_excl_mask(*start, *end));
	(*range_no)++;
	c->vmperm_sg_ranges++;
	if (range_bytes_sum)
		*range_bytes_sum += (*end - *start);
	*have = false;
}

static void r16_print_sgl_cov(struct r16_ctx *c, struct seq_file *m,
			      unsigned int obj, u32 walked, u32 expected,
			      u32 chain_jumps, u64 bytes_sum,
			      u64 range_bytes_sum, u64 vmperm_size,
			      bool truncated, bool end_seen)
{
	u64 gap = 0;
	bool short_cov;

	if (vmperm_size >= bytes_sum)
		gap = vmperm_size - bytes_sum;
	short_cov = (walked != expected) || (bytes_sum != vmperm_size) ||
		    (range_bytes_sum != bytes_sum) || truncated ||
		    (bytes_sum > vmperm_size);
	if (short_cov)
		c->anomalies++;
	seq_printf(m,
		   "membuf_sgl_cov=obj=%u walked_entries=%u expected_entries=%u chain_jumps=%u sgl_bytes_sum=%llu range_bytes_sum=%llu vmperm_size=%llu coverage_gap_bytes=%llu truncated=%u end_seen=%u coverage_short=%u\n",
		   obj, walked, expected, chain_jumps,
		   (unsigned long long)bytes_sum,
		   (unsigned long long)range_bytes_sum,
		   (unsigned long long)vmperm_size,
		   (unsigned long long)gap, truncated ? 1U : 0U,
		   end_seen ? 1U : 0U, short_cov ? 1U : 0U);
}

static void r16_print_sgl(struct r16_ctx *c, struct seq_file *m,
			  unsigned int obj, unsigned long sgt_addr,
			  u64 vmperm_size)
{
	u64 sgl = 0;
	u32 nents = 0, orig_nents = 0, expected, total, walked = 0;
	u32 range_no = 0, chain_jumps = 0;
	unsigned long sg_addr = 0;
	unsigned long guard = 0;
	bool have = false, truncated = false, end_seen = false;
	u64 pend_start = 0, pend_end = 0;
	u64 bytes_sum = 0, range_bytes_sum = 0;

	if (!sgt_addr) {
		seq_printf(m, "membuf_sgl=obj=%u none=1\n", obj);
		r16_print_sgl_cov(c, m, obj, 0, 0, 0, 0, 0, vmperm_size,
				  false, false);
		return;
	}
	if (!r16_kheap_ok(sgt_addr, sizeof(struct sg_table))) {
		c->anomalies++;
		seq_printf(m, "membuf_sgl=obj=%u error=bad_sg_table\n", obj);
		r16_print_sgl_cov(c, m, obj, 0, 0, 0, 0, 0, vmperm_size,
				  true, false);
		return;
	}
	if (r16_rd64(c, sgt_addr + offsetof(struct sg_table, sgl), &sgl) ||
	    r16_rd32(c, sgt_addr + offsetof(struct sg_table, nents), &nents) ||
	    r16_rd32(c, sgt_addr + offsetof(struct sg_table, orig_nents),
		     &orig_nents)) {
		seq_printf(m, "membuf_sgl=obj=%u error=nofault_sg_table\n", obj);
		r16_print_sgl_cov(c, m, obj, 0, 0, 0, 0, 0, vmperm_size,
				  true, false);
		return;
	}
	seq_printf(m, "membuf_sgt=obj=%u nents=%u orig_nents=%u\n", obj, nents,
		   orig_nents);
	if (!sgl) {
		seq_printf(m, "membuf_sgl=obj=%u none=1\n", obj);
		r16_print_sgl_cov(c, m, obj, 0, orig_nents, 0, 0, 0,
				  vmperm_size, false, false);
		return;
	}
	if (orig_nents == 0) {
		seq_printf(m, "membuf_sgl=obj=%u none=1\n", obj);
		r16_print_sgl_cov(c, m, obj, 0, 0, 0, 0, 0, vmperm_size,
				  false, false);
		return;
	}
	expected = orig_nents;
	total = orig_nents;
	if (total > R16_MAX_SG_ENTRIES) {
		c->limit_hits++;
		total = R16_MAX_SG_ENTRIES;
		truncated = true;
	}
	sg_addr = r16_canon(sgl);
	while (walked < total) {
		u64 page_link = 0;
		u32 off = 0, len = 0;
		unsigned long pg;
		unsigned long pfn = 0, pa = 0;
		u64 start, end;

		if (++guard > (unsigned long)total +
			    R16_MAX_SG_CHAIN_JUMPS) {
			c->limit_hits++;
			truncated = true;
			break;
		}
		if ((sg_addr & 7UL) ||
		    !r16_kheap_ok(sg_addr, sizeof(struct scatterlist))) {
			c->anomalies++;
			break;
		}
		if (r16_rd64(c, sg_addr +
			     offsetof(struct scatterlist, page_link),
			     &page_link) ||
		    r16_rd32(c, sg_addr + offsetof(struct scatterlist, offset),
			     &off) ||
		    r16_rd32(c, sg_addr + offsetof(struct scatterlist, length),
			     &len)) {
			c->anomalies++;
			break;
		}
		if (page_link & SG_CHAIN) {
			unsigned long next;

			next = r16_canon(page_link & ~SG_PAGE_LINK_MASK);
			if (!next || (next & 7UL) || next == sg_addr ||
			    !r16_kheap_ok(next, sizeof(struct scatterlist))) {
				c->anomalies++;
				seq_printf(m,
					   "membuf_sgl=obj=%u chain_error=1\n",
					   obj);
				break;
			}
			if (++chain_jumps > R16_MAX_SG_CHAIN_JUMPS) {
				c->limit_hits++;
				truncated = true;
				break;
			}
			sg_addr = next;
			continue;
		}
		bytes_sum += (u64)len;
		pg = r16_canon(page_link & ~SG_PAGE_LINK_MASK);
		if (pg) {
			if (r16_page_pfn(c, pg, &pfn, &pa) == 0) {
				start = (u64)pa + (u64)off;
				end = start + (u64)len;
				if (len && end > start) {
					if (have && start == pend_end) {
						pend_end = end;
					} else if (have && end == pend_start) {
						pend_start = start;
					} else {
						r16_print_merged_sgl(c, m, obj,
								     &range_no,
								     &have,
								     &pend_start,
								     &pend_end,
								     &range_bytes_sum);
						pend_start = start;
						pend_end = end;
						have = true;
					}
				} else if (len) {
					c->anomalies++;
				}
			} else {
				seq_printf(m,
					   "membuf_sgl=obj=%u entry=%u error=bad_page\n",
					   obj, walked);
			}
		} else {
			c->anomalies++;
		}
		c->vmperm_sg_entries++;
		walked++;
		if (page_link & SG_END) {
			end_seen = true;
			break;
		}
		if (walked >= total)
			break;
		sg_addr += sizeof(struct scatterlist);
	}
	r16_print_merged_sgl(c, m, obj, &range_no, &have, &pend_start,
			     &pend_end, &range_bytes_sum);
	if (range_no == 0)
		seq_printf(m, "membuf_sgl=obj=%u none=1\n", obj);
	if (truncated)
		seq_printf(m,
			   "membuf_sgl_truncated=obj=%u cap=%u orig_nents=%u\n",
			   obj, R16_MAX_SG_ENTRIES, orig_nents);
	r16_print_sgl_cov(c, m, obj, walked, expected, chain_jumps, bytes_sum,
			  range_bytes_sum, vmperm_size, truncated, end_seen);
}

static bool r16_xarray_usable(struct r16_ctx *c, unsigned long xa_addr)
{
	u64 head = 0;
	u32 flags = 0;

	if (!r16_sym8_ok(xa_addr)) {
		c->anomalies++;
		return false;
	}
	if (r16_rd32(c, xa_addr + offsetof(struct xarray, xa_flags), &flags)) {
		c->anomalies++;
		return false;
	}
	(void)flags;
	if (r16_rd64(c, xa_addr + offsetof(struct xarray, xa_head), &head)) {
		c->anomalies++;
		return false;
	}
	if (!head)
		return true;
	if ((head & 3ULL) == 0ULL)
		return r16_linear_ok(head, 8);
	if ((head & 3ULL) == 2ULL) {
		unsigned long node;

		if (head <= 4096ULL)
			return false;
		node = r16_canon(head - 2ULL);
		return r16_linear_ok(node, 8);
	}
	return false;
}

static int r16_xa_member(struct r16_ctx *c, u32 handle, unsigned long obj)
{
	void *p;

	(void)c;
	if (!r16_vmperm_xa_addr)
		return 0;
	if ((int)handle == -1)
		return 0;
	p = xa_load((struct xarray *)r16_vmperm_xa_addr,
		    (unsigned long)handle);
	if (!p)
		return 0;
	return r16_canon((unsigned long)p) == r16_canon(obj) ? 1 : 0;
}

static int r16_xarray_usable_quiet(unsigned long xa_addr)
{
	u64 head = 0;
	u32 flags = 0;

	if (!xa_addr || !r16_in_module(xa_addr) || (xa_addr & 7UL))
		return 0;
	if (copy_from_kernel_nofault(&flags,
				     (const void *)(xa_addr +
						    offsetof(struct xarray,
							     xa_flags)),
				     sizeof(flags)) != 0)
		return 0;
	if (copy_from_kernel_nofault(&head,
				     (const void *)(xa_addr +
						    offsetof(struct xarray,
							     xa_head)),
				     sizeof(head)) != 0)
		return 0;
	(void)flags;
	if (!head)
		return 1;
	if ((head & 3ULL) == 0ULL)
		return r16_linear_ok(head, 8) ? 1 : 0;
	if ((head & 3ULL) == 2ULL) {
		unsigned long node;

		if (head <= 4096ULL)
			return 0;
		node = r16_canon(head - 2ULL);
		return r16_linear_ok(node, 8) ? 1 : 0;
	}
	return 0;
}

static void r16_scan_membuf_list(struct r16_ctx *c, struct seq_file *m)
{
	struct r16_mv_snap s;
	unsigned long head = r16_vmperm_list_addr;
	unsigned long node;
	unsigned long i = 0;
	struct mutex *glock;
	int xa_ok;

	if (!r16_sym8_ok(head) || !r16_sym8_ok(r16_vmperm_list_lock_addr)) {
		c->missing_symbols++;
		seq_printf(m, "membuf_list=unavailable=1\n");
		return;
	}
	xa_ok = r16_xarray_usable(c, r16_vmperm_xa_addr);
	glock = (struct mutex *)r16_vmperm_list_lock_addr;
	mutex_lock(glock);
	node = 0;
	if (r16_rdul(c, head, &node)) {
		seq_printf(m, "membuf_list=error=bad_head\n");
		goto out_unlock;
	}
	node = r16_canon(node);
	while (node != head) {
		unsigned long next = 0;
		int xa_member = 0;
		unsigned int j;
		struct mutex *olock;

		if (i >= R16_MAX_VMPERMS) {
			c->limit_hits++;
			seq_printf(m, "membuf_list_truncated=cap=%lu\n",
				   R16_MAX_VMPERMS);
			break;
		}
		if (!r16_linear_ok(node, R16_MV_OBJ_SIZE)) {
			c->anomalies++;
			seq_printf(m,
				   "membuf_list_anomaly=obj=%lu reason=bad_node\n",
				   i);
			break;
		}
		/* Pre-validate the object before taking its mutex. */
		if (r16_mv_snapshot(c, node, &s) != 0) {
			c->vmperm_bad_count++;
			seq_printf(m,
				   "membuf_list_anomaly=obj=%lu reason=bad_fields\n",
				   i);
			break;
		}
		olock = (struct mutex *)(r16_canon(node) + R16_MV_LOCK_OFF);
		mutex_lock(olock);
		if (r16_mv_snapshot(c, node, &s) != 0) {
			mutex_unlock(olock);
			c->vmperm_bad_count++;
			seq_printf(m,
				   "membuf_list_anomaly=obj=%lu reason=bad_fields_locked\n",
				   i);
			break;
		}
		c->vmperm_list_count++;
		c->vmperm_total_bytes += s.size;
		if (xa_ok)
			xa_member = r16_xa_member(c, s.handle, node);
		else
			xa_member = 2;
		seq_printf(m,
			   "membuf_list=obj=%lu handle=%d handle_hex=0x%08x state=0x%08x cur_perm=%u size=%llu nvmids=%u max_vmids=%u xa_member=%d truncated=%u\n",
			   i, (int)s.handle, s.handle, s.state, s.cur_perm,
			   (unsigned long long)s.size, s.num_vmids,
			   s.max_vmids, xa_member, s.truncated);
		for (j = 0; j < s.nread; j++)
			seq_printf(m,
				   "membuf_vmid=obj=%lu idx=%u vmid=%u perm=%u\n",
				   i, j, s.vmids[j], s.perms[j]);
		r16_print_sgl(c, m, (unsigned int)i, s.sgt, s.size);
		if (r16_rdul(c, node, &next)) {
			mutex_unlock(olock);
			c->anomalies++;
			seq_printf(m,
				   "membuf_list_anomaly=obj=%lu reason=nofault_next\n",
				   i);
			break;
		}
		mutex_unlock(olock);
		i++;
		node = r16_canon(next);
		if (node != head && !r16_linear_ok(node, 16)) {
			c->anomalies++;
			seq_printf(m,
				   "membuf_list_anomaly=next_idx=%lu reason=bad_next\n",
				   i);
			break;
		}
	}
out_unlock:
	mutex_unlock(glock);
	seq_printf(m,
		   "membuf_list_summary=entries=%lu total_bytes=%llu sg_entries=%lu sg_ranges=%lu bad=%lu\n",
		   c->vmperm_list_count, c->vmperm_total_bytes,
		   c->vmperm_sg_entries, c->vmperm_sg_ranges,
		   c->vmperm_bad_count);
}

struct r16_xa_snap {
	u64 key;
	bool valid;
	u32 state;
	u32 cur_perm;
	u32 num_vmids;
	u32 max_vmids;
	u32 handle;
	u32 nread;
	u32 truncated;
	u64 size;
	u32 vmids[R16_MAX_VMIDS];
	u32 perms[R16_MAX_VMIDS];
};

static void r16_xa_snapshot_rcu(struct r16_ctx *c, u64 key, unsigned long entry,
				struct r16_xa_snap *s)
{
	unsigned long base = r16_canon(entry);
	u64 pvm = 0, ppm = 0, psz = 0;
	u32 n = 0, m = 0, i;
	size_t need;

	s->key = key;
	s->valid = false;
	s->nread = 0;
	s->truncated = 0;
	if (!r16_in_module(r16_vmperm_xa_addr))
		return;
	if (!base || (base & 7UL) || !r16_linear_ok(base, R16_MV_OBJ_SIZE)) {
		c->anomalies++;
		return;
	}
	if (r16_rd32(c, base + R16_MV_STATE_OFF, &s->state) ||
	    r16_rd32(c, base + R16_MV_CUR_PERM_OFF, &s->cur_perm) ||
	    r16_rd32(c, base + R16_MV_NUM_VMIDS_OFF, &n) ||
	    r16_rd32(c, base + R16_MV_MAX_VMIDS_OFF, &m) ||
	    r16_rd64(c, base + R16_MV_VMIDS_PTR_OFF, &pvm) ||
	    r16_rd64(c, base + R16_MV_PERMS_PTR_OFF, &ppm) ||
	    r16_rd64(c, base + R16_MV_SIZE_OFF, &psz) ||
	    r16_rd32(c, base + R16_MV_HANDLE_OFF, &s->handle))
		return;
	if (n > m || m > R16_MAX_VMIDS_SANE || psz > (1ULL << 42))
		return;
	s->num_vmids = n;
	s->max_vmids = m;
	s->size = psz;
	if (n > R16_MAX_VMIDS) {
		c->limit_hits++;
		s->truncated = 1;
	}
	if (n == 0) {
		s->valid = true;
		return;
	}
	s->nread = n > R16_MAX_VMIDS ? R16_MAX_VMIDS : n;
	need = (size_t)s->nread * sizeof(u32);
	if (!r16_linear_ok(pvm, need) || !r16_linear_ok(ppm, need))
		return;
	for (i = 0; i < s->nread; i++) {
		u32 v = 0, p = 0;

		if (r16_rd32(c, pvm + (unsigned long)i * 4UL, &v) ||
		    r16_rd32(c, ppm + (unsigned long)i * 4UL, &p))
			return;
		s->vmids[i] = v;
		s->perms[i] = p;
	}
	s->valid = true;
}

static void r16_scan_membuf_xa(struct r16_ctx *c, struct seq_file *m)
{
	struct xarray *xa;
	struct r16_xa_snap s;
	unsigned long index = 0;
	void *entry = NULL;
	unsigned long n = 0;
	int trunc = 0;

	if (!r16_sym8_ok(r16_vmperm_xa_addr)) {
		c->missing_symbols++;
		seq_printf(m, "membuf_xa=unavailable=1\n");
		return;
	}
	if (!r16_xarray_usable_quiet(r16_vmperm_xa_addr)) {
		c->anomalies++;
		seq_printf(m, "membuf_xa=error=bad_xarray\n");
		return;
	}
	xa = (struct xarray *)r16_vmperm_xa_addr;
	__rcu_read_lock();
	entry = xa_find(xa, &index, ~0UL, XA_PRESENT);
	while (entry) {
		if (n >= R16_MAX_XA_ENTRIES) {
			trunc++;
			c->limit_hits++;
			break;
		}
		r16_xa_snapshot_rcu(c, (u64)index, (unsigned long)entry, &s);
		n++;
		__rcu_read_unlock();
		if (!s.valid) {
			seq_printf(m,
				   "membuf_xa_anomaly=key=0x%llx reason=bad_entry\n",
				   (unsigned long long)s.key);
		} else {
			u32 j;
			int match = ((u32)s.handle == (u32)s.key) ? 1 : 0;

			seq_printf(m,
				   "membuf_xa=key=0x%llx handle=%d handle_hex=0x%08x match=%d state=0x%08x cur_perm=%u size=%llu nvmids=%u max_vmids=%u truncated=%u\n",
				   (unsigned long long)s.key, (int)s.handle,
				   s.handle, match, s.state, s.cur_perm,
				   (unsigned long long)s.size, s.num_vmids,
				   s.max_vmids, s.truncated);
			for (j = 0; j < s.nread; j++)
				seq_printf(m,
					   "membuf_xa_vmid=key=0x%llx idx=%u vmid=%u perm=%u\n",
					   (unsigned long long)s.key, j,
					   s.vmids[j], s.perms[j]);
		}
		__rcu_read_lock();
		entry = xa_find_after(xa, &index, ~0UL, XA_PRESENT);
	}
	__rcu_read_unlock();
	c->vmperm_xa_count = n;
	seq_printf(m, "membuf_xa_summary=entries=%lu truncated=%d\n", n, trunc);
}

/* ------------------------------------------------------------------ */
/* qcom_iommu_util page_pool_xa traversal                               */
/* ------------------------------------------------------------------ */

struct r16_pool_result {
	u64 key;
	u32 vmid;
	u32 refs;
	u32 vmid_match;
	unsigned long pages;
	unsigned long bad;
	u64 pfn_min;
	u64 pfn_max;
	u64 pa_min;
	u64 pa_max;
};

/* Scratch for the optional exact cached-page dump (< 2048 pages). */
static u64 r16_pool_pfn_buf[R16_POOL_PFN_DUMP_MAX];

static void r16_pool_walk_one(struct r16_ctx *c, unsigned long alloc_addr,
			      u64 key, struct r16_pool_result *r)
{
	unsigned long a = r16_canon(alloc_addr);
	unsigned long head, node;
	unsigned long flags;
	u32 vmid = 0, refs = 0;
	bool first = true;
	unsigned long visited = 0;

	r->key = key;
	r->vmid = 0;
	r->refs = 0;
	r->vmid_match = 0;
	r->pages = 0;
	r->bad = 0;
	r->pfn_min = 0;
	r->pfn_max = 0;
	r->pa_min = 0;
	r->pa_max = 0;
	if (!a || (a & 7UL) || !r16_linear_ok(a, R16_POOL_OBJ_SIZE)) {
		c->anomalies++;
		c->pool_bad_count++;
		r->bad = 1;
		return;
	}
	if (r16_rd32(c, a + R16_POOL_VMID_OFF, &vmid) ||
	    r16_rd32(c, a + R16_POOL_REFS_OFF, &refs)) {
		c->anomalies++;
		c->pool_bad_count++;
		r->bad = 1;
		return;
	}
	r->vmid = vmid;
	r->refs = refs;
	r->vmid_match = (vmid == (u32)key) ? 1 : 0;
	if (!r->vmid_match) {
		c->anomalies++;
		r->bad++;
	}
	head = a + R16_POOL_LIST_OFF;
	spin_lock_irqsave((spinlock_t *)(a + R16_POOL_LOCK_OFF), flags);
	if (r16_rdul(c, head, &node) != 0) {
		c->anomalies++;
		r->bad++;
		goto out_unlock;
	}
	node = r16_canon(node);
	while (node != head) {
		unsigned long page;
		unsigned long pfn = 0, pa = 0;
		u64 priv = 0, next = 0;
		unsigned int bucket;

		if (visited >= R16_MAX_POOL_PAGES) {
			c->limit_hits++;
			r->bad++;
			break;
		}
		if (!node || (node & 7UL)) {
			c->anomalies++;
			r->bad++;
			break;
		}
		page = r16_canon(node - offsetof(struct page, lru));
		if (r16_page_pfn(c, page, &pfn, &pa) != 0) {
			r->bad++;
			break;
		}
		/* page->private carries the allocator vmid on these pages. */
		if (r16_rd64(c, page + offsetof(struct page, private), &priv) ==
		    0) {
			if ((u32)priv != vmid) {
				c->anomalies++;
				r->bad++;
			}
		} else {
			r->bad++;
		}
		if (r->pages < R16_POOL_PFN_DUMP_MAX)
			r16_pool_pfn_buf[r->pages] = pfn;
		r->pages++;
		c->pool_page_count++;
		if (first) {
			first = false;
			r->pfn_min = pfn;
			r->pfn_max = pfn;
			r->pa_min = pa;
			r->pa_max = pa;
		} else {
			if ((u64)pfn < r->pfn_min)
				r->pfn_min = pfn;
			if ((u64)pfn > r->pfn_max)
				r->pfn_max = pfn;
			if ((u64)pa < r->pa_min)
				r->pa_min = pa;
			if ((u64)pa > r->pa_max)
				r->pa_max = pa;
		}
		bucket = (unsigned int)((u64)pa >> R16_BUCKET_SHIFT);
		if (bucket < R16_BUCKETS)
			c->bucket_pages[bucket]++;
		else
			c->pool_bucket_overflow++;
		visited++;
		if (r16_rd64(c, node, &next) != 0) {
			c->anomalies++;
			r->bad++;
			break;
		}
		next = r16_canon(next);
		if (next == node) {
			c->anomalies++;
			r->bad++;
			break;
		}
		node = next;
	}
out_unlock:
	spin_unlock_irqrestore((spinlock_t *)(a + R16_POOL_LOCK_OFF), flags);
}

static void r16_scan_iommu(struct r16_ctx *c, struct seq_file *m)
{
	struct xarray *xa;
	struct mutex *glock;
	unsigned long index = 0;
	void *entry;
	int trunc = 0;
	unsigned int b;

	if (!r16_sym8_ok(r16_page_pool_xa_addr) ||
	    !r16_sym8_ok(r16_page_pool_lock_addr)) {
		c->missing_symbols++;
		seq_printf(m, "iommu_pool=unavailable=1\n");
		return;
	}
	if (!r16_xarray_usable(c, r16_page_pool_xa_addr)) {
		c->anomalies++;
		seq_printf(m, "iommu_pool=error=bad_xarray\n");
		return;
	}
	xa = (struct xarray *)r16_page_pool_xa_addr;
	glock = (struct mutex *)r16_page_pool_lock_addr;
	mutex_lock(glock);
	entry = xa_find(xa, &index, ~0UL, XA_PRESENT);
	while (entry) {
		struct r16_pool_result r;

		if (c->pool_alloc_count >= R16_MAX_POOL_ALLOCS) {
			trunc = 1;
			c->limit_hits++;
			break;
		}
		r16_pool_walk_one(c, (unsigned long)entry, (u64)index, &r);
		c->pool_alloc_count++;
		seq_printf(m,
			   "iommu_pool_alloc=key=%llu vmid=%u refs=0x%08x vmid_match=%u pages=%lu bytes=%llu pfn_min=0x%llx pfn_max=0x%llx pa_min=0x%016llx pa_max=0x%016llx bad=%lu\n",
			   (unsigned long long)r.key, r.vmid, r.refs,
			   r.vmid_match, r.pages,
			   (unsigned long long)r.pages * PAGE_SIZE,
			   (unsigned long long)r.pfn_min,
			   (unsigned long long)r.pfn_max,
			   (unsigned long long)r.pa_min,
			   (unsigned long long)r.pa_max, r.bad);
		if (r.pages <= R16_POOL_PFN_DUMP_MAX && r.bad == 0) {
			unsigned long pi;

			for (pi = 0; pi < r.pages; pi++) {
				u64 ppfn = r16_pool_pfn_buf[pi];

				seq_printf(m,
					   "iommu_pool_page=key=%llu index=%lu vmid=%u pfn=0x%llx pa=0x%016llx\n",
					   (unsigned long long)r.key, pi,
					   r.vmid, (unsigned long long)ppfn,
					   (unsigned long long)(ppfn <<
								PAGE_SHIFT));
			}
			seq_printf(m,
				   "iommu_pool_pfn_dump=key=%llu pages=%lu emitted=%lu limit=%lu complete=1\n",
				   (unsigned long long)r.key, r.pages, r.pages,
				   R16_POOL_PFN_DUMP_MAX);
		} else {
			seq_printf(m,
				   "iommu_pool_pfn_dump=key=%llu pages=%lu emitted=0 limit=%lu complete=0\n",
				   (unsigned long long)r.key, r.pages,
				   R16_POOL_PFN_DUMP_MAX);
		}
		entry = xa_find_after(xa, &index, ~0UL, XA_PRESENT);
	}
	mutex_unlock(glock);

	for (b = 0; b < R16_BUCKETS; b++) {
		u64 cnt = c->bucket_pages[b];
		u64 start;

		if (!cnt)
			continue;
		start = (u64)b << R16_BUCKET_SHIFT;
		seq_printf(m,
			   "iommu_bucket=bucket=%u start=0x%016llx size=0x%016llx pages=%llu bytes=%llu excl_mask=%u\n",
			   b, (unsigned long long)start,
			   (unsigned long long)R16_BUCKET_SIZE,
			   (unsigned long long)cnt,
			   (unsigned long long)cnt * PAGE_SIZE,
			   r16_bucket_excl_mask(b));
	}
	if (c->pool_bucket_overflow)
		seq_printf(m, "iommu_bucket_overflow=pages=%lu\n",
			   c->pool_bucket_overflow);
	if (r16_page_pool_count_addr &&
	    r16_sym8_ok(r16_page_pool_count_addr)) {
		u64 raw = 0;

		if (r16_rd64(c, r16_page_pool_count_addr, &raw) == 0)
			seq_printf(m,
				   "iommu_page_pool_count=raw=0x%016llx\n",
				   (unsigned long long)raw);
		else
			seq_printf(m, "iommu_page_pool_count=unreadable=1\n");
	}
	seq_printf(m,
		   "iommu_summary=allocs=%lu pages=%lu bytes=%llu bad=%lu truncated=%d\n",
		   c->pool_alloc_count, c->pool_page_count,
		   (unsigned long long)c->pool_page_count * PAGE_SIZE,
		   c->pool_bad_count, trunc);
}

/* ------------------------------------------------------------------ */
/* msm_kgsl global memdesc enumeration (v1.3, 100% read-only)           */
/* ------------------------------------------------------------------ */

/*
 * Layout validated against the live Stock msm_kgsl.ko (capstone):
 *   msm_kgsl:kgsl_driver + 0x438 -> active kgsl_device pointer
 *   dev + 0x10                   -> u32 device id (0 == kgsl-3d0)
 *   dev + 0x3938                 -> list_head globals (next/prev)
 *   memdesc node                 -> list_head at memdesc + 0x108
 *   memdesc + 0x18               -> u64 gpuaddr
 *   memdesc + 0x20               -> u64 physaddr
 *   memdesc + 0x28               -> u64 size
 *   memdesc + 0x30               -> u32 flags (secure bit 0x10)
 *   memdesc + 0x38               -> struct sg_table *sgt (pointer, kmalloc 0x10)
 *   memdesc + 0x60               -> struct page **pages (non-secure system)
 *   memdesc + 0x68               -> u32 page_count
 *   memdesc + 0x100              -> char *name
 * Non-secure global memdescs can legally leave sgt (0x38) NULL: the
 * kgsl_allocate_user() system-paged path stores the page array at +0x60
 * and leaves +0x38 zero, and gmu_core_map_memdesc() explicitly falls back
 * to +0x60 when +0x38 is NULL.  kgsl_memdesc_init_fixed() instead creates
 * a 1-entry sgt via kgsl_memdesc_sg_dma().  Every dereference below is a
 * nofault read and every offset/value/shape is validated fail-closed.
 */

enum r16_kgsl_state {
	R16_KGSL_OK = 0,
	R16_KGSL_NOT_FOUND,
	R16_KGSL_LAYOUT_MISMATCH,
	R16_KGSL_TRUNCATED,
};

struct r16_kgsl_g {
	unsigned int idx;
	u32 flags;
	u32 nents;
	u32 orig_nents;
	u32 walked;
	u32 chain_jumps;
	u64 size;
	u64 bytes_sum;
	u64 gap;
	unsigned long pages;
	bool secure;
	bool sgt_null;
};

/* Exact PA storage for all secure KGSL pages (<= 65536 * 8 = 512 KiB BSS). */
static u64 r16_kgsl_pa_buf[R16_MAX_KGSL_PAGES];

/*
 * kgsl_driver's active kgsl_device (kgsl_3d0) lives in msm_kgsl .bss, so
 * accept module/vmalloc addresses in addition to linear-map heap objects.
 * All dereferences still go through copy_from_kernel_nofault().
 */
static bool r16_kgsl_mem_ok(unsigned long a, size_t len)
{
	if (!r16_kaddr_ok(a, len))
		return false;
	return r16_linear_ok(a, len) || r16_vmalloc_ok(a, len) ||
	       r16_in_module(a);
}

static const char *r16_kgsl_state_name(unsigned int st)
{
	switch (st) {
	case R16_KGSL_OK:
		return "OK";
	case R16_KGSL_NOT_FOUND:
		return "NOT_FOUND";
	case R16_KGSL_LAYOUT_MISMATCH:
		return "LAYOUT_MISMATCH";
	case R16_KGSL_TRUNCATED:
		return "TRUNCATED";
	default:
		return "LAYOUT_MISMATCH";
	}
}

static void r16_kgsl_mismatch(struct r16_ctx *c, struct seq_file *m,
			      const char *code, unsigned int idx)
{
	c->anomalies++;
	c->kgsl_bad++;
	c->kgsl_state = R16_KGSL_LAYOUT_MISMATCH;
	seq_printf(m, "kgsl_error=code=%s idx=%u\n", code, idx);
}

static void r16_kgsl_limit(struct r16_ctx *c, struct seq_file *m,
			   const char *code, unsigned int idx)
{
	c->limit_hits++;
	c->kgsl_truncated = 1;
	if (c->kgsl_state == R16_KGSL_OK)
		c->kgsl_state = R16_KGSL_TRUNCATED;
	seq_printf(m, "kgsl_error=code=%s idx=%u\n", code, idx);
}

static void r16_kgsl_diag(struct seq_file *m, unsigned int idx,
			  const char *name, u64 size, u32 flags, u64 sgt_raw)
{
	seq_printf(m,
		   "kgsl_global_diag=idx=%u name=%s size=%llu flags=0x%08x sgt_raw=0x%016llx\n",
		   idx, name, (unsigned long long)size, flags,
		   (unsigned long long)sgt_raw);
}

static int r16_kgsl_read_name(struct r16_ctx *c, u64 name_ptr, char *out,
			      size_t max)
{
	unsigned long p = r16_canon((unsigned long)name_ptr);
	size_t i;

	if (!p || p > (ULONG_MAX - R16_KGSL_NAME_MAX))
		return -EINVAL;
	if (!r16_kaddr_ok(p, 1))
		return -EINVAL;
	if (!r16_linear_ok(p, 1) && !r16_in_module(p))
		return -EINVAL;
	for (i = 0; i < max; i++) {
		u8 ch = 0;

		if (r16_read_raw(c, &ch, p + (unsigned long)i, 1) != 0)
			return -EFAULT;
		if (!ch) {
			if (i == 0)
				return -EINVAL;
			out[i] = '\0';
			return 0;
		}
		if (ch < 0x20 || ch > 0x7e)
			return -EINVAL;
		out[i] = (char)ch;
	}
	return -ENAMETOOLONG;
}

static int r16_kgsl_walk_sgt(struct r16_ctx *c, struct r16_kgsl_g *g,
			     unsigned long sgt_addr, const char **code_out)
{
	u64 sgl64 = 0;
	u32 nents = 0, orig_nents = 0, total, walked = 0, chain_jumps = 0;
	unsigned long sg_addr = 0, guard = 0, pages = 0;
	u64 bytes_sum = 0;
	bool end_seen = false;

	*code_out = NULL;
	if (!sgt_addr || (sgt_addr & 7UL) ||
	    !r16_kgsl_mem_ok(sgt_addr, sizeof(struct sg_table))) {
		*code_out = "sgt_ptr_invalid";
		return -EINVAL;
	}
	if (r16_rd64(c, sgt_addr + offsetof(struct sg_table, sgl), &sgl64) ||
	    r16_rd32(c, sgt_addr + offsetof(struct sg_table, nents), &nents) ||
	    r16_rd32(c, sgt_addr + offsetof(struct sg_table, orig_nents),
		     &orig_nents)) {
		*code_out = "sgt_read_failed";
		return -EIO;
	}
	if (orig_nents == 0) {
		*code_out = "orig_nents_invalid";
		return -EINVAL;
	}
	if (orig_nents > R16_MAX_KGSL_SG_ENTRIES) {
		*code_out = "sg_entries_limit";
		return -E2BIG;
	}
	if (!nents || nents > orig_nents || nents != orig_nents) {
		*code_out = "nents_orig_mismatch";
		return -EINVAL;
	}
	total = orig_nents;
	sg_addr = r16_canon((unsigned long)sgl64);
	if (!sg_addr || (sg_addr & 7UL) ||
	    !r16_kgsl_mem_ok(sg_addr, sizeof(struct scatterlist))) {
		*code_out = "sgl_ptr_invalid";
		return -EINVAL;
	}
	while (walked < total) {
		u64 page_link = 0;
		u32 off = 0, len = 0;
		unsigned long pg, pfn, npages, k;
		u64 pages_addr;

		if (++guard > (unsigned long)total +
			    R16_MAX_SG_CHAIN_JUMPS) {
			*code_out = "sg_chain_limit";
			return -E2BIG;
		}
		if ((sg_addr & 7UL) ||
		    !r16_kgsl_mem_ok(sg_addr, sizeof(struct scatterlist))) {
			*code_out = "sg_entry_invalid";
			return -EINVAL;
		}
		if (r16_rd64(c, sg_addr +
			     offsetof(struct scatterlist, page_link),
			     &page_link) ||
		    r16_rd32(c, sg_addr +
			     offsetof(struct scatterlist, offset), &off) ||
		    r16_rd32(c, sg_addr +
			     offsetof(struct scatterlist, length), &len)) {
			*code_out = "sg_entry_read_failed";
			return -EIO;
		}
		if (page_link & SG_CHAIN) {
			unsigned long next;

			next = r16_canon(
				(unsigned long)(page_link & ~SG_PAGE_LINK_MASK));
			if (!next || (next & 7UL) || next == sg_addr ||
			    !r16_kgsl_mem_ok(next,
					      sizeof(struct scatterlist))) {
				*code_out = "sg_chain_invalid";
				return -EINVAL;
			}
			if (++chain_jumps > R16_MAX_SG_CHAIN_JUMPS) {
				*code_out = "sg_chain_limit";
				return -E2BIG;
			}
			sg_addr = next;
			continue;
		}
		if (off != 0) {
			*code_out = "sg_offset_nonzero";
			return -EINVAL;
		}
		if (!len || (len & (PAGE_SIZE - 1U))) {
			*code_out = "sg_len_invalid";
			return -EINVAL;
		}
		pg = r16_canon(
			(unsigned long)(page_link & ~SG_PAGE_LINK_MASK));
		if (!pg || !r16_page_ok(pg)) {
			*code_out = "sg_page_invalid";
			return -EINVAL;
		}
		npages = (unsigned long)(len >> PAGE_SHIFT);
		if (!npages || npages > R16_MAX_KGSL_PAGES) {
			*code_out = "pages_limit";
			return -E2BIG;
		}
		pfn = page_to_pfn((struct page *)pg);
		if (pfn > (ULONG_MAX >> PAGE_SHIFT) - npages) {
			*code_out = "pfn_range_invalid";
			return -EINVAL;
		}
		pages_addr = (u64)pg +
			     (u64)(npages - 1) * sizeof(struct page);
		if (pages_addr > (u64)ULONG_MAX ||
		    !r16_page_ok((unsigned long)pages_addr)) {
			*code_out = "sg_page_range_invalid";
			return -EINVAL;
		}
		if (npages > R16_MAX_KGSL_PAGES -
			    c->kgsl_total_walked_pages) {
			*code_out = "pages_limit";
			return -E2BIG;
		}
		c->kgsl_total_walked_pages += npages;
		pages += npages;
		bytes_sum += (u64)len;
		if (g->secure) {
			for (k = 0; k < npages; k++) {
				u64 pa = ((u64)pfn + k) << PAGE_SHIFT;
				unsigned int bucket;
				unsigned int mask;

				bucket = (unsigned int)(pa >> R16_BUCKET_SHIFT);
				if (bucket >= R16_BUCKETS) {
					*code_out = "bucket_range_invalid";
					return -EINVAL;
				}
				if (c->kgsl_secure_pages >=
				    R16_MAX_KGSL_PAGES) {
					*code_out = "secure_pages_limit";
					return -E2BIG;
				}
				r16_kgsl_pa_buf[c->kgsl_secure_pages++] = pa;
				c->kgsl_bucket_pages[bucket]++;
				mask = r16_excl_mask(pa, pa + PAGE_SIZE);
				if (mask & 1U)
					c->kgsl_excl_pages[0]++;
				if (mask & 2U)
					c->kgsl_excl_pages[1]++;
				if (mask & 4U)
					c->kgsl_excl_pages[2]++;
				if (mask & 8U)
					c->kgsl_excl_pages[3]++;
				if (!mask)
					c->kgsl_baseline_safe++;
			}
		}
		walked++;
		if (page_link & SG_END) {
			end_seen = true;
			break;
		}
		if (walked >= total)
			break;
		sg_addr += sizeof(struct scatterlist);
	}
	g->nents = nents;
	g->orig_nents = orig_nents;
	g->walked = walked;
	g->chain_jumps = chain_jumps;
	g->bytes_sum = bytes_sum;
	g->pages = pages;
	g->gap = g->size >= bytes_sum ? g->size - bytes_sum : 0;
	(void)end_seen;
	if (walked != orig_nents) {
		*code_out = "walked_mismatch";
		return -EINVAL;
	}
	if (bytes_sum != g->size) {
		*code_out = bytes_sum > g->size ?
			    "bytes_sum_exceeds_size" : "size_gap";
		return -EINVAL;
	}
	if (pages != (unsigned long)(g->size >> PAGE_SHIFT)) {
		*code_out = "pages_size_mismatch";
		return -EINVAL;
	}
	return 0;
}

static void r16_kgsl_sift(u64 *a, unsigned long start, unsigned long end)
{
	unsigned long root = start;

	while (2UL * root + 1UL < end) {
		unsigned long child = 2UL * root + 1UL;
		unsigned long swap = root;
		u64 tmp;

		if (a[swap] < a[child])
			swap = child;
		if (child + 1UL < end && a[swap] < a[child + 1UL])
			swap = child + 1UL;
		if (swap == root)
			return;
		tmp = a[root];
		a[root] = a[swap];
		a[swap] = tmp;
		root = swap;
	}
}

static void r16_kgsl_sort(u64 *a, unsigned long n)
{
	unsigned long start, end;

	if (n < 2)
		return;
	start = (n - 2) / 2;
	for (;;) {
		r16_kgsl_sift(a, start, n);
		if (!start)
			break;
		start--;
	}
	end = n;
	while (end > 1) {
		u64 tmp;

		end--;
		tmp = a[end];
		a[end] = a[0];
		a[0] = tmp;
		r16_kgsl_sift(a, 0, end);
	}
}

static void r16_kgsl_compute_runs(struct r16_ctx *c)
{
	unsigned long n = c->kgsl_secure_pages;
	unsigned long i, runs = 0, cur = 0, max_pages = 0;
	u64 prev = 0;
	bool have = false;

	c->kgsl_run_count = 0;
	c->kgsl_run_max_pages = 0;
	c->kgsl_run_max_bytes = 0;
	if (!n)
		return;
	r16_kgsl_sort(r16_kgsl_pa_buf, n);
	for (i = 0; i < n; i++) {
		u64 pa = r16_kgsl_pa_buf[i];

		if (have && pa == prev)
			continue;
		if (!have || pa != prev + PAGE_SIZE) {
			if (cur > max_pages)
				max_pages = cur;
			runs++;
			cur = 1;
			have = true;
		} else {
			cur++;
		}
		prev = pa;
	}
	if (cur > max_pages)
		max_pages = cur;
	c->kgsl_run_count = runs;
	c->kgsl_run_max_pages = max_pages;
	c->kgsl_run_max_bytes = (u64)max_pages * PAGE_SIZE;
}

/*
 * Emit the exact contiguous secure-PA runs computed above (buffer already
 * sorted by r16_kgsl_compute_runs).  Output is bounded to at most
 * R16_MAX_KGSL_RUN_OUT lines; exceeding the bound is a fail-closed
 * TRUNCATED condition rather than a silent partial list.
 */
static void r16_kgsl_emit_runs(struct r16_ctx *c, struct seq_file *m)
{
	unsigned long n = c->kgsl_secure_pages;
	unsigned long i, idx = 0, run_pages = 0;
	u64 prev = 0, run_start = 0;
	bool have = false, truncated = false;

	if (!n)
		return;
	for (i = 0; i < n; i++) {
		u64 pa = r16_kgsl_pa_buf[i];

		if (have && pa == prev)
			continue;
		if (!have) {
			have = true;
			run_start = pa;
			run_pages = 1;
			prev = pa;
			continue;
		}
		if (pa == prev + PAGE_SIZE) {
			run_pages++;
			prev = pa;
			continue;
		}
		if (idx < R16_MAX_KGSL_RUN_OUT) {
			u64 run_end = run_start +
				      (u64)run_pages * PAGE_SIZE;

			seq_printf(m,
				   "kgsl_secure_run=idx=%lu start=0x%016llx end=0x%016llx pages=%lu bytes=%llu excl_mask=%u\n",
				   idx,
				   (unsigned long long)run_start,
				   (unsigned long long)run_end,
				   run_pages,
				   (unsigned long long)run_pages * PAGE_SIZE,
				   r16_excl_mask(run_start, run_end));
			idx++;
		} else {
			truncated = true;
		}
		run_start = pa;
		run_pages = 1;
		prev = pa;
	}
	if (have) {
		if (idx < R16_MAX_KGSL_RUN_OUT) {
			u64 run_end = run_start +
				      (u64)run_pages * PAGE_SIZE;

			seq_printf(m,
				   "kgsl_secure_run=idx=%lu start=0x%016llx end=0x%016llx pages=%lu bytes=%llu excl_mask=%u\n",
				   idx,
				   (unsigned long long)run_start,
				   (unsigned long long)run_end,
				   run_pages,
				   (unsigned long long)run_pages * PAGE_SIZE,
				   r16_excl_mask(run_start, run_end));
			idx++;
		} else {
			truncated = true;
		}
	}
	if (truncated)
		r16_kgsl_limit(c, m, "secure_run_output_limit",
			       (unsigned int)R16_MAX_KGSL_RUN_OUT);
}

static void r16_scan_kgsl(struct r16_ctx *c, struct seq_file *m)
{
	unsigned long drv = r16_kgsl_driver_addr;
	unsigned long dev = 0, head, node;
	u64 dev64 = 0, head_next = 0;
	unsigned int i = 0, b, bucket_count = 0;

	c->kgsl_state = R16_KGSL_OK;
	if (!r16_sym8_ok(drv)) {
		c->kgsl_state = R16_KGSL_NOT_FOUND;
		seq_printf(m, "kgsl_error=code=driver_not_found idx=0\n");
		goto kgsl_summary;
	}
	if (r16_rd64(c, drv + R16_KGSL_DRIVER_DEV_OFF, &dev64) != 0) {
		r16_kgsl_mismatch(c, m, "driver_unreadable", 0);
		goto kgsl_summary;
	}
	dev = r16_canon((unsigned long)dev64);
	if (!dev) {
		r16_kgsl_mismatch(c, m, "dev_null", 0);
		goto kgsl_summary;
	}
	if ((dev & 7UL) ||
	    !r16_kgsl_mem_ok(dev, R16_KGSL_DEV_MIN_SIZE)) {
		r16_kgsl_mismatch(c, m, "dev_ptr_invalid", 0);
		goto kgsl_summary;
	}
	{
		u32 dev_id = 0;

		if (r16_rd32(c, dev + R16_KGSL_DEV_ID_OFF, &dev_id) != 0) {
			r16_kgsl_mismatch(c, m, "dev_id_unreadable", 0);
			goto kgsl_summary;
		}
		if (dev_id != 0) {
			r16_kgsl_mismatch(c, m, "dev_id_mismatch", 0);
			goto kgsl_summary;
		}
	}
	head = dev + R16_KGSL_DEV_LIST_OFF;
	if (!r16_kgsl_mem_ok(head, 16)) {
		r16_kgsl_mismatch(c, m, "globals_head_invalid", 0);
		goto kgsl_summary;
	}
	if (r16_rd64(c, head, &head_next) != 0) {
		r16_kgsl_mismatch(c, m, "globals_head_unreadable", 0);
		goto kgsl_summary;
	}
	node = r16_canon((unsigned long)head_next);
	while (node != head) {
		unsigned long memdesc;
		u64 size = 0, sgt64 = 0, name_ptr = 0, next64 = 0;
		u32 flags = 0;
		unsigned long sgt_addr;
		char name[R16_KGSL_NAME_MAX];
		struct r16_kgsl_g g;
		const char *code = NULL;
		int ret;

		if (i >= R16_MAX_KGSL_GLOBALS) {
			r16_kgsl_limit(c, m, "globals_limit", i);
			break;
		}
		if (node < R16_KGSL_MEMDESC_LIST_OFF || (node & 7UL)) {
			r16_kgsl_mismatch(c, m, "node_invalid", i);
			break;
		}
		memdesc = node - R16_KGSL_MEMDESC_LIST_OFF;
		if ((memdesc & 7UL) ||
		    !r16_kgsl_mem_ok(memdesc,
				     R16_KGSL_MEMDESC_OBJ_SIZE)) {
			r16_kgsl_mismatch(c, m, "node_invalid", i);
			break;
		}
		if (r16_rd64(c, memdesc + R16_KGSL_MEMDESC_SIZE_OFF,
			     &size) ||
		    r16_rd32(c, memdesc + R16_KGSL_MEMDESC_FLAGS_OFF,
			     &flags) ||
		    r16_rd64(c, memdesc + R16_KGSL_MEMDESC_SGT_OFF,
			     &sgt64) ||
		    r16_rd64(c, memdesc + R16_KGSL_MEMDESC_NAME_OFF,
			     &name_ptr)) {
			r16_kgsl_diag(m, i, "<unreadable>", size, flags,
				      sgt64);
			r16_kgsl_mismatch(c, m, "fields_unreadable", i);
			break;
		}
		if (r16_kgsl_read_name(c, name_ptr, name, sizeof(name)) != 0) {
			r16_kgsl_diag(m, i, "<invalid-name>", size, flags,
				      sgt64);
			r16_kgsl_mismatch(c, m, "name_invalid", i);
			break;
		}
		r16_kgsl_diag(m, i, name, size, flags, sgt64);
		if (!size || (size & (PAGE_SIZE - 1U))) {
			r16_kgsl_mismatch(c, m, "size_invalid", i);
			break;
		}
		if ((size >> PAGE_SHIFT) > R16_MAX_KGSL_PAGES) {
			r16_kgsl_limit(c, m, "pages_limit", i);
			break;
		}
		sgt_addr = r16_canon((unsigned long)sgt64);
		g.idx = i;
		g.size = size;
		g.flags = flags;
		g.secure = (flags & R16_KGSL_SECURE_FLAG) ? true : false;
		g.nents = 0;
		g.orig_nents = 0;
		g.walked = 0;
		g.chain_jumps = 0;
		g.bytes_sum = 0;
		g.gap = 0;
		g.pages = 0;
		g.sgt_null = false;
		if (!sgt64 && !g.secure) {
			/*
			 * Non-secure global memdescs may legally have no sgt
			 * (the system-paged path keeps pages at +0x60).
			 * Record and continue; secure globals must still
			 * walk a valid sgt below.
			 */
			g.sgt_null = true;
			ret = 0;
		} else {
			ret = r16_kgsl_walk_sgt(c, &g, sgt_addr, &code);
		}
		if (ret) {
			if (ret == -E2BIG)
				r16_kgsl_limit(c, m,
					       code ? code : "kgsl_limit", i);
			else
				r16_kgsl_mismatch(c, m,
						  code ? code : "kgsl_mismatch",
						  i);
			break;
		}
		seq_printf(m,
			   "kgsl_global=idx=%u name=%s size=%llu flags=0x%08x secure=%u nents=%u walked=%u bytes_sum=%llu gap=%llu sgt_null=%u\n",
			   g.idx, name, (unsigned long long)g.size, g.flags,
			   g.secure ? 1U : 0U, g.nents, g.walked,
			   (unsigned long long)g.bytes_sum,
			   (unsigned long long)g.gap,
			   g.sgt_null ? 1U : 0U);
		c->kgsl_globals++;
		if (g.secure)
			c->kgsl_secure_globals++;
		if (r16_rd64(c, memdesc + R16_KGSL_MEMDESC_LIST_OFF,
			     &next64) != 0) {
			r16_kgsl_mismatch(c, m, "node_next_unreadable", i);
			break;
		}
		if (!next64) {
			r16_kgsl_mismatch(c, m, "node_next_null", i);
			break;
		}
		node = r16_canon((unsigned long)next64);
		if (node == memdesc + R16_KGSL_MEMDESC_LIST_OFF) {
			r16_kgsl_mismatch(c, m, "node_list_cycle", i);
			break;
		}
		i++;
	}
	if (c->kgsl_state == R16_KGSL_OK && c->kgsl_globals == 0)
		r16_kgsl_mismatch(c, m, "globals_empty", 0);
	if (c->kgsl_state == R16_KGSL_OK && c->kgsl_secure_globals == 0)
		r16_kgsl_mismatch(c, m, "secure_globals_zero", 0);

kgsl_summary:
	r16_kgsl_compute_runs(c);
	for (b = 0; b < R16_BUCKETS; b++) {
		u64 cnt = c->kgsl_bucket_pages[b];
		u64 start;

		if (!cnt)
			continue;
		bucket_count++;
		start = (u64)b << R16_BUCKET_SHIFT;
		seq_printf(m,
			   "kgsl_secure_bucket=bucket=%u start=0x%016llx size=0x%016llx pages=%llu bytes=%llu excl_mask=%u\n",
			   b, (unsigned long long)start,
			   (unsigned long long)R16_BUCKET_SIZE,
			   (unsigned long long)cnt,
			   (unsigned long long)cnt * PAGE_SIZE,
			   r16_bucket_excl_mask(b));
	}
	seq_printf(m,
		   "kgsl_secure_runs=count=%lu pages=%lu bytes=%llu max_run_pages=%lu max_run_bytes=%llu\n",
		   c->kgsl_run_count, c->kgsl_secure_pages,
		   (unsigned long long)c->kgsl_secure_pages * PAGE_SIZE,
		   c->kgsl_run_max_pages,
		   (unsigned long long)c->kgsl_run_max_bytes);
	r16_kgsl_emit_runs(c, m);
	seq_printf(m,
		   "kgsl_secure_summary=globals=%lu secure_globals=%lu total_pages=%lu total_bytes=%llu bucket_count=%u in_excl_84a=%lu in_excl_880=%lu in_excl_8c=%lu in_excl_bc=%lu in_baseline_safe=%lu bad=%lu truncated=%lu\n",
		   c->kgsl_globals, c->kgsl_secure_globals,
		   c->kgsl_secure_pages,
		   (unsigned long long)c->kgsl_secure_pages * PAGE_SIZE,
		   bucket_count, c->kgsl_excl_pages[0],
		   c->kgsl_excl_pages[1], c->kgsl_excl_pages[2],
		   c->kgsl_excl_pages[3], c->kgsl_baseline_safe,
		   c->kgsl_bad, c->kgsl_truncated);
	seq_printf(m, "kgsl_status=%s\n", r16_kgsl_state_name(c->kgsl_state));
}

/* ------------------------------------------------------------------ */
/* /proc interface                                                      */
/* ------------------------------------------------------------------ */

static DEFINE_MUTEX(r16_report_mutex);
static struct proc_dir_entry *r16_proc_entry;

static int r16_show(struct seq_file *m, void *v)
{
	struct r16_ctx c = { 0 };
	const char *status;
	unsigned int i;
	bool resolver_ok;

	mutex_lock(&r16_report_mutex);

	c.missing_symbols = 0;
	for (i = 0; i < ARRAY_SIZE(r16_sym_slots); i++) {
		if (i == R16_SYM_PAGE_POOL_COUNT)
			continue; /* optional diagnostic symbol */
		if (r16_sym_slots[i].status != R16_SYM_OK)
			c.missing_symbols++;
	}

	seq_printf(m, "# ram16g_ro_ledger version=%s\n", R16_VERSION);
	seq_printf(m,
		   "symbols=resolver=%s module_resolver=%s vmperm_list=%s vmperm_xa=%s vmperm_list_lock=%s page_pool_xa=%s page_pool_xa_lock=%s page_pool_count=%s kgsl_driver=%s\n",
		   r16_resolver_state, r16_mod_resolver_state,
		   r16_sym_status_name(r16_sym_slots[R16_SYM_VMPERM_LIST].status),
		   r16_sym_status_name(r16_sym_slots[R16_SYM_VMPERM_XA].status),
		   r16_sym_status_name(
			   r16_sym_slots[R16_SYM_VMPERM_LIST_LOCK].status),
		   r16_sym_status_name(r16_sym_slots[R16_SYM_PAGE_POOL_XA].status),
		   r16_sym_status_name(
			   r16_sym_slots[R16_SYM_PAGE_POOL_XA_LOCK].status),
		   r16_sym_status_name(
			   r16_sym_slots[R16_SYM_PAGE_POOL_COUNT].status),
		   r16_sym_status_name(
			   r16_sym_slots[R16_SYM_KGSL_DRIVER].status));
	seq_printf(m,
		   "resolver_detail=kallsyms_lookup_name=%s module_kallsyms_lookup_name=%s kcfi_lookup=0x%08x kcfi_module=0x%08x\n",
		   r16_resolver_state, r16_mod_resolver_state,
		   r16_lookup_kcfi_seen, r16_mod_lookup_kcfi_seen);
	for (i = 0; i < ARRAY_SIZE(r16_sym_slots); i++) {
		struct r16_sym_slot *sl = &r16_sym_slots[i];

		seq_printf(m,
			   "symbol_detail=name=%s module=%s status=%s via=%s\n",
			   sl->label, sl->mod,
			   r16_sym_status_name(sl->status), sl->via);
	}
	seq_printf(m,
		   "exclude=84a:0x%llx-0x%llx,880:0x%llx-0x%llx,8c:0x%llx-0x%llx,bc:0x%llx-0x%llx\n",
		   (unsigned long long)R16_EX_84A_START,
		   (unsigned long long)R16_EX_84A_END,
		   (unsigned long long)R16_EX_880_START,
		   (unsigned long long)R16_EX_880_END,
		   (unsigned long long)R16_EX_8C_START,
		   (unsigned long long)R16_EX_8C_END,
		   (unsigned long long)R16_EX_BC_START,
		   (unsigned long long)R16_EX_BC_END);
	seq_printf(m,
		   "limits=max_vmperms=%lu max_vmids=%u max_sg_entries=%u max_xa_entries=%lu max_pool_allocs=%lu max_pool_pages=%lu max_kgsl_globals=%lu max_kgsl_sg_entries=%lu max_kgsl_pages=%lu bucket_shift=%u buckets=%u\n",
		   R16_MAX_VMPERMS, R16_MAX_VMIDS, R16_MAX_SG_ENTRIES,
		   R16_MAX_XA_ENTRIES, R16_MAX_POOL_ALLOCS,
		   R16_MAX_POOL_PAGES, R16_MAX_KGSL_GLOBALS,
		   R16_MAX_KGSL_SG_ENTRIES, R16_MAX_KGSL_PAGES,
		   R16_BUCKET_SHIFT, R16_BUCKETS);
	seq_printf(m, "kgsl_driver=%s\n",
		   r16_sym_status_name(
			   r16_sym_slots[R16_SYM_KGSL_DRIVER].status));
	if (r16_current_vmid_addr) {
		u32 cv = 0;

		if (copy_from_kernel_nofault(
			    &cv, (const void *)r16_current_vmid_addr,
			    sizeof(cv)) == 0)
			seq_printf(m,
				   "membuf_current_vmid=status=ok raw=0x%08x\n",
				   cv);
		else
			seq_printf(m,
				   "membuf_current_vmid=status=unreadable\n");
	} else {
		seq_printf(m, "membuf_current_vmid=status=unavailable\n");
	}

	if (r16_sym8_ok(r16_vmperm_list_addr) &&
	    r16_sym8_ok(r16_vmperm_list_lock_addr)) {
		r16_scan_membuf_list(&c, m);
	} else {
		seq_printf(m, "membuf_list=unavailable=1\n");
	}
	if (r16_sym8_ok(r16_vmperm_xa_addr))
		r16_scan_membuf_xa(&c, m);
	else
		seq_printf(m, "membuf_xa=unavailable=1\n");
	if (r16_sym8_ok(r16_page_pool_xa_addr) &&
	    r16_sym8_ok(r16_page_pool_lock_addr))
		r16_scan_iommu(&c, m);
	else
		seq_printf(m, "iommu_pool=unavailable=1\n");
	r16_scan_kgsl(&c, m);

	resolver_ok = r16_resolvers_ok();
	if (resolver_ok && !c.missing_symbols && !c.nofault_errors &&
	    !c.limit_hits && !c.anomalies)
		status = "OK";
	else if (resolver_ok && !c.missing_symbols && !c.nofault_errors)
		status = "PARTIAL";
	else
		status = "ERROR";

	seq_printf(m,
		   "self=status=%s version=%s nofault_errors=%lu limit_hits=%lu anomalies=%lu missing_symbols=%lu vmperm_list=%lu vmperm_xa=%lu pool_allocs=%lu pool_pages=%lu pool_bucket_overflow=%lu kgsl_status=%s kgsl_bad=%lu kgsl_truncated=%lu\n",
		   status, R16_VERSION, c.nofault_errors, c.limit_hits,
		   c.anomalies, c.missing_symbols, c.vmperm_list_count,
		   c.vmperm_xa_count, c.pool_alloc_count, c.pool_page_count,
		   c.pool_bucket_overflow,
		   r16_kgsl_state_name(c.kgsl_state), c.kgsl_bad,
		   c.kgsl_truncated);
	seq_printf(m, "end=1\n");
	mutex_unlock(&r16_report_mutex);
	return 0;
}

static int r16_open(struct inode *inode, struct file *file)
{
	return single_open(file, r16_show, NULL);
}

static const struct proc_ops r16_proc_ops = {
	.proc_open = r16_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int __init r16_init(void)
{
	r16_resolve_symbols();
	r16_proc_entry =
		proc_create(R16_PROC_NAME, 0444, NULL, &r16_proc_ops);
	if (!r16_proc_entry)
		return -ENOMEM;
	return 0;
}

static void __exit r16_exit(void)
{
	if (r16_proc_entry) {
		proc_remove(r16_proc_entry);
		r16_proc_entry = NULL;
	}
}

module_init(r16_init);
module_exit(r16_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only Stock 16GB physical page ledger diagnostic (mem_buf_dev + qcom_iommu_util + msm_kgsl global secure)");
MODULE_VERSION(R16_VERSION);
