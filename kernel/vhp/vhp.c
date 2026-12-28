// SPDX-License-Identifier: GPL-2.0
/*
 * vhp: movable-zone physical memory hotplug helper.
 *
 * This is a small, clean-room kernel module, not the proprietary vendor
 * binary.  It adds an explicitly configured aligned physical range through
 * the GPL-exported add_memory() interface.  On a kernel booted with
 * memhp_default_state=online_movable (the reference Android 16 GKI 6.12.58
 * configuration), the hot-added blocks become ZONE_MOVABLE memory and are
 * immediately available to the page allocator and reclaim path.
 *
 * Safety boundaries:
 *   - Nothing is hot-added unless both start_pa and size_mb are supplied and
 *     pass page/alignment/overflow checks.  Default state is inert.
 *   - The module never writes device memory, page tables, firmware or DTB.
 *   - It never calls vendor/hypervisor interfaces; only generic memory
 *     hotplug APIs are used.
 *   - Unloading does not remove or offline memory because that could race
 *     with live allocations; the hot-added range stays managed by the kernel
 *     until reboot.
 *   - A read-only /proc/vhp_hotplug status node reports the requested range
 *     and the result of add_memory().
 */

#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/memory_hotplug.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#define VHP_TAG "vhp: "
#define VHP_ALIGN_BYTES (128UL * 1024UL * 1024UL)

static unsigned long long start_pa;
static unsigned long size_mb;
static bool parse_cmdline;
static char *cmdline;
static bool ready;
static bool added;
static int add_rc = -EINVAL;
static struct proc_dir_entry *vhp_proc;

module_param(start_pa, ullong, 0400);
MODULE_PARM_DESC(start_pa, "Physical start address of the range to hot-add (0 = disabled)");
module_param(size_mb, ulong, 0400);
MODULE_PARM_DESC(size_mb, "Size of the range in MiB (must be a multiple of 128)");
module_param(parse_cmdline, bool, 0400);
MODULE_PARM_DESC(parse_cmdline, "Allow reading the size from the nomerge= token in the cmdline parameter");
module_param(cmdline, charp, 0400);
MODULE_PARM_DESC(cmdline, "Optional kernel command line string passed from userspace (GKI does not export saved_command_line)");

static bool vhp_has_token(const char *cmdline, const char *token)
{
	size_t len = strlen(token);
	const char *p;

	if (!cmdline || !token || !len)
		return false;
	for (p = cmdline; (p = strstr(p, token)) != NULL; p += len) {
		bool left = (p == cmdline) || (p[-1] == ' ' || p[-1] == '\t');
		char right = p[len];

		if (left && (right == '\0' || right == ' ' || right == '\t'))
			return true;
	}
	return false;
}

static int vhp_parse_command_line(void)
{
	const char *p;
	unsigned long long parsed;

	if (!parse_cmdline)
		return 0;
	if (!cmdline || !vhp_has_token(cmdline, "vhp")) {
		pr_info(VHP_TAG "not configured on command line\n");
		return -ENODEV;
	}
	p = strstr(cmdline, "nomerge=");
	if (!p) {
		pr_info(VHP_TAG "non-merge token missing\n");
		return -ENODEV;
	}
	parsed = memparse(p + strlen("nomerge="), NULL);
	if (!parsed)
		return -EINVAL;
	if (size_mb == 0) {
		if (parsed > ((~0ULL) >> 20))
			return -EOVERFLOW;
		size_mb = (unsigned long)(parsed >> 20);
	}
	return 0;
}

static int vhp_add_range(void)
{
	unsigned long long size_bytes;
	unsigned long long end;

	if (!start_pa || !size_mb) {
		pr_info(VHP_TAG "disabled: start_pa/size_mb not set\n");
		return -EINVAL;
	}
	if (size_mb > (ULONG_MAX >> 20))
		return -EOVERFLOW;
	size_bytes = (unsigned long long)size_mb << 20;
	if (!IS_ALIGNED(start_pa, PAGE_SIZE) || !IS_ALIGNED(size_bytes, PAGE_SIZE))
		return -EINVAL;
	if (!IS_ALIGNED(start_pa, VHP_ALIGN_BYTES) ||
	    !IS_ALIGNED(size_bytes, VHP_ALIGN_BYTES)) {
		pr_warn(VHP_TAG "range must be 128 MiB aligned\n");
		return -EINVAL;
	}
	if (start_pa > (~0ULL) - size_bytes)
		return -EOVERFLOW;
	end = start_pa + size_bytes;

#ifdef CONFIG_MEMORY_HOTPLUG
	pr_info(VHP_TAG "adding movable range [0x%llx, 0x%llx) (%lu MiB)\n",
		start_pa, end, size_mb);
	add_rc = add_memory(0, start_pa, size_bytes, MHP_NONE);
	if (add_rc) {
		pr_err(VHP_TAG "add_memory failed at 0x%llx: %d\n", start_pa, add_rc);
		return add_rc;
	}
	added = true;
	ready = true;
	pr_info(VHP_TAG "hot-add complete; online policy follows memhp_default_state\n");
	return 0;
#else
	pr_err(VHP_TAG "CONFIG_MEMORY_HOTPLUG is not enabled\n");
	add_rc = -EOPNOTSUPP;
	return add_rc;
#endif
}

static int vhp_show(struct seq_file *m, void *unused)
{
	(void)unused;
	seq_printf(m, "state=%s\n", added ? "added" : (ready ? "ready" : "disabled"));
	seq_printf(m, "start_pa=0x%llx\n", start_pa);
	seq_printf(m, "size_mb=%lu\n", size_mb);
	seq_printf(m, "add_rc=%d\n", add_rc);
	seq_printf(m, "add_memory_used=%u\n", added ? 1U : 0U);
	return 0;
}

static int __init vhp_init(void)
{
	int ret;

	ret = vhp_parse_command_line();
	if (ret == -ENODEV)
		return 0;
	if (ret) {
		pr_err(VHP_TAG "command line parse failed: %d\n", ret);
		return ret;
	}
	vhp_add_range();
	if (!ready && !added)
		pr_info(VHP_TAG "initialized inert\n");
	vhp_proc = proc_create_single("vhp_hotplug", 0444, NULL, vhp_show);
	if (!vhp_proc)
		pr_warn(VHP_TAG "failed to create /proc/vhp_hotplug\n");
	return 0;
}

static void __exit vhp_exit(void)
{
	if (vhp_proc)
		proc_remove(vhp_proc);
	vhp_proc = NULL;
	pr_info(VHP_TAG "unloaded; hot-added memory remains kernel-managed\n");
}

module_init(vhp_init);
module_exit(vhp_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Movable-zone physical memory hotplug helper");
MODULE_SOFTDEP("pre: memory_hotplug");
