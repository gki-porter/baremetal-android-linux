/*
 * Copyright (c) 2026 BareMetal-Linux contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Zero-libc, musl/glibc-agnostic AArch64 LD_PRELOAD Quad-LM
 * (4 x 960 = 3840x2512) DRM atomic shim.
 *
 * Intercepts ioctl(DRM_IOCTL_MODE_ATOMIC) for KDE Plasma 6 / KWin and
 * Weston/Wayland compositors on Qualcomm SM8850 SDE (Adreno 840 / KGSL),
 * splitting the 3840-wide scanout across up to four layer-mixer pipes.
 *
 * Build:
 *   make -C bridges CROSS_COMPILE=aarch64-linux-gnu- libdrm_duallm_kde.so
 */
#include <stdarg.h>

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef long int64_t;

extern int *__errno_location(void);
extern int dprintf(int, const char *, ...);
static int trace_count;
static int crtc_prop_log_count;
static int kernel_readback_count;
static int quad_rc_print_count;

#define SYS_ioctl 29
#define SYS_mmap 222
#define SYS_munmap 215

static inline int64_t raw_mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t flags, int64_t fd, uint64_t off) {
    register int64_t x8 __asm__("x8") = SYS_mmap;
    register int64_t x0 __asm__("x0") = (int64_t)addr;
    register int64_t x1 __asm__("x1") = (int64_t)len;
    register int64_t x2 __asm__("x2") = (int64_t)prot;
    register int64_t x3 __asm__("x3") = (int64_t)flags;
    register int64_t x4 __asm__("x4") = fd;
    register int64_t x5 __asm__("x5") = (int64_t)off;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static inline int64_t raw_munmap(uint64_t addr, uint64_t len) {
    register int64_t x8 __asm__("x8") = SYS_munmap;
    register int64_t x0 __asm__("x0") = (int64_t)addr;
    register int64_t x1 __asm__("x1") = (int64_t)len;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}

static inline int64_t raw_ioctl(int fd, uint64_t req, uint64_t arg) {
    register int64_t x8 __asm__("x8") = SYS_ioctl;
    register int64_t x0 __asm__("x0") = fd;
    register int64_t x1 __asm__("x1") = (int64_t)req;
    register int64_t x2 __asm__("x2") = (int64_t)arg;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2)
                     : "memory", "cc");
    return x0;
}

#define _IOC(dir,type,nr,size) (((dir)<<30)|((size)<<16)|((type)<<8)|(nr))
#define _IOWR(type,nr,sz)      _IOC(3,(type),(nr),(sz))

#define DRM_IOCTL_MODE_GETENCODER      _IOWR('d', 0xA6, sizeof(struct drm_mode_get_encoder))
#define DRM_IOCTL_MODE_CREATE_DUMB      _IOWR('d', 0xB2, sizeof(struct drm_mode_create_dumb))
#define DRM_IOCTL_MODE_MAP_DUMB         _IOWR('d', 0xB3, sizeof(struct drm_mode_map_dumb))
#define DRM_IOCTL_MODE_GETCONNECTOR      _IOWR('d', 0xA7, sizeof(struct drm_mode_get_connector))
#define DRM_IOCTL_MODE_GETPROPERTY       _IOWR('d', 0xAA, sizeof(struct drm_mode_get_property))
#define DRM_IOCTL_MODE_GETPLANERESOURCES _IOWR('d', 0xB5, sizeof(struct drm_mode_get_plane_res))
#define DRM_IOCTL_MODE_GETPLANE          _IOWR('d', 0xB6, sizeof(struct drm_mode_get_plane))
#define DRM_IOCTL_MODE_OBJ_GETPROPERTIES _IOWR('d', 0xB9, sizeof(struct drm_mode_obj_get_properties))
#define DRM_IOCTL_MODE_OBJ_SETPROPERTY  _IOWR('d', 0xBA, sizeof(struct drm_mode_obj_set_property))
#define DRM_IOCTL_MODE_ATOMIC            _IOWR('d', 0xBC, sizeof(struct drm_mode_atomic))
#define DRM_MODE_OBJECT_PLANE            0xeeeeeeee
#define DRM_MODE_OBJECT_CONNECTOR         0xc0c0c0c0
#define DRM_MODE_OBJECT_CRTC             0xcccccccc
#define DRM_MODE_TYPE_PREFERRED          (1U << 3)
#define DRM_MODE_ATOMIC_TEST_ONLY        0x0100
#define DRM_FORMAT_XR24                  0x34325258U

struct drm_mode_modeinfo {
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh;
    uint32_t flags;
    uint32_t type;
    char name[32];
};
struct drm_mode_get_connector {
    uint64_t encoders_ptr, modes_ptr, props_ptr, prop_values_ptr;
    uint32_t count_modes, count_props, count_encoders;
    uint32_t encoder_id, connector_id, connector_type, connector_type_id;
    uint32_t connection, mm_width, mm_height, subpixel, pad;
};

struct drm_mode_get_plane_res { uint64_t plane_id_ptr; uint32_t count_planes; uint32_t pad; };
struct drm_mode_get_plane {
    uint32_t plane_id, crtc_id, fb_id, possible_crtcs, gamma_size, count_format_types;
    uint64_t format_type_ptr;
};
struct drm_mode_obj_get_properties {
    uint64_t props_ptr, prop_values_ptr;
    uint32_t count_props, obj_id, obj_type, pad;
};
struct drm_mode_get_property {
    uint64_t values_ptr, enum_blob_ptr;
    uint32_t prop_id, flags;
    char name[32];
    uint32_t count_values, count_enum_blobs;
};
struct drm_mode_atomic {
    uint32_t flags, count_objs;
    uint64_t objs_ptr, count_props_ptr, props_ptr, prop_values_ptr, reserved, user_data;
};
struct drm_mode_get_encoder {
    uint32_t encoder_id, encoder_type, crtc_id, possible_crtcs, possible_clones;
};
struct drm_mode_create_dumb {
    uint32_t height, width, bpp, flags, handle, pitch;
    uint64_t size;
};
struct drm_mode_map_dumb { uint32_t handle, pad; uint64_t offset; };
struct drm_mode_obj_set_property { uint64_t value; uint32_t prop_id, obj_id, obj_type; };
extern int usleep(unsigned int);

static struct { uint32_t handle, width, height, pitch; uint64_t size, offset; int mapped; } g_dumb[4];
static int g_dumb_count;
static int g_fb_seq;
static int g_dpms_done;
static int streq(const char *, const char *);
static void memz(void *, int);

static void connector_dpms_cycle(int fd, uint32_t conn) {
    uint32_t ids[64]; uint64_t vals[64];
    struct drm_mode_obj_get_properties op;
    memz(&op, sizeof(op));
    op.obj_id = conn; op.obj_type = DRM_MODE_OBJECT_CONNECTOR;
    op.props_ptr = (uint64_t)ids; op.prop_values_ptr = (uint64_t)vals; op.count_props = 64;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, (uint64_t)&op) < 0) return;
    uint32_t dpms = 0;
    for (uint32_t i = 0; i < op.count_props && i < 64; i++) {
        struct drm_mode_get_property gp;
        memz(&gp, sizeof(gp)); gp.prop_id = ids[i];
        if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, (uint64_t)&gp) < 0) continue;
        if (streq(gp.name, "DPMS")) { dpms = ids[i]; break; }
    }
    if (!dpms) return;
    struct drm_mode_obj_set_property sp;
    memz(&sp, sizeof(sp));
    sp.prop_id = dpms; sp.obj_id = conn; sp.obj_type = DRM_MODE_OBJECT_CONNECTOR;
    sp.value = 0;
    int64_t r0 = raw_ioctl(fd, DRM_IOCTL_MODE_OBJ_SETPROPERTY, (uint64_t)&sp);
    usleep(200000);
    sp.value = 1;
    int64_t r1 = raw_ioctl(fd, DRM_IOCTL_MODE_OBJ_SETPROPERTY, (uint64_t)&sp);
    dprintf(2, "DPMS_CYCLE conn=%u dpms=%u off=%ld on=%ld\n", conn, dpms, (long)r0, (long)r1);
}

static void sample_weston_fb(int fd, int seq) {
    for (int i = 0; i < 4; i++) {
        if (!g_dumb[i].mapped || g_dumb[i].size == 0 || g_dumb[i].size > (128ULL << 20)) continue;
        uint64_t size = g_dumb[i].size;
        int64_t p = raw_mmap(0, size, 1, 1, fd, g_dumb[i].offset);
        if (p < 0 && p > -4096) continue;
        uint8_t *b = (uint8_t *)p;
        uint32_t p0 = 0, p1 = 0, p2 = 0;
        uint32_t h = g_dumb[i].height, w = g_dumb[i].width, pitch = g_dumb[i].pitch;
        p0 = *(uint32_t *)b;
        uint64_t mid = (uint64_t)(h / 2) * pitch;
        if (mid + 4 <= size) p1 = *(uint32_t *)(b + mid);
        uint64_t midx = mid + (uint64_t)(w / 2) * 4;
        if (midx + 4 <= size) p2 = *(uint32_t *)(b + midx);
        dprintf(2, "WESTON_FB_SAMPLE seq=%d i=%d off=0x%lx p0=0x%08x p1=0x%08x p2=0x%08x\n",
                seq, i, (unsigned long)g_dumb[i].offset, p0, p1, p2);
        raw_munmap((uint64_t)p, size);
    }
}

static int streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static void memz(void *p, int n) {
    uint8_t *b = (uint8_t *)p;
    while (n--) *b++ = 0;
}

enum { P_FB=0, P_CRTC, P_SX, P_SY, P_SW, P_SH, P_CX, P_CY, P_CW, P_CH, P_ROT, P_ALPHA, P_BLEND_OP, P_ZPOS, P_NUM };
static const char *pnames[P_NUM] = {
    "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H", "rotation", "alpha", "blend_op", "zpos"
};

/* One main plane plus up to three sibling planes with matching
 * possible_crtcs and XR24 support.  The 3840-wide scanout is split into
 * g_pipe_count equal slices (4x960 for the device geometry). */
#define MAX_PIPES 4
#define PANEL_W   3840U
#define PANEL_H   2512U
static int g_inited = 0;
static uint32_t g_planes[MAX_PIPES];
static uint32_t g_pp[MAX_PIPES][P_NUM];
static uint32_t g_pipe_count;
static uint32_t g_slice_w;

enum { C_CORE_CLK=0, C_CORE_AB, C_CORE_IB, C_PERF_NUM };
static const char *cperf_names[C_PERF_NUM] = { "core_clk", "core_ab", "core_ib" };
static const uint64_t cperf_values[C_PERF_NUM] = {
    650000000ULL, 8631570432ULL, 8631570432ULL
};
struct crtc_perf_map { uint32_t id, prop[C_PERF_NUM]; };
static struct crtc_perf_map g_crtc_perf[16];
static uint32_t g_crtc_perf_count;
static int crtc_perf_print_count;

static void cache_crtc_perf_props(int fd, uint32_t crtc_id, uint32_t *ids,
                                  uint32_t count) {
    struct crtc_perf_map *m = 0;
    for (uint32_t i = 0; i < g_crtc_perf_count; i++)
        if (g_crtc_perf[i].id == crtc_id) { m = &g_crtc_perf[i]; break; }
    if (!m && g_crtc_perf_count < 16) {
        m = &g_crtc_perf[g_crtc_perf_count++];
        memz(m, sizeof(*m));
        m->id = crtc_id;
    }
    if (!m) return;
    for (uint32_t i = 0; i < count; i++) {
        struct drm_mode_get_property gp;
        memz(&gp, sizeof(gp));
        gp.prop_id = ids[i];
        if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, (uint64_t)&gp) < 0) continue;
        for (int k = 0; k < C_PERF_NUM; k++)
            if (streq(gp.name, cperf_names[k])) m->prop[k] = ids[i];
    }
}

static struct crtc_perf_map *find_crtc_perf(uint32_t id) {
    for (uint32_t i = 0; i < g_crtc_perf_count; i++)
        if (g_crtc_perf[i].id == id) return &g_crtc_perf[i];
    return 0;
}

static void log_crtc_perf_state(int fd, struct crtc_perf_map *m) {
    uint32_t ids[96];
    uint64_t values[96];
    struct drm_mode_obj_get_properties op;
    memz(&op, sizeof(op));
    op.obj_id = m->id;
    op.obj_type = DRM_MODE_OBJECT_CRTC;
    op.props_ptr = (uint64_t)ids;
    op.prop_values_ptr = (uint64_t)values;
    op.count_props = 96;
    int64_t rc = raw_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, (uint64_t)&op);
    if (rc < 0) {
        dprintf(2, "CRTC_PERF_READBACK_FAIL crtc=%u\n", m->id);
        return;
    }
    uint64_t got[C_PERF_NUM] = {0, 0, 0};
    uint32_t have = 0;
    uint32_t n = op.count_props > 96 ? 96 : op.count_props;
    for (uint32_t i = 0; i < n; i++) {
        for (int k = 0; k < C_PERF_NUM; k++) {
            if (ids[i] == m->prop[k]) { got[k] = values[i]; have |= 1U << k; }
        }
    }
    dprintf(2, "CRTC_PERF_READBACK crtc=%u values=%lu,%lu,%lu present=%u\n",
            m->id, got[C_CORE_CLK], got[C_CORE_AB], got[C_CORE_IB], have);
}

static void load_plane_props(int fd, uint32_t plane_id, uint32_t out[P_NUM]) {
    uint32_t pids[64];
    uint64_t pvals[64];
    struct drm_mode_obj_get_properties op;
    memz(&op, sizeof(op));
    op.obj_id = plane_id;
    op.obj_type = DRM_MODE_OBJECT_PLANE;
    op.props_ptr = (uint64_t)pids;
    op.prop_values_ptr = (uint64_t)pvals;
    op.count_props = 64;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, (uint64_t)&op) < 0) return;
    if (op.count_props > 64) op.count_props = 64;
    for (uint32_t i = 0; i < op.count_props; i++) {
        struct drm_mode_get_property gp;
        memz(&gp, sizeof(gp));
        gp.prop_id = pids[i];
        if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, (uint64_t)&gp) < 0) continue;
        for (int k = 0; k < P_NUM; k++) {
            if (streq(gp.name, pnames[k])) out[k] = pids[i];
        }
    }
}

static int plane_supports_xr24(int fd, uint32_t plane_id) {
    uint32_t fmts[256];
    struct drm_mode_get_plane pl;
    memz(&pl, sizeof(pl));
    pl.plane_id = plane_id;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANE, (uint64_t)&pl) < 0) return 0;
    if (pl.count_format_types == 0 || pl.count_format_types > 256) return 0;
    pl.format_type_ptr = (uint64_t)fmts;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANE, (uint64_t)&pl) < 0) return 0;
    uint32_t n = pl.count_format_types > 256 ? 256 : pl.count_format_types;
    for (uint32_t i = 0; i < n; i++)
        if (fmts[i] == DRM_FORMAT_XR24) return 1;
    return 0;
}

static void init_quadlm(int fd, uint32_t main_plane) {
    uint32_t planes[64];
    struct drm_mode_get_plane_res pres;
    memz(&pres, sizeof(pres));
    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, (uint64_t)&pres) < 0) return;
    if (pres.count_planes > 64) pres.count_planes = 64;
    pres.plane_id_ptr = (uint64_t)planes;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, (uint64_t)&pres) < 0) return;

    struct drm_mode_get_plane mp;
    memz(&mp, sizeof(mp));
    mp.plane_id = main_plane;
    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANE, (uint64_t)&mp) < 0) return;

    g_pipe_count = 1;
    g_planes[0] = main_plane;

    /* Pass 0 prefers unbound pipes; pass 1 accepts any matching pipe. */
    for (int pass = 0; pass < 2 && g_pipe_count < MAX_PIPES; pass++) {
        for (uint32_t i = 0; i < pres.count_planes && g_pipe_count < MAX_PIPES; i++) {
            uint32_t pid = planes[i];
            if (pid == main_plane) continue;
            int dup = 0;
            for (uint32_t j = 0; j < g_pipe_count; j++)
                if (g_planes[j] == pid) { dup = 1; break; }
            if (dup) continue;
            struct drm_mode_get_plane pl;
            memz(&pl, sizeof(pl));
            pl.plane_id = pid;
            if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPLANE, (uint64_t)&pl) < 0) continue;
            if (!(pl.possible_crtcs & mp.possible_crtcs)) continue;
            if (pass == 0 && pl.crtc_id != 0) continue;
            if (!plane_supports_xr24(fd, pid)) continue;
            g_planes[g_pipe_count++] = pid;
        }
    }

    if (g_pipe_count < 2) return;
    g_slice_w = PANEL_W / g_pipe_count;
    if (g_slice_w == 0) return;
    for (uint32_t i = 0; i < g_pipe_count; i++)
        load_plane_props(fd, g_planes[i], g_pp[i]);
    g_inited = 1;
    dprintf(2, "QUADLM_BLEND p0=%u alpha=%u blend_op=%u zpos=%u\n",
            g_planes[0], g_pp[0][P_ALPHA], g_pp[0][P_BLEND_OP], g_pp[0][P_ZPOS]);
}

int ioctl(int fd, unsigned long req, ...) {
    va_list ap;
    va_start(ap, req);
    uint64_t arg = va_arg(ap, uint64_t);
    va_end(ap);

    /* musl declares ioctl(int, int, ...), sign-extending bit-31 ioctl numbers to 0xffffffffc0xxxxxx */
    uint32_t ureq = (uint32_t)req;

    /* Native connector mode order is preserved so the panel cold-wakes at its
     * preferred 120Hz (VFP=72) mode; the old 60Hz PREFERRED hijack is removed. */

    /* Hide IN_FORMATS blob property so Weston falls back to deduplicated GETPLANE formats */
    if (ureq == (uint32_t)DRM_IOCTL_MODE_GETPROPERTY && arg != 0) {
        int64_t r = raw_ioctl(fd, ureq, arg);
        if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
        struct drm_mode_get_property *gp = (struct drm_mode_get_property *)arg;
        if (streq(gp->name, "IN_FORMATS")) {
            gp->name[0] = 'X';
        }
        return (int)r;
    }

    /* Deduplicate fourcc formats returned by Qualcomm msm_drm GETPLANE (prevents Weston 14 assert) */
    if (ureq == (uint32_t)DRM_IOCTL_MODE_GETPLANE && arg != 0) {
        int64_t r = raw_ioctl(fd, ureq, arg);
        if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
        struct drm_mode_get_plane *pl = (struct drm_mode_get_plane *)arg;
        if (pl->format_type_ptr != 0 && pl->count_format_types > 1 && pl->count_format_types <= 256) {
            uint32_t *fmts = (uint32_t *)pl->format_type_ptr;
            uint32_t out_n = 0;
            for (uint32_t i = 0; i < pl->count_format_types; i++) {
                int dup = 0;
                for (uint32_t j = 0; j < out_n; j++) {
                    if (fmts[j] == fmts[i]) { dup = 1; break; }
                }
                if (!dup) fmts[out_n++] = fmts[i];
            }
            pl->count_format_types = out_n;
        }
        return (int)r;
    }

    if (ureq == (uint32_t)DRM_IOCTL_MODE_GETENCODER && arg != 0) {
        int64_t r = raw_ioctl(fd, ureq, arg);
        if (r >= 0) {
            struct drm_mode_get_encoder *e = (struct drm_mode_get_encoder *)arg;
            if (e->possible_crtcs & 1U) {
                uint32_t orig = e->possible_crtcs;
                e->possible_crtcs = 1U;
                dprintf(2, "ENC_PIN_CRTC0 enc=%u orig=0x%x -> 0x1\n", e->encoder_id, orig);
            }
        }
        if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
        return (int)r;
    }
    if (ureq == (uint32_t)DRM_IOCTL_MODE_CREATE_DUMB && arg != 0) {
        int64_t r = raw_ioctl(fd, ureq, arg);
        if (r >= 0) {
            struct drm_mode_create_dumb *d = (struct drm_mode_create_dumb *)arg;
            for (int i = 3; i > 0; i--) g_dumb[i] = g_dumb[i - 1];
            g_dumb[0].handle = d->handle; g_dumb[0].width = d->width; g_dumb[0].height = d->height;
            g_dumb[0].pitch = d->pitch; g_dumb[0].size = d->size; g_dumb[0].offset = 0; g_dumb[0].mapped = 0;
            if (g_dumb_count < 4) g_dumb_count++;
        }
        if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
        return (int)r;
    }
    if (ureq == (uint32_t)DRM_IOCTL_MODE_MAP_DUMB && arg != 0) {
        int64_t r = raw_ioctl(fd, ureq, arg);
        if (r >= 0) {
            struct drm_mode_map_dumb *m = (struct drm_mode_map_dumb *)arg;
            for (int i = 0; i < 4; i++)
                if (g_dumb[i].handle == m->handle) { g_dumb[i].offset = m->offset; g_dumb[i].mapped = 1; break; }
        }
        if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
        return (int)r;
    }
    if (ureq == (uint32_t)DRM_IOCTL_MODE_ATOMIC && arg != 0) {
        struct drm_mode_atomic *in = (struct drm_mode_atomic *)arg;
        if (!(in->flags & DRM_MODE_ATOMIC_TEST_ONLY) && g_fb_seq < 8) {
            sample_weston_fb(fd, g_fb_seq);
            g_fb_seq++;
        }
        if (in->count_objs > 0 && in->count_objs <= 30) {
            uint32_t *in_objs = (uint32_t *)in->objs_ptr;
            uint32_t *in_cnts = (uint32_t *)in->count_props_ptr;
            uint32_t *in_props = (uint32_t *)in->props_ptr;
            uint64_t *in_vals = (uint64_t *)in->prop_values_ptr;

            uint32_t total_props = 0;
            for (uint32_t i = 0; i < in->count_objs; i++) total_props += in_cnts[i];
            if (total_props <= 240) {
                /* Capacity: at most 30 input objects/240 props, up to 3 sibling
                 * planes (11 props each) and four main-plane geometry props. */
                uint32_t out_objs[40];
                uint32_t out_cnts[40];
                uint32_t out_props[640];
                uint64_t out_vals[640];
                uint32_t n_objs = in->count_objs;
                uint32_t off = 0;
                int need_split = 0;
                int main_idx = -1;
                uint64_t lvals[P_NUM];
                int has_lval[P_NUM];
                for (int k = 0; k < P_NUM; k++) { lvals[k] = 0; has_lval[k] = 0; }

                /* First pass: detect the Weston main plane (the 3840-wide object). */
                if (!g_inited) {
                    uint32_t scan = 0;
                    for (uint32_t i = 0; i < n_objs && !g_inited; i++) {
                        uint32_t oid = in_objs[i];
                        uint32_t cnt = in_cnts[i];
                        for (uint32_t j = 0; j < cnt; j++) {
                            if (in_vals[scan + j] == 3840ULL || in_vals[scan + j] == (3840ULL << 16)) {
                                init_quadlm(fd, oid);
                                break;
                            }
                        }
                        scan += cnt;
                    }
                }

                if (g_inited) {
                    for (uint32_t i = 0; i < n_objs; i++)
                        if (in_objs[i] == g_planes[0]) { main_idx = (int)i; break; }
                    if (main_idx >= 0) {
                        uint32_t scan = 0;
                        for (int i = 0; i < main_idx; i++) scan += in_cnts[i];
                        for (uint32_t j = 0; j < in_cnts[main_idx]; j++) {
                            for (int k = 0; k < P_NUM; k++) {
                                if (in_props[scan + j] == g_pp[0][k]) {
                                    lvals[k] = in_vals[scan + j];
                                    has_lval[k] = 1;
                                }
                            }
                        }
                    }
                    if ((has_lval[P_SW] && lvals[P_SW] > (960ULL << 16)) ||
                        (has_lval[P_CW] && lvals[P_CW] > 960ULL)) {
                        need_split = 1;
                    }
                }

                uint32_t out_n = 0;
                uint32_t out_off = 0;
                for (uint32_t i = 0; i < n_objs; i++) {
                    uint32_t oid = in_objs[i];
                    int is_sibling = 0;
                    if (g_inited) {
                        for (uint32_t k = 1; k < g_pipe_count; k++)
                            if (oid == g_planes[k]) { is_sibling = 1; break; }
                    }
                    if (is_sibling) {
                        /* Hide Weston's unused-plane disable for our sibling pipes. */
                        off += in_cnts[i];
                        continue;
                    }

                    uint32_t base_cnt = in_cnts[i];
                    out_objs[out_n] = oid;
                    for (uint32_t j = 0; j < base_cnt; j++) {
                        uint32_t pid = in_props[off + j];
                        uint64_t val = in_vals[off + j];
                        if (g_inited && oid == g_planes[0]) {
                            for (int k = 0; k < P_NUM; k++) {
                                if (pid == g_pp[0][k]) {
                                    lvals[k] = val;
                                    has_lval[k] = 1;
                                }
                            }
                            if (need_split) {
                                if (pid == g_pp[0][P_SX]) val = 0;
                                else if (pid == g_pp[0][P_SW]) val = (uint64_t)g_slice_w << 16;
                                else if (pid == g_pp[0][P_CX]) val = 0;
                                else if (pid == g_pp[0][P_CW]) val = g_slice_w;
                            }
                        }
                        out_props[out_off + j] = pid;
                        out_vals[out_off + j] = val;
                    }

                    uint32_t w = out_off + base_cnt;
                    if (g_inited && oid == g_planes[0]) {
                        if (need_split) {
                            /* The 4 geometry properties must all be present on
                             * the main pipe for a coherent 960-wide slice. */
                            if (!has_lval[P_SX] && g_pp[0][P_SX]) {
                                out_props[w] = g_pp[0][P_SX]; out_vals[w] = 0; w++; base_cnt++;
                            }
                            if (!has_lval[P_SW] && g_pp[0][P_SW]) {
                                out_props[w] = g_pp[0][P_SW]; out_vals[w] = (uint64_t)g_slice_w << 16; w++; base_cnt++;
                            }
                            if (!has_lval[P_CX] && g_pp[0][P_CX]) {
                                out_props[w] = g_pp[0][P_CX]; out_vals[w] = 0; w++; base_cnt++;
                            }
                            if (!has_lval[P_CW] && g_pp[0][P_CW]) {
                                out_props[w] = g_pp[0][P_CW]; out_vals[w] = g_slice_w; w++; base_cnt++;
                            }
                        } else if (has_lval[P_FB] && lvals[P_FB] != 0 && !has_lval[P_CX] && g_pp[0][P_CX]) {
                            /* FB-only commits must keep the main pipe at slice 0. */
                            out_props[w] = g_pp[0][P_CX]; out_vals[w] = 0; w++; base_cnt++;
                        }
                    }
                    if (g_inited && oid == g_planes[0]) {
                        for (int k = P_ALPHA; k <= P_ZPOS; k++) {
                            uint32_t pid = g_pp[0][k];
                            uint64_t v = (k == P_ALPHA) ? 65535ULL : (k == P_BLEND_OP ? 1ULL : 0ULL);
                            int found = 0;
                            for (uint32_t j = 0; j < base_cnt; j++)
                                if (out_props[out_off + j] == pid) { out_vals[out_off + j] = v; found = 1; break; }
                            if (!found && pid) {
                                out_props[out_off + base_cnt] = pid;
                                out_vals[out_off + base_cnt] = v;
                                base_cnt++;
                            }
                        }
                    }
                    out_cnts[out_n] = base_cnt;

                    struct crtc_perf_map *cm = find_crtc_perf(oid);
                    if (cm) {
                        int found_all = 1;
                        for (int k = 0; k < C_PERF_NUM; k++)
                            if (!cm->prop[k]) found_all = 0;
                        if (found_all) {
                            for (int k = 0; k < C_PERF_NUM; k++) {
                                uint32_t j;
                                for (j = 0; j < out_cnts[out_n]; j++)
                                    if (out_props[out_off + j] == cm->prop[k]) break;
                                if (j == out_cnts[out_n]) {
                                    out_props[out_off + j] = cm->prop[k];
                                    out_cnts[out_n]++;
                                }
                                out_vals[out_off + j] = cperf_values[k];
                            }
                            if (crtc_perf_print_count < 12) {
                                crtc_perf_print_count++;
                                dprintf(2, "CRTC_PERF_SUBMIT crtc=%u core_clk=%lu core_ab=%lu core_ib=%lu ids=%u,%u,%u\n",
                                        cm->id, cperf_values[C_CORE_CLK], cperf_values[C_CORE_AB],
                                        cperf_values[C_CORE_IB], cm->prop[C_CORE_CLK],
                                        cm->prop[C_CORE_AB], cm->prop[C_CORE_IB]);
                            }
                        } else {
                            if (crtc_perf_print_count < 12) {
                                crtc_perf_print_count++;
                                dprintf(2, "CRTC_PERF_SKIP crtc=%u missing=%u,%u,%u\n", cm->id,
                                        cm->prop[C_CORE_CLK], cm->prop[C_CORE_AB], cm->prop[C_CORE_IB]);
                            }
                        }
                    }
                    out_off += out_cnts[out_n];
                    out_n++;
                    off += in_cnts[i];
                }

                if (g_inited && out_n > 0 && (need_split || has_lval[P_FB])) {
                    int disable = has_lval[P_FB] && lvals[P_FB] == 0;
                    int fb_only = !need_split && has_lval[P_FB] && lvals[P_FB] != 0;
                    for (uint32_t p = 1; p < g_pipe_count; p++) {
                        uint32_t rcnt = 0;
                        out_objs[out_n] = g_planes[p];
                        if (disable) {
                            if (g_pp[p][P_FB]) {
                                out_props[out_off + rcnt] = g_pp[p][P_FB];
                                out_vals[out_off + rcnt] = 0; rcnt++;
                            }
                            if (g_pp[p][P_CRTC]) {
                                out_props[out_off + rcnt] = g_pp[p][P_CRTC];
                                out_vals[out_off + rcnt] = 0; rcnt++;
                            }
                            if (g_pp[p][P_CX]) {
                                out_props[out_off + rcnt] = g_pp[p][P_CX];
                                out_vals[out_off + rcnt] = 0; rcnt++;
                            }
                        } else if (fb_only) {
                            if (g_pp[p][P_FB]) {
                                out_props[out_off + rcnt] = g_pp[p][P_FB];
                                out_vals[out_off + rcnt] = lvals[P_FB]; rcnt++;
                            }
                            if (g_pp[p][P_CX]) {
                                out_props[out_off + rcnt] = g_pp[p][P_CX];
                                out_vals[out_off + rcnt] = (uint64_t)p * g_slice_w; rcnt++;
                            }
                            if (g_pp[p][P_ALPHA]) {
                                out_props[out_off + rcnt] = g_pp[p][P_ALPHA]; out_vals[out_off + rcnt] = 65535ULL; rcnt++;
                            }
                            if (g_pp[p][P_BLEND_OP]) {
                                out_props[out_off + rcnt] = g_pp[p][P_BLEND_OP]; out_vals[out_off + rcnt] = 1ULL; rcnt++;
                            }
                            if (g_pp[p][P_ZPOS]) {
                                out_props[out_off + rcnt] = g_pp[p][P_ZPOS]; out_vals[out_off + rcnt] = 0ULL; rcnt++;
                            }
                        } else {
                            uint64_t v[P_NUM];
                            v[P_FB]   = lvals[P_FB];
                            v[P_CRTC] = has_lval[P_CRTC] ? lvals[P_CRTC] : 0;
                            v[P_SX]   = (uint64_t)p * g_slice_w << 16;
                            v[P_SY]   = has_lval[P_SY] ? lvals[P_SY] : 0;
                            v[P_SW]   = (uint64_t)g_slice_w << 16;
                            v[P_SH]   = has_lval[P_SH] ? lvals[P_SH] : ((uint64_t)PANEL_H << 16);
                            v[P_CX]   = (uint64_t)p * g_slice_w;
                            v[P_CY]   = has_lval[P_CY] ? lvals[P_CY] : 0;
                            v[P_CW]   = g_slice_w;
                            v[P_CH]   = has_lval[P_CH] ? lvals[P_CH] : PANEL_H;
                            v[P_ROT]  = (has_lval[P_ROT] && lvals[P_ROT]) ? lvals[P_ROT] : 1ULL;
                            v[P_ALPHA] = 65535ULL;
                            v[P_BLEND_OP] = 1ULL;
                            v[P_ZPOS] = 0ULL;
                            for (int k = 0; k < P_NUM; k++) {
                                if (!g_pp[p][k]) continue;
                                if (k == P_CRTC && !has_lval[P_CRTC]) continue;
                                out_props[out_off + rcnt] = g_pp[p][k];
                                out_vals[out_off + rcnt] = v[k];
                                rcnt++;
                            }
                        }
                        out_cnts[out_n] = rcnt;
                        out_n++;
                        out_off += rcnt;
                    }

                    struct drm_mode_atomic patched = *in;
                    patched.count_objs = out_n;
                    patched.objs_ptr = (uint64_t)out_objs;
                    patched.count_props_ptr = (uint64_t)out_cnts;
                    patched.props_ptr = (uint64_t)out_props;
                    patched.prop_values_ptr = (uint64_t)out_vals;
                    if (trace_count++ < 8) {
                        dprintf(2, "QUADLM flags=%x main=%u pipes=%u split=%d fb=%d\n",
                                in->flags, g_planes[0], g_pipe_count, need_split,
                                disable ? 2 : (fb_only ? 1 : 0));
                        for (uint32_t p = 1; p < g_pipe_count; p++)
                            dprintf(2, "QUADLM_PIPE k=%u id=%u src_x=%lu src_w=%lu crtc_x=%lu crtc_w=%lu fb=%lu\n",
                                    p, g_planes[p], (unsigned long)p * g_slice_w << 16,
                                    (unsigned long)g_slice_w << 16,
                                    (unsigned long)p * g_slice_w,
                                    (unsigned long)g_slice_w, lvals[P_FB]);
                    }
                    int64_t r = raw_ioctl(fd, req, (uint64_t)&patched);
                    if (r >= 0 && !(in->flags & DRM_MODE_ATOMIC_TEST_ONLY) && g_fb_seq >= 8 && !g_dpms_done) {
                        g_dpms_done = 1;
                        connector_dpms_cycle(fd, 69);
                    }
                    if (quad_rc_print_count < 8) {
                        quad_rc_print_count++;
                        dprintf(2, "QUADLM_ATOMIC_RC rc=%ld planes=%u objs=%u\n",
                                (long)r, g_pipe_count, out_n);
                    }
                    if (r >= 0 && !(in->flags & DRM_MODE_ATOMIC_TEST_ONLY) && kernel_readback_count < 8) {
                        kernel_readback_count++;
                        for (uint32_t ti = 0; ti < out_n; ti++) {
                            struct crtc_perf_map *cm = find_crtc_perf(out_objs[ti]);
                            if (cm) log_crtc_perf_state(fd, cm);
                        }
                    }
                    if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
                    return (int)r;
                }
            }
        }
    }

    int64_t r = raw_ioctl(fd, req, arg);
    if (r >= 0 && ureq == (uint32_t)DRM_IOCTL_MODE_OBJ_GETPROPERTIES && arg != 0) {
        struct drm_mode_obj_get_properties *op = (struct drm_mode_obj_get_properties *)arg;
        if (op->obj_type == DRM_MODE_OBJECT_CRTC && op->props_ptr != 0 && op->prop_values_ptr != 0 && op->count_props <= 96) {
            uint32_t *ids = (uint32_t *)op->props_ptr;
            uint64_t *values = (uint64_t *)op->prop_values_ptr;
            uint32_t n = op->count_props;
            /* Cache every distinct CRTC once, unconditionally. */
            if (!find_crtc_perf(op->obj_id))
                cache_crtc_perf_props(fd, op->obj_id, ids, n);
            if (crtc_prop_log_count < 4) {
                crtc_prop_log_count++;
                dprintf(2, "DRM_CRTC_PROPERTY_LIST crtc=%u count=%u\n", op->obj_id, n);
                for (uint32_t i = 0; i < n; i++) {
                    struct drm_mode_get_property gp;
                    uint64_t bounds[16];
                    memz(&gp, sizeof(gp));
                    memz(bounds, sizeof(bounds));
                    gp.prop_id = ids[i];
                    gp.values_ptr = (uint64_t)bounds;
                    gp.count_values = 16;
                    if (raw_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, (uint64_t)&gp) >= 0 &&
                        (streq(gp.name, "core_clk") || streq(gp.name, "core_ab") ||
                         streq(gp.name, "core_ib") || streq(gp.name, "llcc_ab") ||
                         streq(gp.name, "llcc_ib") || streq(gp.name, "dram_ab") ||
                         streq(gp.name, "dram_ib")))
                        dprintf(2, "DRM_CRTC_PROPERTY crtc=%u id=%u name=%s value=%lu flags=%x nvalues=%u bound0=%lu bound1=%lu\n",
                                op->obj_id, ids[i], gp.name, values[i], gp.flags,
                                gp.count_values, bounds[0], bounds[1]);
                }
            }
        }
    }

    if (r < 0 && r > -4096) { *__errno_location() = (int)(-r); return -1; }
    return (int)r;
}
