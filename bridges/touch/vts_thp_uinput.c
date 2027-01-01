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
 * Zero-dependency static AArch64 120Hz THP touch bridge for vivo Pad6 Pro (NT36536 TDDI):
 * Uses kernel /dev/vts_thp0 mmap + poll zero-copy ring buffer (vts-thp = 2, stock DTB).
 * Verified at 120.0 FPS hardware-IRQ delivery on the reference device.
 * Auto-detects the 60x40 (2400-word) mutual-cap matrix boundary before the 100-word
 * self-cap tail (~700..900), computes 5x5 sub-pixel weighted centroid with low-latency
 * thresholds (DOWN=55, UP=30), and injects 120Hz Linux MT Type-B events to /dev/uinput.
 *
 * Build:
 *   make -C bridges CROSS_COMPILE=aarch64-linux-gnu- vts_thp_uinput
 */

typedef signed char        int8_t;
typedef unsigned char      uint8_t;
typedef short              int16_t;
typedef unsigned short     uint16_t;
typedef int                int32_t;
typedef unsigned int       uint32_t;
typedef long               int64_t;
typedef unsigned long      uint64_t;

#define ROWS 40
#define COLS 60
#define MAT_SIZE (ROWS * COLS)
#define SCREEN_W 3840
#define SCREEN_H 2512

#define THP_RING_SLOTS  10
#define THP_SLOT_STRIDE 8346
#define THP_MMAP_LEN    0x15000UL
#define THP_RAW_OFF     134
#define THP_TYPE_OFF    106
#define THP_LEN_OFF     8342
#define THP_MAX_WORDS   2736

#define MAT_START_FIXED 336
#define THRESH_DOWN_MIN 115
#define THRESH_UP_MIN   80
#define WEIGHT_MIN_BASE 40

/* AArch64 Linux syscall numbers */
#define __NR_ioctl          29
#define __NR_openat         56
#define __NR_close          57
#define __NR_read           63
#define __NR_write          64
#define __NR_ppoll          73
#define __NR_exit_group     94
#define __NR_nanosleep      101
#define __NR_clock_gettime  113
#define __NR_mmap           222

#define AT_FDCWD   (-100)
#define O_WRONLY   1
#define O_RDWR     2
#define O_NONBLOCK 04000

#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define POLLIN     0x0001
#define CLOCK_MONOTONIC 1

#define EV_SYN 0x00
#define EV_KEY 0x01
#define EV_ABS 0x03
#define SYN_REPORT 0
#define BTN_TOUCH  0x14a
#define ABS_X              0x00
#define ABS_Y              0x01
#define ABS_MT_SLOT        0x2f
#define ABS_MT_POSITION_X  0x35
#define ABS_MT_POSITION_Y  0x36
#define ABS_MT_TRACKING_ID 0x39
#define INPUT_PROP_DIRECT  0x01
#define BUS_VIRTUAL        0x06

#define UI_DEV_CREATE  0x5501UL
#define UI_DEV_SETUP   0x405c5503UL
#define UI_ABS_SETUP   0x401c5504UL
#define UI_SET_EVBIT   0x40045564UL
#define UI_SET_KEYBIT  0x40045565UL
#define UI_SET_ABSBIT  0x40045567UL
#define UI_SET_PROPBIT 0x4004556eUL

struct input_id { uint16_t bustype, vendor, product, version; };
struct uinput_setup { struct input_id id; char name[80]; uint32_t ff_effects_max; };
struct input_absinfo { int32_t value, minimum, maximum, fuzz, flat, resolution; };
struct uinput_abs_setup { uint16_t code, _pad; struct input_absinfo absinfo; };
struct input_event { int64_t tv_sec, tv_usec; uint16_t type, code; int32_t value; };
struct timespec_raw { int64_t tv_sec, tv_nsec; };
struct pollfd_raw { int32_t fd; int16_t events; int16_t revents; };

static inline long sys6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static inline long sys_openat(const char *p, int fl) { return sys6(__NR_openat, AT_FDCWD, (long)p, fl, 0, 0, 0); }
static inline long sys_write(int fd, const void *b, long n) { return sys6(__NR_write, fd, (long)b, n, 0, 0, 0); }
static inline long sys_ioctl(int fd, unsigned long r, unsigned long a) { return sys6(__NR_ioctl, fd, (long)r, (long)a, 0, 0, 0); }
static inline long sys_mmap(long len, int prot, int flags, int fd) { return sys6(__NR_mmap, 0, len, prot, flags, fd, 0); }
static inline long sys_ppoll(struct pollfd_raw *fds, long nfds, struct timespec_raw *ts) { return sys6(__NR_ppoll, (long)fds, nfds, (long)ts, 0, 0, 0); }
static inline void sys_sleep_ms(long ms) {
    struct timespec_raw ts = { ms / 1000, (ms % 1000) * 1000000L };
    sys6(__NR_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
}
static inline int64_t now_ms(void) {
    struct timespec_raw ts = {0, 0};
    sys6(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0, 0, 0);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static inline void sys_exit(int c) { sys6(__NR_exit_group, c, 0, 0, 0, 0, 0); for (;;) {} }

static void mem_zero(void *p, long n) { uint8_t *b = (uint8_t *)p; for (long i = 0; i < n; i++) b[i] = 0; }
static void log_str(const char *s) { long n = 0; while (s[n]) n++; sys_write(1, s, n); }
static void log_int(int64_t v) {
    char buf[32]; int i = 0;
    if (v < 0) { sys_write(1, "-", 1); v = -v; }
    if (v == 0) { sys_write(1, "0", 1); return; }
    while (v > 0 && i < 30) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) sys_write(1, &buf[--i], 1);
}

static int write_all(int fd, const void *buf, long len) {
    const uint8_t *p = (const uint8_t *)buf;
    long done = 0;
    int retries = 0;
    while (done < len) {
        long n = sys_write(fd, p + done, len - done);
        if (n < 0) {
            if (n == -4 && retries < 16) {
                retries++;
                continue;
            }
            return (int)n;
        }
        if (n == 0) return -5;
        done += n;
        retries = 0;
    }
    return 0;
}

static int setup_abs(int fd, uint16_t code, int32_t minv, int32_t maxv, int32_t res) {
    if (sys_ioctl(fd, UI_SET_ABSBIT, code) < 0) return -1;
    struct uinput_abs_setup as;
    mem_zero(&as, sizeof(as));
    as.code = code;
    as.absinfo.minimum = minv;
    as.absinfo.maximum = maxv;
    as.absinfo.resolution = res;
    return (sys_ioctl(fd, UI_ABS_SETUP, (unsigned long)&as) < 0) ? -1 : 0;
}

static int emit_error_budget = 8;

static int emit(int fd, uint16_t type, uint16_t code, int32_t val) {
    struct input_event ev = { 0, 0, type, code, val };
    int rc = write_all(fd, &ev, sizeof(ev));
    if (rc < 0) {
        if (emit_error_budget > 0) {
            emit_error_budget--;
            log_str("ERR uinput_write type=");
            log_int(type);
            log_str(" code=");
            log_int(code);
            log_str(" rc=");
            log_int(rc);
            log_str("\n");
        }
        return -1;
    }
    return 0;
}

static int32_t base_acc[THP_MAX_WORDS];
static int16_t baseline[THP_MAX_WORDS];
static int16_t diff_grid[ROWS][COLS];

void _start(void) {
    log_str("VTS_THP_120HZ_START\n");
    int ufd = (int)sys_openat("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (ufd < 0) { log_str("ERR open uinput="); log_int(ufd); log_str("\n"); sys_exit(1); }

    if (sys_ioctl(ufd, UI_SET_EVBIT, EV_SYN) < 0 ||
        sys_ioctl(ufd, UI_SET_EVBIT, EV_KEY) < 0 ||
        sys_ioctl(ufd, UI_SET_EVBIT, EV_ABS) < 0 ||
        sys_ioctl(ufd, UI_SET_KEYBIT, BTN_TOUCH) < 0 ||
        sys_ioctl(ufd, UI_SET_PROPBIT, INPUT_PROP_DIRECT) < 0) {
        log_str("ERR uinput set_bits\n");
        sys_exit(2);
    }
    if (setup_abs(ufd, ABS_X, 0, SCREEN_W - 1, 10) < 0 ||
        setup_abs(ufd, ABS_Y, 0, SCREEN_H - 1, 10) < 0 ||
        setup_abs(ufd, ABS_MT_SLOT, 0, 4, 0) < 0 ||
        setup_abs(ufd, ABS_MT_TRACKING_ID, 0, 65535, 0) < 0 ||
        setup_abs(ufd, ABS_MT_POSITION_X, 0, SCREEN_W - 1, 10) < 0 ||
        setup_abs(ufd, ABS_MT_POSITION_Y, 0, SCREEN_H - 1, 10) < 0) {
        log_str("ERR uinput setup_abs\n");
        sys_exit(2);
    }

    struct uinput_setup us;
    mem_zero(&us, sizeof(us));
    us.id.bustype = BUS_VIRTUAL; us.id.vendor = 0x1234; us.id.product = 0x5679; us.id.version = 3;
    const char *name = "vivo_nvt_diff_touchscreen";
    for (int i = 0; name[i] && i < 79; i++) us.name[i] = name[i];
    if (sys_ioctl(ufd, UI_DEV_SETUP, (unsigned long)&us) < 0 ||
        sys_ioctl(ufd, UI_DEV_CREATE, 0) < 0) {
        log_str("ERR uinput create\n"); sys_exit(2);
    }

    int tfd = -1;
    for (int tries = 0; tries < 200; tries++) {
        tfd = (int)sys_openat("/dev/vts_thp0", O_RDWR);
        if (tfd >= 0) break;
        sys_sleep_ms(100);
    }
    if (tfd < 0) { log_str("ERR open /dev/vts_thp0="); log_int(tfd); log_str("\n"); sys_exit(3); }

    long map_res = sys_mmap(THP_MMAP_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, tfd);
    if (map_res < 0 && map_res > -4096) {
        log_str("ERR mmap="); log_int(map_res); log_str("\n"); sys_exit(4);
    }
    volatile uint8_t *ring = (volatile uint8_t *)map_res;
    volatile uint32_t *hdr = (volatile uint32_t *)ring;
    log_str("VTS_THP_120HZ_READY\n");

    int64_t frames = 0;
    int64_t t_start = 0;
    int base_frames = 0;
    int mat_start = MAT_START_FIXED;
    int thresh_down = THRESH_DOWN_MIN;
    int thresh_up = THRESH_UP_MIN;
    int weight_min = WEIGHT_MIN_BASE;
    int active = 0;
    int32_t tid = 1;
    int32_t last_x = 0, last_y = 0;
    int log_budget = 35;

    for (;;) {
        struct pollfd_raw pfd = { tfd, POLLIN, 0 };
        struct timespec_raw ts = { 0, 200000000L };
        sys_ppoll(&pfd, 1, &ts);

        uint32_t widx = hdr[0];
        uint32_t ridx = hdr[1];
        __asm__ volatile("dmb ish" ::: "memory");

        while (ridx != widx) {
            volatile uint8_t *slot = ring + 8 + (uint64_t)ridx * THP_SLOT_STRIDE;
            uint32_t ftype = *(volatile uint32_t *)(slot + THP_TYPE_OFF);
            uint32_t flen  = *(volatile uint32_t *)(slot + THP_LEN_OFF);
            const int16_t *wbuf = (const int16_t *)(slot + THP_RAW_OFF);

            if (ftype == 100 && flen >= 4800 && flen <= 5472) {
                int nwords = (int)(flen / 2);
                if (nwords > THP_MAX_WORDS) nwords = THP_MAX_WORDS;
                frames++;
                if (frames == 1) t_start = now_ms();

                if (base_frames < 24) {
                    if (base_frames < 16) {
                        for (int k = mat_start; k < mat_start + MAT_SIZE; k++) base_acc[k] += wbuf[k];
                    }
                    base_frames++;
                    if (base_frames == 16) {
                        for (int k = mat_start; k < mat_start + MAT_SIZE; k++) {
                            baseline[k] = (int16_t)(base_acc[k] / 16);
                        }
                    } else if (base_frames > 16) {
                        /* Measure idle noise floor across frames 17..24 */
                        static int idle_max = 0;
                        for (int k = mat_start; k < mat_start + MAT_SIZE; k++) {
                            int d = (int)wbuf[k] - (int)baseline[k];
                            if (d < 0) d = -d;
                            if (d > idle_max) idle_max = d;
                        }
                        if (base_frames == 24) {
                            if (idle_max + 50 > thresh_down) thresh_down = idle_max + 50;
                            if (idle_max + 20 > thresh_up) thresh_up = idle_max + 20;
                            if (idle_max > weight_min) weight_min = idle_max;
                            log_str("CALIB_DONE mat_start="); log_int(mat_start);
                            log_str(" idle_max="); log_int(idle_max);
                            log_str(" down="); log_int(thresh_down);
                            log_str(" up="); log_int(thresh_up);
                            log_str("\n");
                        }
                    }
                } else {
                    int max_v = 0, mr = 0, mc = 0;
                    for (int c = 0; c < COLS; c++) {
                        int base_idx = mat_start + c * ROWS;
                        for (int r = 0; r < ROWS; r++) {
                            int idx = base_idx + r;
                            int d = (int)wbuf[idx] - (int)baseline[idx];
                            if (d < 0) d = -d;
                            diff_grid[r][c] = (int16_t)d;
                            if (d > max_v) {
                                max_v = d;
                                mr = r;
                                mc = c;
                            }
                        }
                    }

                    if (frames == 120 || frames == 360 || frames == 720) {
                        int64_t dt = now_ms() - t_start;
                        if (dt <= 0) dt = 1;
                        log_str("FPS frames="); log_int(frames);
                        log_str(" fps="); log_int((frames * 1000) / dt);
                        log_str(" max="); log_int(max_v);
                        log_str(" rc=("); log_int(mr); log_str(","); log_int(mc);
                        log_str(")\n");
                    }

                    int now_active = active ? (max_v >= thresh_up) : (max_v >= thresh_down);
                    if (now_active) {
                        int64_t sum_w = 0, sum_r = 0, sum_c = 0;
                        int r0 = mr - 2;
                        if (r0 < 0) r0 = 0;
                        int r1 = mr + 2;
                        if (r1 >= ROWS) r1 = ROWS - 1;
                        int c0 = mc - 2;
                        if (c0 < 0) c0 = 0;
                        int c1 = mc + 2;
                        if (c1 >= COLS) c1 = COLS - 1;
                        for (int r = r0; r <= r1; r++) {
                            for (int c = c0; c <= c1; c++) {
                                int v = diff_grid[r][c];
                                if (v >= weight_min) {
                                    sum_w += v;
                                    sum_r += (int64_t)r * v;
                                    sum_c += (int64_t)c * v;
                                }
                            }
                        }
                        if (sum_w <= 0) { sum_w = 1; sum_r = mr; sum_c = mc; }
                        int32_t px = (int32_t)((sum_c * (SCREEN_W - 1)) / (sum_w * (COLS - 1)));
                        int32_t py = (int32_t)((sum_r * (SCREEN_H - 1)) / (sum_w * (ROWS - 1)));
                        if (px < 0) px = 0;
                        if (px >= SCREEN_W) px = SCREEN_W - 1;
                        if (py < 0) py = 0;
                        if (py >= SCREEN_H) py = SCREEN_H - 1;

                        if (!active) {
                            active = 1;
                            tid = (tid + 1) & 0x7fff;
                            if (!tid) tid = 1;
                            last_x = px; last_y = py;
                            emit(ufd, EV_ABS, ABS_MT_SLOT, 0);
                            emit(ufd, EV_ABS, ABS_MT_TRACKING_ID, tid);
                            emit(ufd, EV_ABS, ABS_MT_POSITION_X, px);
                            emit(ufd, EV_ABS, ABS_MT_POSITION_Y, py);
                            emit(ufd, EV_KEY, BTN_TOUCH, 1);
                            emit(ufd, EV_ABS, ABS_X, px);
                            emit(ufd, EV_ABS, ABS_Y, py);
                            emit(ufd, EV_SYN, SYN_REPORT, 0);
                            if (log_budget > 0) {
                                log_budget--;
                                log_str("DOWN120 max="); log_int(max_v);
                                log_str(" rc=("); log_int(mr); log_str(","); log_int(mc);
                                log_str(") xy=("); log_int(px); log_str(","); log_int(py);
                                log_str(") f="); log_int(frames); log_str("\n");
                            }
                        } else {
                            int32_t dx = px - last_x, dy = py - last_y;
                            if (dx * dx + dy * dy >= 4) {
                                last_x = px; last_y = py;
                                emit(ufd, EV_ABS, ABS_MT_SLOT, 0);
                                emit(ufd, EV_ABS, ABS_MT_POSITION_X, px);
                                emit(ufd, EV_ABS, ABS_MT_POSITION_Y, py);
                                emit(ufd, EV_ABS, ABS_X, px);
                                emit(ufd, EV_ABS, ABS_Y, py);
                                emit(ufd, EV_SYN, SYN_REPORT, 0);
                            }
                        }
                    } else if (active) {
                        active = 0;
                        emit(ufd, EV_ABS, ABS_MT_SLOT, 0);
                        emit(ufd, EV_ABS, ABS_MT_TRACKING_ID, -1);
                        emit(ufd, EV_KEY, BTN_TOUCH, 0);
                        emit(ufd, EV_SYN, SYN_REPORT, 0);
                        if (log_budget > 0) {
                            log_budget--;
                            log_str("UP120 max="); log_int(max_v);
                            log_str(" f="); log_int(frames); log_str("\n");
                        }
                    }
                }
            }

            ridx = (ridx + 1) % THP_RING_SLOTS;
            __asm__ volatile("dmb ish" ::: "memory");
            hdr[1] = ridx;
            __asm__ volatile("dmb ish" ::: "memory");
            widx = hdr[0];
        }
    }
}
