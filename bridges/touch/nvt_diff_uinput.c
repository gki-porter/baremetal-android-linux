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
 * Zero-dependency static AArch64 touch bridge for vivo Pad6 Pro (NT36536 TDDI):
 * Reads 60x40 signed capacitive diff matrix from /proc/nvt_diff at ~100Hz,
 * computes sub-pixel 5x5 weighted centroid, and injects standard Linux
 * multi-touch (MT Type-B + BTN_TOUCH) events into /dev/uinput for Weston 14.
 *
 * Build:
 *   make -C bridges CROSS_COMPILE=aarch64-linux-gnu- nvt_diff_uinput
 * or directly:
 *   aarch64-linux-gnu-gcc -nostdlib -static -O2 -Wall -Wextra \
 *     nvt_diff_uinput.c -o nvt_diff_uinput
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
#define SCREEN_W 3840
#define SCREEN_H 2512

#define THRESH_DOWN 80
#define THRESH_UP   45
#define WEIGHT_MIN  20

/* AArch64 Linux syscall numbers */
#define __NR_ioctl      29
#define __NR_openat     56
#define __NR_close      57
#define __NR_read       63
#define __NR_write      64
#define __NR_exit_group 94
#define __NR_nanosleep  101

#define AT_FDCWD   (-100)
#define O_RDONLY   0
#define O_WRONLY   1
#define O_NONBLOCK 04000

/* Linux input / uinput constants (verified against linux/input.h & linux/uinput.h) */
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
#define UI_DEV_DESTROY 0x5502UL
#define UI_DEV_SETUP   0x405c5503UL
#define UI_ABS_SETUP   0x401c5504UL
#define UI_SET_EVBIT   0x40045564UL
#define UI_SET_KEYBIT  0x40045565UL
#define UI_SET_ABSBIT  0x40045567UL
#define UI_SET_PROPBIT 0x4004556eUL

struct input_id {
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
};

struct uinput_setup {
    struct input_id id;
    char name[80];
    uint32_t ff_effects_max;
};

struct input_absinfo {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
};

struct uinput_abs_setup {
    uint16_t code;
    uint16_t _pad;
    struct input_absinfo absinfo;
};

struct input_event {
    int64_t tv_sec;
    int64_t tv_usec;
    uint16_t type;
    uint16_t code;
    int32_t value;
};

struct timespec_raw {
    int64_t tv_sec;
    int64_t tv_nsec;
};

_Static_assert(sizeof(struct uinput_setup) == 92, "uinput_setup size");
_Static_assert(sizeof(struct uinput_abs_setup) == 28, "uinput_abs_setup size");
_Static_assert(sizeof(struct input_event) == 24, "input_event size");

static inline long sys4(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory", "cc");
    return x0;
}

static inline long sys_openat(const char *path, int flags) {
    return sys4(__NR_openat, AT_FDCWD, (long)path, flags, 0);
}
static inline long sys_close(int fd) {
    return sys4(__NR_close, fd, 0, 0, 0);
}
static inline long sys_read(int fd, void *buf, long len) {
    return sys4(__NR_read, fd, (long)buf, len, 0);
}
static inline long sys_write(int fd, const void *buf, long len) {
    return sys4(__NR_write, fd, (long)buf, len, 0);
}
static inline long sys_ioctl(int fd, unsigned long req, unsigned long arg) {
    return sys4(__NR_ioctl, fd, (long)req, (long)arg, 0);
}
static inline void sys_sleep_ms(long ms) {
    struct timespec_raw ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    sys4(__NR_nanosleep, (long)&ts, 0, 0, 0);
}
static inline void sys_exit(int code) {
    sys4(__NR_exit_group, code, 0, 0, 0);
    for (;;) {}
}

static void mem_zero(void *p, long n) {
    uint8_t *b = (uint8_t *)p;
    for (long i = 0; i < n; i++) b[i] = 0;
}

static void log_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sys_write(1, s, n);
}

static void log_int(int64_t v) {
    char buf[32];
    int i = 0;
    if (v < 0) {
        sys_write(1, "-", 1);
        v = -v;
    }
    if (v == 0) {
        sys_write(1, "0", 1);
        return;
    }
    while (v > 0 && i < 30) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) {
        sys_write(1, &buf[--i], 1);
    }
}

static int setup_abs(int fd, uint16_t code, int32_t minv, int32_t maxv, int32_t res) {
    if (sys_ioctl(fd, UI_SET_ABSBIT, code) < 0) return -1;
    struct uinput_abs_setup as;
    mem_zero(&as, sizeof(as));
    as.code = code;
    as.absinfo.minimum = minv;
    as.absinfo.maximum = maxv;
    as.absinfo.resolution = res;
    if (sys_ioctl(fd, UI_ABS_SETUP, (unsigned long)&as) < 0) return -1;
    return 0;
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

static int emit_error_budget = 8;

static int emit(int fd, uint16_t type, uint16_t code, int32_t val) {
    struct input_event ev;
    ev.tv_sec = 0;
    ev.tv_usec = 0;
    ev.type = type;
    ev.code = code;
    ev.value = val;
    int rc = write_all(fd, &ev, sizeof(ev));
    if (rc < 0) {
        if (emit_error_budget > 0) {
            emit_error_budget--;
            log_str("NVT_DIFF_UINPUT_ERR uinput_write type=");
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

static char raw_buf[49152];
static int16_t grid[ROWS][COLS];

static int read_nvt_diff(void) {
    int fd = (int)sys_openat("/proc/nvt_diff", O_RDONLY);
    if (fd < 0) return fd;
    long total = 0;
    while (total < (long)sizeof(raw_buf) - 1) {
        long r = sys_read(fd, raw_buf + total, (long)sizeof(raw_buf) - 1 - total);
        if (r <= 0) break;
        total += r;
    }
    sys_close(fd);
    if (total < 100) return -2;
    raw_buf[total] = '\0';

    int r = 0, c = 0;
    long i = 0;
    while (i < total && r < ROWS) {
        char ch = raw_buf[i];
        if (ch == '\n') {
            if (c > 0) {
                while (c < COLS) grid[r][c++] = 0;
                r++;
                c = 0;
            }
            i++;
            continue;
        }
        if ((ch >= '0' && ch <= '9') || ch == '-') {
            int neg = 0;
            if (ch == '-') {
                neg = 1;
                i++;
            }
            int val = 0;
            while (i < total && raw_buf[i] >= '0' && raw_buf[i] <= '9') {
                val = val * 10 + (raw_buf[i] - '0');
                i++;
            }
            if (neg) val = -val;
            if (c < COLS) {
                grid[r][c++] = (int16_t)val;
            }
            continue;
        }
        i++;
    }
    return (r >= ROWS - 1) ? 0 : -3;
}

void _start(void) {
    log_str("NVT_DIFF_UINPUT_START\n");
    int ufd = (int)sys_openat("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (ufd < 0) {
        log_str("NVT_DIFF_UINPUT_ERR open /dev/uinput rc=");
        log_int(ufd);
        log_str("\n");
        sys_exit(1);
    }

    if (sys_ioctl(ufd, UI_SET_EVBIT, EV_SYN) < 0 ||
        sys_ioctl(ufd, UI_SET_EVBIT, EV_KEY) < 0 ||
        sys_ioctl(ufd, UI_SET_EVBIT, EV_ABS) < 0 ||
        sys_ioctl(ufd, UI_SET_KEYBIT, BTN_TOUCH) < 0 ||
        sys_ioctl(ufd, UI_SET_PROPBIT, INPUT_PROP_DIRECT) < 0) {
        log_str("NVT_DIFF_UINPUT_ERR set_bits\n");
        sys_exit(2);
    }

    if (setup_abs(ufd, ABS_X, 0, SCREEN_W - 1, 10) < 0 ||
        setup_abs(ufd, ABS_Y, 0, SCREEN_H - 1, 10) < 0 ||
        setup_abs(ufd, ABS_MT_SLOT, 0, 4, 0) < 0 ||
        setup_abs(ufd, ABS_MT_TRACKING_ID, 0, 65535, 0) < 0 ||
        setup_abs(ufd, ABS_MT_POSITION_X, 0, SCREEN_W - 1, 10) < 0 ||
        setup_abs(ufd, ABS_MT_POSITION_Y, 0, SCREEN_H - 1, 10) < 0) {
        log_str("NVT_DIFF_UINPUT_ERR setup_abs\n");
        sys_exit(3);
    }

    struct uinput_setup us;
    mem_zero(&us, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor  = 0x1234;
    us.id.product = 0x5678;
    us.id.version = 1;
    const char *name = "vivo_nvt_diff_touchscreen";
    for (int i = 0; name[i] && i < 79; i++) us.name[i] = name[i];

    if (sys_ioctl(ufd, UI_DEV_SETUP, (unsigned long)&us) < 0 ||
        sys_ioctl(ufd, UI_DEV_CREATE, 0) < 0) {
        log_str("NVT_DIFF_UINPUT_ERR dev_create\n");
        sys_exit(4);
    }

    log_str("NVT_DIFF_UINPUT_READY 3840x2512\n");

    /* Wait 6s so Weston finishes modeset and firmware is fully settled */
    sys_sleep_ms(6000);
    log_str("NVT_DIFF_UINPUT_POLL_BEGIN\n");

    int active = 0;
    int32_t tracking_id = 1;
    int32_t last_x = 0, last_y = 0;
    int log_budget = 40;
    int err_budget = 8;
    int ok_frames = 0;

    for (;;) {
        int rc = read_nvt_diff();
        if (rc == 0) {
            ok_frames++;
            int max_v = -32768;
            int mr = 0, mc = 0;
            for (int r = 0; r < ROWS; r++) {
                for (int c = 0; c < COLS; c++) {
                    int v = grid[r][c];
                    if (v > max_v) {
                        max_v = v;
                        mr = r;
                        mc = c;
                    }
                }
            }
            if (ok_frames == 1 || ok_frames == 5 || (ok_frames % 100) == 0) {
                log_str("STAT frame="); log_int(ok_frames);
                log_str(" max="); log_int(max_v);
                log_str(" rc=("); log_int(mr); log_str(","); log_int(mc);
                log_str(")\n");
            }

            int now_active = active ? (max_v >= THRESH_UP) : (max_v >= THRESH_DOWN);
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
                        int v = grid[r][c];
                        if (v >= WEIGHT_MIN) {
                            sum_w += v;
                            sum_r += (int64_t)r * v;
                            sum_c += (int64_t)c * v;
                        }
                    }
                }
                if (sum_w <= 0) {
                    sum_w = 1;
                    sum_r = mr;
                    sum_c = mc;
                }
                int32_t px = (int32_t)((sum_c * (SCREEN_W - 1)) / (sum_w * (COLS - 1)));
                int32_t py = (int32_t)((sum_r * (SCREEN_H - 1)) / (sum_w * (ROWS - 1)));
                if (px < 0) px = 0;
                if (px >= SCREEN_W) px = SCREEN_W - 1;
                if (py < 0) py = 0;
                if (py >= SCREEN_H) py = SCREEN_H - 1;

                if (!active) {
                    active = 1;
                    tracking_id = (tracking_id + 1) & 0x7fff;
                    if (tracking_id == 0) tracking_id = 1;
                    last_x = px;
                    last_y = py;
                    emit(ufd, EV_ABS, ABS_MT_SLOT, 0);
                    emit(ufd, EV_ABS, ABS_MT_TRACKING_ID, tracking_id);
                    emit(ufd, EV_ABS, ABS_MT_POSITION_X, px);
                    emit(ufd, EV_ABS, ABS_MT_POSITION_Y, py);
                    emit(ufd, EV_KEY, BTN_TOUCH, 1);
                    emit(ufd, EV_ABS, ABS_X, px);
                    emit(ufd, EV_ABS, ABS_Y, py);
                    emit(ufd, EV_SYN, SYN_REPORT, 0);
                    if (log_budget > 0) {
                        log_budget--;
                        log_str("TOUCH_DOWN max="); log_int(max_v);
                        log_str(" rc=("); log_int(mr); log_str(","); log_int(mc);
                        log_str(") xy=("); log_int(px); log_str(","); log_int(py);
                        log_str(") frame="); log_int(ok_frames); log_str("\n");
                    }
                } else {
                    /* Light 3:1 smoothing to keep dragging fluid */
                    px = (px * 3 + last_x) / 4;
                    py = (py * 3 + last_y) / 4;
                    if (px != last_x || py != last_y) {
                        last_x = px;
                        last_y = py;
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
                    log_str("TOUCH_UP max="); log_int(max_v);
                    log_str(" frame="); log_int(ok_frames); log_str("\n");
                }
            }
            sys_sleep_ms(25);
        } else {
            if (err_budget > 0) {
                err_budget--;
                log_str("READ_ERR rc="); log_int(rc);
                log_str(" ok_frames="); log_int(ok_frames); log_str("\n");
            }
            sys_sleep_ms(100);
        }
    }
}
