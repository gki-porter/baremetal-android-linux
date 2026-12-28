# SPDX-License-Identifier: Apache-2.0
#
# Cross-compile the AArch64 hardware bridges for vivo Pad6 Pro (SM8850).
#
# Usage:
#   make -C bridges CROSS_COMPILE=aarch64-linux-gnu-
#   make -C bridges CROSS_COMPILE=aarch64-linux-gnu- clean
#
# Override CC/CROSS_COMPILE for another toolchain, for example:
#   make -C bridges CC=clang CROSS_COMPILE=

CROSS_COMPILE ?= aarch64-linux-gnu-
CC = $(CROSS_COMPILE)gcc
OUT_DIR ?= build

CFLAGS_COMMON ?= -O2 -Wall -Wextra -ffreestanding -fno-builtin -fno-stack-protector
FREESTANDING_LDFLAGS ?= -nostdlib -static
SHARED_LDFLAGS ?= -nostdlib -shared -fPIC

.PHONY: all touch display clean vts_thp_uinput nvt_diff_uinput libdrm_duallm_kde.so

all: $(OUT_DIR)/vts_thp_uinput $(OUT_DIR)/nvt_diff_uinput $(OUT_DIR)/libdrm_duallm_kde.so

touch: vts_thp_uinput nvt_diff_uinput

display: libdrm_duallm_kde.so

vts_thp_uinput: $(OUT_DIR)/vts_thp_uinput

nvt_diff_uinput: $(OUT_DIR)/nvt_diff_uinput

libdrm_duallm_kde.so: $(OUT_DIR)/libdrm_duallm_kde.so

$(OUT_DIR):
	mkdir -p $@

$(OUT_DIR)/vts_thp_uinput: touch/vts_thp_uinput.c | $(OUT_DIR)
	$(CC) $(CFLAGS_COMMON) $(FREESTANDING_LDFLAGS) -o $@ $<

$(OUT_DIR)/nvt_diff_uinput: touch/nvt_diff_uinput.c | $(OUT_DIR)
	$(CC) $(CFLAGS_COMMON) $(FREESTANDING_LDFLAGS) -o $@ $<

$(OUT_DIR)/libdrm_duallm_kde.so: display/libdrm_duallm_kde.c | $(OUT_DIR)
	$(CC) $(CFLAGS_COMMON) $(SHARED_LDFLAGS) -o $@ $<

clean:
	rm -rf $(OUT_DIR) vts_thp_uinput nvt_diff_uinput libdrm_duallm_kde.so
