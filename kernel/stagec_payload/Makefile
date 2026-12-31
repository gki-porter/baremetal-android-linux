# SPDX-License-Identifier: GPL-2.0
#
# Host-side payload/control-page generators plus optional Kbuild module build.
#
# Common host targets:
#   make payload PAYLOAD_ARGS="--kernel Image --initrd initrd.cpio.gz \
#       --dtb live.dtb --layout 0xe2400000,0xe4c20000,0xe5473000,0xe5556000 \
#       --out-dir build"
#   make control-page
#   make help
#
# Kernel module build (Android 16 GKI 6.12.58 tree):
#   make modules KDIR=/path/to/android16-6.12.58 ARCH=arm64 LLVM=1

ifeq ($(KERNELRELEASE),)
PYTHON ?= python3
OUT_DIR ?= build
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)
ARCH ?= arm64
CROSS_COMPILE ?= aarch64-linux-gnu-
LLVM ?= 1

ifeq ($(LLVM),1)
TOOLCHAIN := LLVM=1 CC=clang
else
TOOLCHAIN := CROSS_COMPILE=$(CROSS_COMPILE)
endif

.PHONY: all payload control-page modules clean help

all: payload control-page

payload:
	$(PYTHON) -B make_payload.py $(PAYLOAD_ARGS)

control-page:
	$(PYTHON) -B build_control_page.py --source native_control_progress.S \
		--output $(OUT_DIR)/control-progress-linked-page.bin

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) $(TOOLCHAIN) modules

clean:
	rm -rf $(OUT_DIR)
	@if [ -d "$(KDIR)" ]; then \
		$(MAKE) -C $(KDIR) M=$(PWD) clean; \
	fi

help:
	@printf '%s\n' \
		'Targets:' \
		'  payload      build payload.bin (set PAYLOAD_ARGS)' \
		'  control-page build control-progress-linked-page.bin' \
		'  modules      Kbuild out-of-tree stagec_payload module' \
		'  clean        remove $(OUT_DIR) and Kbuild outputs'
else
obj-m += stagec_payload.o
stagec_payload-y := stagec_payload_main.o custody.o stream.o
ccflags-y += -I$(src)
ccflags-y += -I$(src)/../common
endif
