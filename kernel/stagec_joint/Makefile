# SPDX-License-Identifier: GPL-2.0
#
# Out-of-tree Kbuild for the Stage C joint handoff module.
# Example (Android 16 GKI 6.12.58 tree):
#   make -C /path/to/android16-6.12.58 M=$PWD ARCH=arm64 LLVM=1

ifneq ($(KERNELRELEASE),)
obj-m += stagec_joint.o
stagec_joint-y := stagec_joint_main.o custody.o stream.o jt_entry_blob.o jt_install_stub.o
ccflags-y += -I$(src)
ccflags-y += -I$(src)/../common
else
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

.PHONY: all modules clean

all: modules

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) $(TOOLCHAIN) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
endif
