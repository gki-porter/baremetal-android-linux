// SPDX-License-Identifier: GPL-2.0
/*
 * Kbuild entry object for the stagec_payload module.
 *
 * The implementation lives in stagec_payload.c; this wrapper keeps the
 * composite module name stagec_payload.ko while allowing custody.c and
 * stream.c to be linked into the same module.
 */
#include "stagec_payload.c"
