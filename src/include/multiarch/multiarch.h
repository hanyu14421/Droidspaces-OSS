/*
 * Droidspaces v7 - High-performance Container Runtime
 *
 * Copyright (C) 2026 ravindu644 <droidcasts@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DS_MULTIARCH_MULTIARCH_H
#define DS_MULTIARCH_MULTIARCH_H

struct ds_elf_info {
  char arch[DS_ARCH_LEN];
  int elf_class;
  int has_interpreter;
};

/* arch.c */
const char *ds_arch_normalize(const char *name);
const char *ds_arch_host(void);
int ds_arch_native_compatible(const char *host, const char *target);
const char *ds_multiarch_qemu_name(const char *arch);
/* 0 for ELF, 1 for another file format, -1 for a read or format error. */
int ds_elf_probe(const char *path, struct ds_elf_info *info);

/* runtime.c */
int ds_multiarch_prepare(struct ds_config *cfg, const char *rootfs,
                         const char *init_bin);
int ds_multiarch_mount_interpreter(struct ds_config *cfg);
void ds_multiarch_monitor_update(struct ds_config *cfg);
void ds_multiarch_release(struct ds_config *cfg);

/* Discovery: list the architectures this host can run and whether each is
 * ready (native, or emulated with a bundled/installed static QEMU + binfmt).
 * json_output selects machine-readable output for the Android app. */
int ds_multiarch_arches(int json_output);

#endif /* DS_MULTIARCH_MULTIARCH_H */
