/*
 * Droidspaces v7 - High-performance Container Runtime
 *
 * Copyright (C) 2026 ravindu644 <droidcasts@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "droidspaces.h"

struct arch_desc {
  const char *name;
  const char *qemu_name;
  uint16_t machine;
  int elf_class;
};

static const struct arch_desc arches[] = {
    {"x86_64", "x86_64", 62, 2},    {"aarch64", "aarch64", 183, 2},
    {"armhf", "arm", 40, 1},        {"x86", "i386", 3, 1},
    {"riscv64", "riscv64", 243, 2},
};

static const struct arch_desc *find_arch(const char *name) {
  for (size_t i = 0; name && i < sizeof(arches) / sizeof(arches[0]); i++)
    if (strcmp(name, arches[i].name) == 0)
      return &arches[i];
  return NULL;
}

const char *ds_arch_normalize(const char *name) {
  if (!name || !*name || strcasecmp(name, "native") == 0)
    return "";
  if (strcasecmp(name, "amd64") == 0)
    name = "x86_64";
  else if (strcasecmp(name, "arm64") == 0)
    name = "aarch64";
  else if (strcasecmp(name, "arm") == 0 || strcasecmp(name, "armv7l") == 0 ||
           strcasecmp(name, "armv8l") == 0)
    name = "armhf";
  else if (strcasecmp(name, "i386") == 0 || strcasecmp(name, "i486") == 0 ||
           strcasecmp(name, "i586") == 0 || strcasecmp(name, "i686") == 0)
    name = "x86";
  const struct arch_desc *a = find_arch(name);
  return a ? a->name : NULL;
}

const char *ds_arch_host(void) {
#ifdef DS_MULTIARCH_TEST
  const char *override = getenv("DS_TEST_HOST_ARCH");
  if (override && *override)
    return override;
#endif
  struct utsname uts;
  if (uname(&uts) < 0)
    return "unknown";
  if (strcmp(uts.machine, "x86_64") == 0 || strcmp(uts.machine, "amd64") == 0)
    return "x86_64";
  if (strcmp(uts.machine, "aarch64") == 0 || strcmp(uts.machine, "arm64") == 0)
    return "aarch64";
  if (strncmp(uts.machine, "arm", 3) == 0)
    return UINTPTR_MAX > 0xffffffffu ? "aarch64" : "armhf";
  if (uts.machine[0] == 'i' && strstr(uts.machine, "86"))
    return UINTPTR_MAX > 0xffffffffu ? "x86_64" : "x86";
  if (strcmp(uts.machine, "riscv64") == 0)
    return "riscv64";
  return "unknown";
}

int ds_arch_native_compatible(const char *host, const char *target) {
  if (!host || !target || !*target || strcmp(host, target) == 0)
    return 1;
  return (strcmp(host, "x86_64") == 0 && strcmp(target, "x86") == 0) ||
         (strcmp(host, "aarch64") == 0 && strcmp(target, "armhf") == 0);
}

static uint16_t read16(const unsigned char *p, int big_endian) {
  return big_endian ? (uint16_t)((p[0] << 8) | p[1])
                    : (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t read32(const unsigned char *p, int big_endian) {
  return big_endian ? ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                          ((uint32_t)p[2] << 8) | p[3]
                    : (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                          ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read64(const unsigned char *p, int big_endian) {
  return big_endian
             ? ((uint64_t)read32(p, 1) << 32) | read32(p + 4, 1)
             : (uint64_t)read32(p, 0) | ((uint64_t)read32(p + 4, 0) << 32);
}

static int probe_interp(int fd, const unsigned char *eh, size_t n,
                        int big_endian) {
  int cls = eh[4];
  size_t off = cls == 2 ? 32 : 28;
  size_t entsize = cls == 2 ? 54 : 42;
  size_t num = cls == 2 ? 56 : 44;
  if (n < 64 || off + 8 > n || entsize + 2 > n || num + 2 > n)
    return -1;
  uint64_t phoff =
      cls == 2 ? read64(eh + off, big_endian) : read32(eh + off, big_endian);
  uint64_t phentsize = read16(eh + entsize, big_endian);
  uint64_t phnum = read16(eh + num, big_endian);
  if (!phnum)
    return 0;
  if (phentsize < (cls == 2 ? 56U : 32U) || phnum > 128 ||
      phoff > 1024 * 1024 || phnum * phentsize > 1024 * 1024)
    return -1;
  unsigned char *ph = malloc((size_t)phnum * (size_t)phentsize);
  if (!ph)
    return -1;
  ssize_t got = pread(fd, ph, (size_t)phnum * (size_t)phentsize, (off_t)phoff);
  int found = 0;
  if (got == (ssize_t)((size_t)phnum * (size_t)phentsize)) {
    for (size_t i = 0; i < phnum; i++) {
      const unsigned char *p = ph + i * phentsize;
      if (read32(p, big_endian) == 3) { /* PT_INTERP */
        found = 1;
        break;
      }
    }
  } else {
    found = -1;
  }
  free(ph);
  return found;
}

int ds_elf_probe(const char *path, struct ds_elf_info *info) {
  memset(info, 0, sizeof(*info));
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  unsigned char eh[64];
  ssize_t n = pread(fd, eh, sizeof(eh), 0);
  if (n < 0) {
    close(fd);
    return -1;
  }
  if (n < 20 || eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F') {
    close(fd);
    return 1;
  }
  if ((eh[4] != 1 && eh[4] != 2) || (eh[5] != 1 && eh[5] != 2) || eh[6] != 1) {
    close(fd);
    return -1;
  }
  uint16_t machine = read16(eh + 18, eh[5] == 2);
  const char *arch = NULL;
  for (size_t i = 0; i < sizeof(arches) / sizeof(arches[0]); i++)
    if (arches[i].machine == machine && arches[i].elf_class == eh[4]) {
      arch = arches[i].name;
      break;
    }
  close(fd);
  if (!arch)
    return -1;
  safe_strncpy(info->arch, arch, sizeof(info->arch));
  info->elf_class = eh[4];
  fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  info->has_interpreter = probe_interp(fd, eh, (size_t)n, eh[5] == 2);
  close(fd);
  return info->has_interpreter < 0 ? -1 : 0;
}

const char *ds_multiarch_qemu_name(const char *arch) {
  const struct arch_desc *a = find_arch(arch);
  return a ? a->qemu_name : NULL;
}
