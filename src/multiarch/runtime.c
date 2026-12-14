/*
 * Droidspaces v7 - High-performance Container Runtime
 *
 * Copyright (C) 2026 ravindu644 <droidcasts@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "droidspaces.h"
#include <sys/file.h>

#define DS_LEASE_VERSION 1
/* F pins the interpreter at registration so it survives pivot_root. P keeps
 * argv[0] for QEMU, O passes the binary by fd. C is deliberately absent: it
 * makes the kernel derive credentials from the guest binary, so a setuid-root
 * ELF would run the interpreter as host root. */
#define DS_HANDLER_FLAGS_F "POF"
#define DS_HANDLER_FLAGS "PO"

#ifdef DS_MULTIARCH_TEST
/* White-box tests drive namespace liveness without real PID namespaces.
 * -2 means enumerate /proc normally; 0/1/-1 are injected states. */
static int test_ns_peers = -2;
#endif

struct ds_lease {
  char id[DS_UUID_LEN + 1];
  char name[256];
  char arch[DS_ARCH_LEN];
  pid_t owner_pid;
  unsigned long long owner_start;
  pid_t init_pid;
  unsigned long long init_start;
  pid_t monitor_pid;
  unsigned long long monitor_start;
  unsigned long ns_inode;
  int running;
};

struct reconcile_state {
  const char *arch;
  int active;     /* live leases matching arch (for interpreter replacement) */
  int active_any; /* live leases of ANY arch (global single-container rule) */
  int uncertain;
};

static int path_join(char *buf, size_t size, const char *a, const char *b) {
  int n = snprintf(buf, size, "%s/%s", a, b);
  return n > 0 && (size_t)n < size ? 0 : -1;
}

static void multiarch_dir(char *buf, size_t size) {
#ifdef DS_MULTIARCH_TEST
  const char *root = getenv("DS_TEST_WORKSPACE");
  if (root && *root) {
    snprintf(buf, size, "%s/Multiarch", root);
    return;
  }
#endif
  snprintf(buf, size, "%s/Multiarch", get_workspace_dir());
}

static void arch_dir(const char *arch, char *buf, size_t size) {
  char root[PATH_MAX];
  multiarch_dir(root, sizeof(root));
  snprintf(buf, size, "%s/%s", root, arch);
}

static void leases_dir(char *buf, size_t size) {
  char root[PATH_MAX];
  multiarch_dir(root, sizeof(root));
  path_join(buf, size, root, "leases");
}

static int lease_path(const char *name, char *buf, size_t size) {
  char dir[PATH_MAX], safe[256];
  if (!validate_container_name(name))
    return -1;
  sanitize_container_name(name, safe, sizeof(safe));
  leases_dir(dir, sizeof(dir));
  int n = snprintf(buf, size, "%s/%s.lease", dir, safe);
  return n > 0 && (size_t)n < size ? 0 : -1;
}

static void qemu_path(const char *arch, char *buf, size_t size) {
  char dir[PATH_MAX], file[64];
  arch_dir(arch, dir, sizeof(dir));
  snprintf(file, sizeof(file), "qemu-%s-static", ds_multiarch_qemu_name(arch));
  path_join(buf, size, dir, file);
}

static void handler_name(const char *arch, char *buf, size_t size) {
  snprintf(buf, size, "droidspaces-%s", arch);
}

static const char *binfmt_dir(void) {
#ifdef DS_MULTIARCH_TEST
  const char *override = getenv("DS_TEST_BINFMT_DIR");
  if (override && *override)
    return override;
#endif
  return "/proc/sys/fs/binfmt_misc";
}

static int runtime_lock(void) {
  char root[PATH_MAX], path[PATH_MAX];
  multiarch_dir(root, sizeof(root));
  if (mkdir_p(root, 0700) < 0 ||
      path_join(path, sizeof(path), root, "lock") < 0)
    return -1;
  int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  if (fd < 0)
    return -1;
  while (flock(fd, LOCK_EX) < 0) {
    if (errno != EINTR) {
      int err = errno;
      close(fd);
      errno = err;
      return -1;
    }
  }
  return fd;
}

static void runtime_unlock(int fd) {
  if (fd < 0)
    return;
  flock(fd, LOCK_UN);
  close(fd);
}

static int write_pseudo(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  size_t len = strlen(text);
  int ok = write_all(fd, text, len) == (ssize_t)len;
  int err = errno;
  close(fd);
  errno = err;
  return ok ? 0 : -1;
}

static int valid_id(const char *id) {
  if (strlen(id) != DS_UUID_LEN)
    return 0;
  for (size_t i = 0; i < DS_UUID_LEN; i++)
    if (!isxdigit((unsigned char)id[i]))
      return 0;
  return 1;
}

static int read_lease(const char *path, struct ds_lease *lease) {
  memset(lease, 0, sizeof(*lease));
  FILE *f = fopen(path, "re");
  if (!f)
    return -1;
  char line[512];
  unsigned seen = 0;
  int version = 0, valid = 1;
  while (fgets(line, sizeof(line), f)) {
    char *nl = strchr(line, '\n');
    if (nl)
      *nl = '\0';
    char *eq = strchr(line, '=');
    if (!eq) {
      valid = 0;
      continue;
    }
    *eq++ = '\0';
    if (strcmp(line, "version") == 0) {
      version = atoi(eq);
      seen |= 1U << 0;
    } else if (strcmp(line, "id") == 0) {
      safe_strncpy(lease->id, eq, sizeof(lease->id));
      seen |= 1U << 1;
    } else if (strcmp(line, "name") == 0) {
      safe_strncpy(lease->name, eq, sizeof(lease->name));
      seen |= 1U << 2;
    } else if (strcmp(line, "arch") == 0) {
      safe_strncpy(lease->arch, eq, sizeof(lease->arch));
      seen |= 1U << 3;
    } else if (strcmp(line, "owner_pid") == 0) {
      lease->owner_pid = (pid_t)strtol(eq, NULL, 10);
      seen |= 1U << 4;
    } else if (strcmp(line, "owner_start") == 0) {
      lease->owner_start = strtoull(eq, NULL, 10);
      seen |= 1U << 5;
    } else if (strcmp(line, "init_pid") == 0) {
      lease->init_pid = (pid_t)strtol(eq, NULL, 10);
      seen |= 1U << 6;
    } else if (strcmp(line, "init_start") == 0) {
      lease->init_start = strtoull(eq, NULL, 10);
      seen |= 1U << 7;
    } else if (strcmp(line, "monitor_pid") == 0) {
      lease->monitor_pid = (pid_t)strtol(eq, NULL, 10);
      seen |= 1U << 8;
    } else if (strcmp(line, "monitor_start") == 0) {
      lease->monitor_start = strtoull(eq, NULL, 10);
      seen |= 1U << 9;
    } else if (strcmp(line, "ns_inode") == 0) {
      lease->ns_inode = strtoul(eq, NULL, 10);
      seen |= 1U << 10;
    } else if (strcmp(line, "running") == 0) {
      lease->running = atoi(eq);
      seen |= 1U << 11;
    } else {
      valid = 0;
    }
  }
  fclose(f);
  const char *canonical = ds_arch_normalize(lease->arch);
  if (seen != 0xfff || version != DS_LEASE_VERSION || !valid ||
      !valid_id(lease->id) || !validate_container_name(lease->name) ||
      !canonical || !*canonical || strcmp(canonical, lease->arch) != 0 ||
      lease->owner_pid < 0 || lease->init_pid < 0 ||
      (lease->running != 0 && lease->running != 1) ||
      (lease->running && (!lease->init_pid || !lease->init_start)))
    return -1;
  return 0;
}

static int write_lease(const struct ds_lease *lease) {
  char path[PATH_MAX], text[2048], dir[PATH_MAX];
  if (lease_path(lease->name, path, sizeof(path)) < 0)
    return -1;
  leases_dir(dir, sizeof(dir));
  if (mkdir_p(dir, 0700) < 0)
    return -1;
  int n =
      snprintf(text, sizeof(text),
               "version=%d\nid=%s\nname=%s\narch=%s\nowner_pid=%d\n"
               "owner_start=%llu\ninit_pid=%d\ninit_start=%llu\n"
               "monitor_pid=%d\nmonitor_start=%llu\nns_inode=%lu\nrunning=%d\n",
               DS_LEASE_VERSION, lease->id, lease->name, lease->arch,
               (int)lease->owner_pid, lease->owner_start, (int)lease->init_pid,
               lease->init_start, (int)lease->monitor_pid, lease->monitor_start,
               lease->ns_inode, lease->running);
  return n > 0 && (size_t)n < sizeof(text) ? write_file_atomic(path, text) : -1;
}

/* 1 is alive, 0 is definitely gone or recycled, -1 is not knowable. */
static int same_process(pid_t pid, unsigned long long start) {
  if (pid <= 0 || !start)
    return -1;
  if (kill(pid, 0) < 0)
    return errno == ESRCH ? 0 : -1;
  unsigned long long now = proc_starttime(pid);
  if (!now)
    return -1;
  return now == start ? 1 : 0;
}

/* Confirm that a PID no longer exists. Only ESRCH proves absence; success,
 * EPERM and any other error leave the process possibly alive. */
static int pid_gone(pid_t pid) {
  if (pid <= 0)
    return 0;
  if (kill(pid, 0) == 0)
    return 0;
  return errno == ESRCH ? 1 : 0;
}

/* Classify one scanned /proc entry against the target namespace.
 *
 * Both /proc probes can fail independently. A zero namespace inode and an
 * unreadable /proc/<pid>/stat each have two meanings and must never be
 * collapsed into "process gone" on assumption: either can fail because of a
 * race, permissions or a transient error while the process is still alive
 * and able to exec through our handler. Conservative rule: return "irrelevant"
 * (0) ONLY when the process is confirmed gone, a zombie, or provably in a
 * different namespace; otherwise return UNKNOWN (-1). Returns:
 *   1  non-zombie process confirmed in the target namespace,
 *   0  irrelevant: gone, zombie (cannot exec), or a different namespace,
 *  -1  cannot determine: live/unconfirmable process with an unreadable
 *      namespace, or a target-namespace process with unreadable state.
 * `state` is the /proc/<pid>/stat state field, or NULL/empty if unreadable. */
static int classify_peer(pid_t pid, unsigned long ns, unsigned long want_ns,
                         const char *state) {
  int state_known = state && *state;
  int is_zombie =
      state_known && (*state == 'Z' || *state == 'X' || *state == 'x');
  if (!ns) {
    /* Unreadable namespace link. An explicit dead state (zombie) is irrelevant
     * because a zombie cannot exec. An explicit live state is UNKNOWN. When
     * stat is unreadable, fall back to an independent liveness probe: only a
     * confirmed ESRCH makes this irrelevant; anything else is UNKNOWN so we
     * never strip the interpreter under a still-running guest. */
    if (is_zombie)
      return 0;
    if (state_known)
      return -1;
    return pid_gone(pid) ? 0 : -1;
  }
  if (ns != want_ns)
    return 0;
  if (!state_known)
    return -1;
  if (is_zombie)
    return 0;
  return 1;
}

/* 1 = at least one non-zombie process still runs in the namespace,
 * 0 = the namespace is empty, -1 = cannot determine. A guest process may
 * exec a foreign ELF at any moment, so a surviving peer pins the interpreter
 * even after the init and monitor are both gone. Zombies cannot exec, so a
 * lingering unreaped zombie must not pin the runtime forever. */
static int pidns_has_live_process(unsigned long ns_inode) {
#ifdef DS_MULTIARCH_TEST
  if (test_ns_peers != -2)
    return test_ns_peers;
#endif
  if (!ns_inode)
    return -1;
  pid_t *pids = NULL;
  size_t count = 0;
  if (collect_pids(&pids, &count) < 0)
    return -1;
  int live = 0, unknown = 0;
  for (size_t i = 0; i < count; i++) {
    char buf[512];
    const char *state = proc_stat_field(pids[i], 3, buf, sizeof(buf));
    unsigned long ns = ds_get_pid_ns_inode(pids[i]);
    int kind = classify_peer(pids[i], ns, ns_inode, state);
    if (kind == 1) {
      live = 1;
      break;
    }
    if (kind < 0)
      unknown = 1;
  }
  free(pids);
  if (live)
    return 1;
  return unknown ? -1 : 0;
}

/* 1 active, 0 safe to remove, -1 keep and enter conservative recovery. */
static int lease_live(struct ds_lease *lease) {
  if (lease->init_pid > 0) {
    int live = same_process(lease->init_pid, lease->init_start);
    if (live == 0) {
      /* init is gone. A live monitor still owns a reboot window. But once
       * both are gone, only an empty PID namespace proves no guest process
       * can exec a foreign ELF through our handler. */
      int monitor = same_process(lease->monitor_pid, lease->monitor_start);
      if (monitor == 1)
        return 1;
      if (monitor < 0)
        return -1;
      return pidns_has_live_process(lease->ns_inode);
    }
    if (live < 0)
      return -1;
    if (lease->ns_inode) {
      unsigned long ns = ds_get_pid_ns_inode(lease->init_pid);
      if (!ns) {
        /* The init is alive but its ns link is transiently unreadable. Do
         * not park a healthy container in recovery on a single failed stat;
         * probe the whole namespace instead. */
        int peers = pidns_has_live_process(lease->ns_inode);
        return peers < 0 ? -1 : (peers ? 1 : -1);
      }
      if (ns != lease->ns_inode)
        return -1;
    }
    return 1;
  }
  int owner = same_process(lease->owner_pid, lease->owner_start);
  if (owner == 1)
    return 1;
  if (owner < 0)
    return -1;

  /* A start can die just after its monitor comes up. Adopt that monitor when
   * it already answers; without either identity the safe state is unknown. */
  pid_t init = ds_cmd_get_pid(lease->name);
  if (init > 0) {
    unsigned long long start = proc_starttime(init);
    unsigned long ns = start ? ds_get_pid_ns_inode(init) : 0;
    /* Never persist a half-adopted lease. An ns_inode of 0 here would make
     * every later check unresolvable and pin the lease in recovery forever. */
    if (start && ns) {
      lease->init_pid = init;
      lease->init_start = start;
      lease->monitor_pid = proc_ppid(proc_ppid(init));
      lease->monitor_start = proc_starttime(lease->monitor_pid);
      lease->ns_inode = ns;
      lease->running = 1;
      if (write_lease(lease) == 0)
        return 1;
    }
  }
  return -1;
}

static void recovery_file(char *buf, size_t size) {
  char root[PATH_MAX];
  multiarch_dir(root, sizeof(root));
  path_join(buf, size, root, "recovery");
}

static void recovery_mark(const char *reason) {
  char path[PATH_MAX];
  recovery_file(path, sizeof(path));
  if (write_file_atomic(path, reason) < 0)
    ds_warn("Multiarch: could not record conservative recovery state: %s",
            strerror(errno));
}

static void recovery_clear(void) {
  char path[PATH_MAX];
  recovery_file(path, sizeof(path));
  unlink(path);
}

static void adopt_monitor(struct ds_config *booted, pid_t pid, void *arg) {
  struct reconcile_state *state = arg;
  const char *arch = ds_arch_normalize(booted->target_arch);
  if (!arch || !*arch || ds_arch_native_compatible(ds_arch_host(), arch))
    return;
  char path[PATH_MAX];
  if (lease_path(booted->container_name, path, sizeof(path)) < 0 ||
      access(path, F_OK) == 0)
    return;
  unsigned long long start = proc_starttime(pid);
  struct ds_lease lease;
  memset(&lease, 0, sizeof(lease));
  if (!start || generate_uuid(lease.id, sizeof(lease.id)) < 0) {
    state->uncertain = 1;
    return;
  }
  safe_strncpy(lease.name, booted->container_name, sizeof(lease.name));
  safe_strncpy(lease.arch, arch, sizeof(lease.arch));
  lease.init_pid = pid;
  lease.init_start = start;
  lease.monitor_pid = proc_ppid(proc_ppid(pid));
  lease.monitor_start = proc_starttime(lease.monitor_pid);
  lease.ns_inode = ds_get_pid_ns_inode(pid);
  lease.running = 1;
  if (!lease.ns_inode || write_lease(&lease) < 0) {
    state->uncertain = 1;
    return;
  }
  /* Every adopted live container counts globally, regardless of arch. */
  state->active_any++;
  if (state->arch && strcmp(state->arch, arch) == 0)
    state->active++;
}

/* Returns the number of live leases for `arch`, or -1 if state is uncertain.
 * When `active_any` is non-NULL it receives the number of live leases across
 * all architectures, used to enforce the global single-container policy. */
static int reconcile(const char *arch, int *active_any) {
  struct reconcile_state state = {
      .arch = arch, .active = 0, .active_any = 0, .uncertain = 0};
  char dir[PATH_MAX];
  leases_dir(dir, sizeof(dir));
  DIR *d = opendir(dir);
  if (!d && errno != ENOENT)
    state.uncertain = 1;
  while (d) {
    struct dirent *ent = readdir(d);
    if (!ent)
      break;
    if (ent->d_name[0] == '.')
      continue;
    char path[PATH_MAX];
    struct ds_lease lease;
    if (path_join(path, sizeof(path), dir, ent->d_name) < 0 ||
        read_lease(path, &lease) < 0) {
      state.uncertain = 1;
      continue;
    }
    int live = lease_live(&lease);
    if (live == 0) {
      unlink(path);
      continue;
    }
    if (live < 0)
      state.uncertain = 1;
    state.active_any++;
    if (arch && strcmp(arch, lease.arch) == 0)
      state.active++;
  }
  if (d)
    closedir(d);

  ds_cmd_for_each(adopt_monitor, &state);
  if (active_any)
    *active_any = state.active_any;
  if (state.uncertain)
    recovery_mark("Multiarch runtime state is uncertain; new emulated "
                  "containers are refused\n");
  else
    recovery_clear();
  return state.uncertain ? -1 : state.active;
}

static int qemu_valid(const char *path, const char *host) {
  struct stat st;
  struct ds_elf_info info;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
         access(path, X_OK) == 0 && ds_elf_probe(path, &info) == 0 &&
         strcmp(info.arch, host) == 0 && !info.has_interpreter;
}

static int copy_qemu(const char *src, const char *dest) {
  struct stat a, b;
  if (stat(src, &a) == 0 && stat(dest, &b) == 0 && a.st_dev == b.st_dev &&
      a.st_ino == b.st_ino)
    return 0;
  int in = open(src, O_RDONLY | O_CLOEXEC);
  if (in < 0)
    return -1;
  char tmp[PATH_MAX];
  int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", dest, (int)getpid());
  if (n <= 0 || (size_t)n >= sizeof(tmp)) {
    close(in);
    return -1;
  }
  int out =
      open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
  if (out < 0) {
    close(in);
    return -1;
  }
  char buf[65536];
  int ok = 1;
  for (;;) {
    ssize_t r = read(in, buf, sizeof(buf));
    if (r == 0)
      break;
    if (r < 0 && errno == EINTR)
      continue;
    if (r < 0 || write_all(out, buf, (size_t)r) != r) {
      ok = 0;
      break;
    }
  }
  if (fchmod(out, 0755) < 0 || (ok && fsync(out) < 0 && errno != EINVAL))
    ok = 0;
  int err = errno;
  close(in);
  close(out);
  if (!ok || rename(tmp, dest) < 0) {
    unlink(tmp);
    errno = err;
    return -1;
  }
  return qemu_valid(dest, ds_arch_host()) ? 0 : -1;
}

static int install_qemu(const char *arch, int active, char *out, size_t size) {
  qemu_path(arch, out, size);
  if (qemu_valid(out, ds_arch_host()))
    return 0;
  if (active) {
    ds_error("Multiarch: the interpreter for %s changed while containers still "
             "use it",
             arch);
    return -1;
  }
  char dir[PATH_MAX];
  arch_dir(arch, dir, sizeof(dir));
  if (mkdir_p(dir, 0700) < 0)
    return -1;

  char env_name[64], candidate[PATH_MAX] = "";
  snprintf(env_name, sizeof(env_name), "DS_QEMU_%s", arch);
  for (char *p = env_name; *p; p++)
    *p = (char)toupper((unsigned char)*p);
  const char *override = getenv(env_name);
  if (override && *override) {
    if (!qemu_valid(override, ds_arch_host())) {
      ds_error("Multiarch: %s must name a static %s QEMU binary", env_name,
               ds_arch_host());
      return -1;
    }
    safe_strncpy(candidate, override, sizeof(candidate));
  } else {
    const char *qemu = ds_multiarch_qemu_name(arch);
    const char *paths[] = {
        "/usr/bin",
        "/usr/local/bin",
        "/bin",
        NULL,
    };
    char workspace[PATH_MAX], file[64];
    snprintf(file, sizeof(file), "qemu-%s-static", qemu);
    snprintf(workspace, sizeof(workspace), "%s/bin/%s", get_workspace_dir(),
             file);
    if (qemu_valid(workspace, ds_arch_host()))
      safe_strncpy(candidate, workspace, sizeof(candidate));
    for (size_t i = 0; !candidate[0] && paths[i]; i++) {
      char path[PATH_MAX];
      snprintf(path, sizeof(path), "%s/%s", paths[i], file);
      if (qemu_valid(path, ds_arch_host()))
        safe_strncpy(candidate, path, sizeof(candidate));
    }
  }
  if (!candidate[0]) {
    ds_error("Multiarch: no static QEMU for %s found; install qemu-%s-static",
             arch, ds_multiarch_qemu_name(arch));
    return -1;
  }
  return copy_qemu(candidate, out);
}

static void hex_escape(const unsigned char *bytes, char *out, size_t size) {
  size_t pos = 0;
  for (size_t i = 0; i < 20 && pos + 4 < size; i++)
    pos += (size_t)snprintf(out + pos, size - pos, "\\x%02x", bytes[i]);
}

static void hex_plain(const unsigned char *bytes, char *out, size_t size) {
  size_t pos = 0;
  for (size_t i = 0; i < 20 && pos + 2 < size; i++)
    pos += (size_t)snprintf(out + pos, size - pos, "%02x", bytes[i]);
}

static int binfmt_patterns(const char *arch, char *magic, size_t magic_size,
                           char *mask, size_t mask_size, char *plain_magic,
                           size_t plain_magic_size, char *plain_mask,
                           size_t plain_mask_size) {
  unsigned char m[20] = {0}, k[20] = {0};
  const char *canonical = ds_arch_normalize(arch);
  const struct {
    const char *name;
    unsigned char cls;
    unsigned char machine;
  } desc[] = {{"x86_64", 2, 62},
              {"aarch64", 2, 183},
              {"armhf", 1, 40},
              {"x86", 1, 3},
              {"riscv64", 2, 243}};
  size_t i = 0;
  while (canonical && i < sizeof(desc) / sizeof(desc[0]) &&
         strcmp(canonical, desc[i].name) != 0)
    i++;
  if (!canonical || i == sizeof(desc) / sizeof(desc[0]))
    return -1;
  m[0] = 0x7f;
  m[1] = 'E';
  m[2] = 'L';
  m[3] = 'F';
  m[4] = desc[i].cls;
  m[5] = m[6] = 1;
  m[16] = 2; /* ET_EXEC, mask also admits ET_DYN */
  m[18] = desc[i].machine;
  memset(k, 0xff, 7);
  k[16] = 0xfe;
  k[17] = k[18] = k[19] = 0xff;
  hex_escape(m, magic, magic_size);
  hex_escape(k, mask, mask_size);
  hex_plain(m, plain_magic, plain_magic_size);
  hex_plain(k, plain_mask, plain_mask_size);
  return 0;
}

static int status_line(const char *status, const char *key, const char *value) {
  size_t kn = strlen(key), vn = strlen(value);
  const char *p = status;
  while (p && *p) {
    const char *end = strchr(p, '\n');
    size_t len = end ? (size_t)(end - p) : strlen(p);
    if (len == kn + 1 + vn && strncmp(p, key, kn) == 0 && p[kn] == ' ' &&
        strncmp(p + kn + 1, value, vn) == 0)
      return 1;
    p = end ? end + 1 : NULL;
  }
  return 0;
}

/* The kernel prints "flags: <chars>". Compare the whole line so that "PO"
 * never matches a handler registered with a different flag set. */
static int flags_line_matches(const char *status, const char *flags) {
  char want[32];
  int n = snprintf(want, sizeof(want), "flags: %s", flags);
  if (n <= 0 || (size_t)n >= sizeof(want))
    return 0;
  size_t want_len = (size_t)n;
  const char *p = status;
  while (p && *p) {
    const char *end = strchr(p, '\n');
    size_t len = end ? (size_t)(end - p) : strlen(p);
    if (len == want_len && strncmp(p, want, want_len) == 0)
      return 1;
    p = end ? end + 1 : NULL;
  }
  return 0;
}

static int handler_matches(const char *arch, const char *interpreter,
                           const char *flags) {
  char name[64], path[PATH_MAX], status[16384];
  char magic[81], mask[81], pmagic[41], pmask[41];
  handler_name(arch, name, sizeof(name));
  if (path_join(path, sizeof(path), binfmt_dir(), name) < 0 ||
      read_file(path, status, sizeof(status)) < 0)
    return 0;
  if (binfmt_patterns(arch, magic, sizeof(magic), mask, sizeof(mask), pmagic,
                      sizeof(pmagic), pmask, sizeof(pmask)) < 0)
    return 0;
  return strncmp(status, "enabled\n", 8) == 0 &&
         status_line(status, "interpreter", interpreter) &&
         status_line(status, "offset", "0") &&
         status_line(status, "magic", pmagic) &&
         status_line(status, "mask", pmask) &&
         flags_line_matches(status, flags);
}

static int ensure_binfmt_mounted(void) {
  char path[PATH_MAX];
  if (path_join(path, sizeof(path), binfmt_dir(), "register") < 0)
    return -1;
  if (access(path, W_OK) == 0)
    return 0;
#ifdef DS_MULTIARCH_TEST
  return -1;
#else
  if (mount("binfmt_misc", binfmt_dir(), "binfmt_misc", 0, NULL) < 0 &&
      errno != EBUSY)
    return -1;
  return access(path, W_OK) == 0 ? 0 : -1;
#endif
}

static int register_handler(const char *arch, const char *interpreter,
                            int *use_fixed, int *created) {
  *created = 0;
  *use_fixed = 1;
  if (handler_matches(arch, interpreter, DS_HANDLER_FLAGS_F))
    return 0;
  if (handler_matches(arch, interpreter, DS_HANDLER_FLAGS)) {
    *use_fixed = 0;
    return 0;
  }
  char name[64], handler[PATH_MAX];
  handler_name(arch, name, sizeof(name));
  if (path_join(handler, sizeof(handler), binfmt_dir(), name) < 0)
    return -1;
  if (access(handler, F_OK) == 0 || errno != ENOENT) {
    ds_error("Multiarch: handler %s exists or cannot be inspected; leaving it "
             "untouched",
             handler);
    errno = EEXIST;
    return -1;
  }
  if (ensure_binfmt_mounted() < 0) {
    ds_error("Multiarch: binfmt_misc is unavailable: %s", strerror(errno));
    return -1;
  }
  char magic[81], mask[81], pmagic[41], pmask[41], registration[PATH_MAX + 512];
  if (binfmt_patterns(arch, magic, sizeof(magic), mask, sizeof(mask), pmagic,
                      sizeof(pmagic), pmask, sizeof(pmask)) < 0)
    return -1;
  int n = snprintf(registration, sizeof(registration), ":%s:M::%s:%s:%s:%s",
                   name, magic, mask, interpreter, DS_HANDLER_FLAGS_F);
  if (n <= 0 || (size_t)n >= sizeof(registration))
    return -1;
  char reg_path[PATH_MAX];
  if (path_join(reg_path, sizeof(reg_path), binfmt_dir(), "register") < 0)
    return -1;
  if (write_pseudo(reg_path, registration) < 0) {
    if (errno != EINVAL)
      return -1;
    *use_fixed = 0;
    n = snprintf(registration, sizeof(registration), ":%s:M::%s:%s:%s:%s", name,
                 magic, mask, interpreter, DS_HANDLER_FLAGS);
    if (n <= 0 || (size_t)n >= sizeof(registration) ||
        write_pseudo(reg_path, registration) < 0)
      return -1;
  }
  *created = 1;
  if (!handler_matches(arch, interpreter,
                       *use_fixed ? DS_HANDLER_FLAGS_F : DS_HANDLER_FLAGS)) {
    write_pseudo(handler, "-1");
    *created = 0;
    ds_error(
        "Multiarch: kernel did not preserve the requested handler settings");
    return -1;
  }
  return 0;
}

static void save_handler_state(const char *arch, const char *interpreter,
                               int use_fixed) {
  char dir[PATH_MAX], path[PATH_MAX], text[PATH_MAX + 128];
  arch_dir(arch, dir, sizeof(dir));
  if (path_join(path, sizeof(path), dir, "handler") < 0)
    return;
  int n = snprintf(
      text, sizeof(text), "name=droidspaces-%s\ninterpreter=%s\nflags=%s\n",
      arch, interpreter, use_fixed ? DS_HANDLER_FLAGS_F : DS_HANDLER_FLAGS);
  if (n > 0 && (size_t)n < sizeof(text) && write_file_atomic(path, text) < 0)
    ds_warn("Multiarch: could not save handler ownership record: %s",
            strerror(errno));
}

static void unregister_handler(const char *arch, const char *interpreter) {
  if (!handler_matches(arch, interpreter, DS_HANDLER_FLAGS_F) &&
      !handler_matches(arch, interpreter, DS_HANDLER_FLAGS))
    return;
  char name[64], path[PATH_MAX], dir[PATH_MAX], state[PATH_MAX];
  handler_name(arch, name, sizeof(name));
  if (path_join(path, sizeof(path), binfmt_dir(), name) < 0)
    return;
  if (write_pseudo(path, "-1") == 0) {
    arch_dir(arch, dir, sizeof(dir));
    if (path_join(state, sizeof(state), dir, "handler") == 0)
      unlink(state);
  } else {
    ds_warn("Multiarch: could not unregister %s: %s", path, strerror(errno));
  }
}

static int probe_init(const char *rootfs, const char *init_bin,
                      struct ds_elf_info *info) {
  char path[PATH_MAX];
  int n = snprintf(path, sizeof(path), "%s%s", rootfs, init_bin);
  if (n <= 0 || (size_t)n >= sizeof(path))
    return -1;
  for (int depth = 0; depth < 4; depth++) {
    int ret = ds_elf_probe(path, info);
    if (ret != 1)
      return ret;
    FILE *f = fopen(path, "re");
    if (!f)
      return -1;
    char line[512];
    char *got = fgets(line, sizeof(line), f);
    fclose(f);
    if (!got || strncmp(line, "#!", 2) != 0)
      return 1;
    char *p = line + 2;
    while (*p == ' ' || *p == '\t')
      p++;
    char *end = p;
    while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n')
      end++;
    *end = '\0';
    if (*p != '/')
      return -1;
    n = snprintf(path, sizeof(path), "%s%s", rootfs, p);
    if (n <= 0 || (size_t)n >= sizeof(path))
      return -1;
  }
  return -1;
}

int ds_multiarch_prepare(struct ds_config *cfg, const char *rootfs,
                         const char *init_bin) {
  const char *target = ds_arch_normalize(cfg->target_arch);
  const char *host = ds_arch_host();
  if (!target || !ds_arch_normalize(host) || !*ds_arch_normalize(host)) {
    ds_error("Multiarch: unsupported target or host architecture '%s'",
             target ? host : cfg->target_arch);
    return -1;
  }
  safe_strncpy(cfg->target_arch, target, sizeof(cfg->target_arch));

  struct ds_elf_info info;
  int probe = probe_init(rootfs, init_bin, &info);
  if (probe < 0) {
    ds_error("Multiarch: cannot determine the architecture of %s", init_bin);
    return -1;
  }
  if (probe == 1) {
    if (*target) {
      ds_error("Multiarch: target_arch=%s requires an ELF init or a script "
               "with an absolute ELF interpreter",
               target);
      return -1;
    }
    return 0; /* Existing native script init behaviour is unchanged. */
  }
  if (*target && strcmp(target, info.arch) != 0) {
    ds_error("Multiarch: init is %s but target_arch=%s", info.arch, target);
    return -1;
  }
  if (!*target && !ds_arch_native_compatible(host, info.arch)) {
    ds_error("Multiarch: init is %s on a %s host; set --arch=%s explicitly",
             info.arch, host, info.arch);
    return -1;
  }
  if (ds_arch_native_compatible(host, *target ? target : info.arch))
    return 0;

  int lock = runtime_lock();
  if (lock < 0) {
    ds_error("Multiarch: cannot take the runtime lock: %s", strerror(errno));
    return -1;
  }
  int active_any = 0;
  int active = reconcile(target, &active_any);
  if (active < 0) {
    ds_error("Multiarch: runtime state is uncertain; refusing a new emulated "
             "container");
    runtime_unlock(lock);
    return -1;
  }
  /* Product semantics: the Droidspaces-managed cross-architecture runtime
   * hosts at most one emulated container at a time. A live lease of ANY
   * architecture (including one re-adopted after a daemon restart) blocks a
   * new launch. Native containers returned above and are unaffected. */
  if (active_any > 0) {
    ds_error("Multiarch: another emulated container is still running; this "
             "runtime supports only one cross-architecture container at a "
             "time");
    runtime_unlock(lock);
    return -1;
  }
  char interpreter[PATH_MAX];
  int use_fixed = 1, created = 0;
  if (install_qemu(target, active, interpreter, sizeof(interpreter)) < 0 ||
      register_handler(target, interpreter, &use_fixed, &created) < 0) {
    runtime_unlock(lock);
    return -1;
  }
  save_handler_state(target, interpreter, use_fixed);

  struct ds_lease lease;
  memset(&lease, 0, sizeof(lease));
  if (generate_uuid(lease.id, sizeof(lease.id)) < 0) {
    if (created)
      unregister_handler(target, interpreter);
    runtime_unlock(lock);
    return -1;
  }
  safe_strncpy(lease.name, cfg->container_name, sizeof(lease.name));
  safe_strncpy(lease.arch, target, sizeof(lease.arch));
  lease.owner_pid = getpid();
  lease.owner_start = proc_starttime(getpid());
  if (!lease.owner_start || write_lease(&lease) < 0) {
    if (created)
      unregister_handler(target, interpreter);
    runtime_unlock(lock);
    ds_error("Multiarch: could not create the container runtime lease: %s",
             strerror(errno));
    return -1;
  }
  safe_strncpy(cfg->qemu_path, interpreter, sizeof(cfg->qemu_path));
  safe_strncpy(cfg->multiarch_id, lease.id, sizeof(cfg->multiarch_id));
  cfg->multiarch_bind = !use_fixed;
  cfg->multiarch_active = 1;
  runtime_unlock(lock);
  ds_log("Multiarch: %s on %s using %s (binfmt %s)", target, host, interpreter,
         use_fixed ? "fixed interpreter" : "container interpreter bind");
  return 0;
}

int ds_multiarch_mount_interpreter(struct ds_config *cfg) {
  if (!cfg->multiarch_active || !cfg->multiarch_bind)
    return 0;
  char root[PATH_MAX], parent[PATH_MAX], resolved[PATH_MAX];
  if (!realpath(".", root) ||
      snprintf(parent, sizeof(parent), ".%s", cfg->qemu_path) <= 0)
    return -1;
  char *slash = strrchr(parent, '/');
  if (!slash)
    return -1;
  *slash = '\0';
  if (mkdir_p(parent, 0755) < 0 || !realpath(parent, resolved) ||
      (strncmp(resolved, root, strlen(root)) != 0) ||
      (resolved[strlen(root)] != '\0' && resolved[strlen(root)] != '/')) {
    ds_error("Multiarch: unsafe interpreter destination in the rootfs");
    return -1;
  }
  *slash = '/';
  int fd = open(parent, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0755);
  if (fd < 0) {
    ds_error("Multiarch: cannot create interpreter mountpoint: %s",
             strerror(errno));
    return -1;
  }
  struct stat st;
  int regular = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
  close(fd);
  if (!regular || mount(cfg->qemu_path, parent, NULL, MS_BIND, NULL) < 0 ||
      mount(NULL, parent, NULL,
            MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV,
            NULL) < 0) {
    ds_error("Multiarch: cannot bind the interpreter for this kernel: %s",
             strerror(errno));
    return -1;
  }
  return 0;
}

void ds_multiarch_monitor_update(struct ds_config *cfg) {
  if (!cfg->multiarch_active)
    return;
  int lock = runtime_lock();
  if (lock < 0) {
    recovery_mark("Cannot lock multiarch state while a container is running\n");
    return;
  }
  char path[PATH_MAX];
  struct ds_lease lease;
  if (lease_path(cfg->container_name, path, sizeof(path)) < 0 ||
      read_lease(path, &lease) < 0 ||
      strcmp(lease.id, cfg->multiarch_id) != 0) {
    recovery_mark("A running container lost its multiarch lease\n");
    runtime_unlock(lock);
    return;
  }
  lease.init_pid = cfg->container_pid;
  lease.init_start = proc_starttime(cfg->container_pid);
  lease.monitor_pid = getpid();
  lease.monitor_start = proc_starttime(getpid());
  lease.ns_inode =
      cfg->ns_inode ? cfg->ns_inode : ds_get_pid_ns_inode(cfg->container_pid);
  lease.running = 1;
  /* An active lease with no namespace inode can never be resolved later and
   * would pin the interpreter in recovery forever. Refuse to publish it. */
  if (!lease.init_start || !lease.monitor_start || !lease.ns_inode ||
      write_lease(&lease) < 0)
    recovery_mark("Cannot persist a running container's multiarch lease\n");
  cfg->multiarch_init_start = lease.init_start;
  runtime_unlock(lock);
}

void ds_multiarch_release(struct ds_config *cfg) {
  if (!cfg->multiarch_active)
    return;
  int lock = runtime_lock();
  if (lock < 0)
    return;
  char path[PATH_MAX];
  struct ds_lease lease;
  if (lease_path(cfg->container_name, path, sizeof(path)) < 0 ||
      read_lease(path, &lease) < 0 ||
      strcmp(lease.id, cfg->multiarch_id) != 0) {
    runtime_unlock(lock);
    return;
  }
  if (lease.init_pid > 0) {
    int live = same_process(lease.init_pid, lease.init_start);
    if (live != 0) {
      if (live < 0)
        recovery_mark(
            "Cannot confirm whether an emulated container init is alive\n");
      runtime_unlock(lock);
      return;
    }
    /* init is gone, but a surviving guest process can still exec through the
     * handler. Keep the lease; a later reconcile retires it once the namespace
     * is empty. Releasing here would strip the interpreter out from under it.
     */
    int peers = pidns_has_live_process(lease.ns_inode);
    if (peers != 0) {
      if (peers < 0)
        recovery_mark("Cannot confirm the emulated PID namespace is empty\n");
      runtime_unlock(lock);
      return;
    }
  }
  unlink(path);
  cfg->multiarch_active = 0;
  int active = reconcile(lease.arch, NULL);
  if (active == 0)
    unregister_handler(lease.arch, cfg->qemu_path);
  runtime_unlock(lock);
}

/* ---- Architecture discovery -------------------------------------------
 * Report which target architectures this host can run, so callers (the CLI
 * and the Android app) can offer a real choice instead of guessing. This is
 * a read-only probe: it never mounts binfmt_misc or registers a handler. */

/* Find a usable static interpreter for `arch` using the same lookup order as
 * install_qemu(): explicit override, the Multiarch cache, workspace/bin and
 * the usual system paths. Returns 1 and fills out on success. */
static int discovery_find_qemu(const char *arch, const char *host, char *out,
                               size_t size) {
  char env_name[64];
  snprintf(env_name, sizeof(env_name), "DS_QEMU_%s", arch);
  for (char *p = env_name; *p; p++)
    *p = (char)toupper((unsigned char)*p);
  const char *override = getenv(env_name);
  if (override && *override) {
    if (qemu_valid(override, host)) {
      safe_strncpy(out, override, size);
      return 1;
    }
    return 0;
  }
  char cached[PATH_MAX];
  qemu_path(arch, cached, sizeof(cached));
  if (qemu_valid(cached, host)) {
    safe_strncpy(out, cached, size);
    return 1;
  }
  const char *qemu = ds_multiarch_qemu_name(arch);
  if (!qemu)
    return 0;
  char file[64];
  snprintf(file, sizeof(file), "qemu-%s-static", qemu);
  char workspace[PATH_MAX];
  snprintf(workspace, sizeof(workspace), "%s/bin/%s", get_workspace_dir(),
           file);
  if (qemu_valid(workspace, host)) {
    safe_strncpy(out, workspace, size);
    return 1;
  }
  const char *paths[] = {"/usr/bin", "/usr/local/bin", "/bin", NULL};
  for (size_t i = 0; paths[i]; i++) {
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", paths[i], file);
    if (qemu_valid(path, host)) {
      safe_strncpy(out, path, size);
      return 1;
    }
  }
  return 0;
}

/* Read-only binfmt_misc availability. "register" being writable means the
 * filesystem is mounted and usable; otherwise it may still be mountable, but
 * we report that as unavailable here (install would try the mount itself). */
static int discovery_binfmt_ok(void) {
  char reg[PATH_MAX];
  if (path_join(reg, sizeof(reg), binfmt_dir(), "register") < 0)
    return 0;
  return access(reg, W_OK) == 0;
}

struct arch_view {
  const char *name;
  const char *qemu;      /* qemu tool name, NULL for native */
  int native;            /* runs directly on this host */
  int qemu_ready;        /* static interpreter found and usable */
  int can_run;           /* overall: native || (qemu_ready && binfmt_ok) */
  char interpreter[PATH_MAX];
};

static const char *arch_state(const struct arch_view *v, int binfmt_ok) {
  if (v->native)
    return "native";
  if (!v->qemu_ready)
    return "no-qemu";
  return binfmt_ok ? "ready" : "no-binfmt";
}

int ds_multiarch_arches(int json_output) {
  const char *host = ds_arch_host();
  int binfmt_ok = discovery_binfmt_ok();
  const char *names[] = {"native", "x86_64", "aarch64", "armhf", "x86",
                         "riscv64", NULL};
  struct arch_view views[6];
  size_t n = 0;
  for (size_t i = 0; names[i]; i++) {
    struct arch_view *v = &views[n];
    memset(v, 0, sizeof(*v));
    v->name = names[i];
    if (i == 0) {
      /* "native" is the explicit opt-out of emulation. */
      v->native = 1;
      v->can_run = 1;
    } else {
      v->native = ds_arch_native_compatible(host, names[i]);
      v->qemu = ds_multiarch_qemu_name(names[i]);
      if (v->native) {
        v->can_run = 1;
      } else {
        v->qemu_ready = discovery_find_qemu(names[i], host, v->interpreter,
                                            sizeof(v->interpreter));
        v->can_run = v->qemu_ready && binfmt_ok;
      }
    }
    n++;
  }

  if (json_output) {
    int first = 1;
    printf("{");
    ds_json_str("host_arch", host, &first);
    ds_json_str("platform", is_android() ? "Android" : "Linux", &first);
    ds_json_int("binfmt_misc", binfmt_ok, &first);
    printf(",\"arches\":[");
    first = 1;
    for (size_t i = 0; i < n; i++) {
      struct arch_view *v = &views[i];
      printf("%s{", first ? "" : ",");
      first = 0;
      int inner = 1;
      ds_json_str("arch", v->name, &inner);
      ds_json_str("state", arch_state(v, binfmt_ok), &inner);
      ds_json_int("can_run", v->can_run, &inner);
      ds_json_int("native", v->native, &inner);
      if (v->interpreter[0])
        ds_json_str("interpreter", v->interpreter, &inner);
      printf("}");
    }
    printf("]}");
  } else {
    printf("Host: %s (%s)\n", host, is_android() ? "Android" : "Linux");
    printf("binfmt_misc: %s\n\n", binfmt_ok ? "available" : "unavailable");
    printf("%-10s %-10s %-9s %s\n", "ARCH", "STATE", "RUNNABLE",
           "INTERPRETER");
    for (size_t i = 0; i < n; i++) {
      struct arch_view *v = &views[i];
      printf("%-10s %-10s %-9s %s\n", v->name, arch_state(v, binfmt_ok),
             v->can_run ? "yes" : "no",
             v->native ? "(native)" :
             v->qemu_ready ? v->interpreter : "-");
    }
    printf("\nUse --arch=<name> with 'start' to run a container for that "
           "architecture.\n");
  }
  printf("\n");
  return 0;
}
