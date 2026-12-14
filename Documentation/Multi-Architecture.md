<!--
title: Multi-architecture containers
section: Guides
order: 6
desc: Run a container built for a different CPU architecture (for example x86_64 on an ARM64 phone). How the bundled QEMU interpreters and binfmt_misc work, which architectures are supported, the kernel requirement and the one-at-a-time rule.
keywords: multiarch, architecture, arch, qemu, binfmt_misc, x86_64, aarch64, armhf, riscv64, emulation, cross-architecture
-->

# Multi-architecture containers

Droidspaces can run a container whose binaries are built for a **different CPU architecture** than the host — an x86_64 Linux container on an ARM64 phone, for example. It does this with QEMU user-mode emulation registered through the kernel's `binfmt_misc`: the container's own binaries run unchanged, with no `qemu-...` prefix in your command.

> [!IMPORTANT]
>
> This is an optional feature and needs a kernel with `CONFIG_BINFMT_MISC` (see [Kernel requirement](#kernel-requirement)). Native containers are unaffected — they do not use QEMU or `binfmt_misc` at all.

## Using it

On the CLI, pass `--arch` to the **first** `start`. It is saved into `container.config` as `target_arch`, so later starts reuse it:

```bash
droidspaces --name=myx86 --rootfs=/path/to/rootfs --arch=x86_64 start
```

In the app, the same setting is the **Target architecture** field; set it before creating/starting the container.

`--arch` accepts `native` (the default, no emulation) plus `x86_64`, `aarch64`, `armhf`, `x86` and `riscv64`, with common aliases (`amd64`, `arm64`, `armv7l`, `i686`, ...). `droidspaces info` and `info --json` report both `host_arch` and `target_arch`.

### Check which architectures you can run

Use `arches` to see the real choice on the current device instead of guessing:

```bash
droidspaces arches           # table: state and runnable flag per architecture
droidspaces arches --json    # machine-readable, for the app / scripts
```

Each architecture reports a state:

| State | Meaning |
|-------|---------|
| `native` | Runs directly on this host; no QEMU needed. |
| `ready` | Emulated; a static QEMU is installed and `binfmt_misc` works. |
| `no-qemu` | Emulated, but no static QEMU for this host was found. |
| `no-binfmt` | A QEMU exists, but `binfmt_misc` is unavailable. |

Only targets with `can_run` set can actually be started with `--arch`. The probe is read-only — it never mounts `binfmt_misc` or registers a handler. The app uses `arches --json` to build its architecture picker.

If you set `--arch` to something other than `native`, the init binary in the rootfs must actually be an ELF of that architecture (or a script whose interpreter is an absolute path to one), otherwise the start is refused. Leaving `--arch` unset still auto-detects an ELF init and refuses to boot a foreign one with a hint to set the flag explicitly.

## Supported host → guest combinations

The APK bundles **static** QEMU interpreters. A QEMU interpreter must be built for the **host** architecture — it runs on the phone and emulates the guest. The app installs the ones for its own host architecture into `/data/local/Droidspaces/bin/`; the backend copies the chosen one into its `Multiarch/` cache and registers the `binfmt_misc` handler.

| Host | Guest interpreters bundled | Guest that needs no QEMU |
|------|----------------------------|--------------------------|
| `aarch64` (phones) | `x86_64`, `x86`, `riscv64` | `armhf` (native-compatible) |
| `x86_64` (tablets / emulator) | `aarch64`, `armhf`, `riscv64` | `x86` (native-compatible) |

Native and natively-compatible guests (e.g. armhf on aarch64, x86 on x86_64) run directly with no emulation and no `binfmt_misc` handler. Hosts not in the table (`armhf`, `x86`) are not bundled by default; on those, supply a static QEMU yourself (see below).

**Only one emulated container runs at a time.** Starting a second cross-architecture container is refused until the first one's lease is retired. Native containers have no such limit.

## Kernel requirement

The host kernel must have `CONFIG_BINFMT_MISC=y` (or `=m` with it loaded) and `/proc/sys/fs/binfmt_misc` writable. Stock Android kernels often omit it; on GKI this is an ABI-safe option you can enable. See [Kernel configuration](Kernel-Configuration.md). Without it, a cross-architecture start fails with a `binfmt_misc is unavailable` error; native containers still work.

Droidspaces registers its own handler named `droidspaces-<arch>` and never touches handlers it did not create. It uses flags `POF` (or `PO` on kernels without the `F` flag) and deliberately avoids `C`, so a setuid-root guest binary cannot make the interpreter run as host root.

## How the QEMU binaries are provided

Android has no package manager for these, so the APK carries them. They are **not** committed to git — at build time a pinned script downloads the official Debian `qemu-user-static` package, verifies a SHA256, extracts the six interpreters above and stages them in `output/qemu/<host>/`:

```bash
make qemu-static          # or the Gradle build does this automatically
```

The Gradle `backendAssets` task copies `output/qemu/` into `assets/binaries/qemu/`, which `BinaryInstaller` installs to `/data/local/Droidspaces/bin/` on first install/update. The download is version-pinned and checksum-verified in `scripts/fetch-qemu-static.sh`; the package's licence text ships as `COPYRIGHT.qemu`. A build without network can pre-populate `output/qemu/<host>/` and the script will reuse it via its stamp.

To point at your own interpreter instead of the bundled one, set `DS_QEMU_<ARCH>` (e.g. `DS_QEMU_X86_64`) to a **static QEMU binary built for the host**. It is used only if it is a valid, statically-linked ELF of the host architecture.

## Lifecycle and recovery

A lease under `<workspace>/Multiarch/leases/` tracks the running emulated container (its init, monitor and PID namespace). If the daemon/monitor exits, the lease is re-adopted rather than killing the guest. The `binfmt_misc` handler is kept alive as long as any guest process in that PID namespace could still exec a foreign ELF, and is removed once the namespace is empty. If process state cannot be confirmed, Droidspaces enters a conservative recovery state, records it in `<workspace>/Multiarch/recovery` and refuses new emulated containers until state is resolvable — it never guesses and strips the interpreter out from under a live guest.

## Troubleshooting

- **`no static QEMU for <arch> found`**: the host's interpreters were not installed. Reinstall/update the app so `BinaryInstaller` deploys `assets/binaries/qemu/<host>/`, or set `DS_QEMU_<ARCH>`.
- **`binfmt_misc is unavailable`**: the kernel lacks `CONFIG_BINFMT_MISC` or `/proc/sys/fs/binfmt_misc` is not writable. Use a kernel built per the requirement above.
- **`another emulated container is still running`**: stop the current emulated container first; only one runs at a time.
- **`runtime state is uncertain` / recovery marker**: a lease could not be resolved. Restart the emulated container cleanly (or stop it) so the lease can be retired; do not delete the marker by hand.

---

Previous: [Container settings](Features.md) | Next: [Troubleshooting](Troubleshooting.md)
