# DefenseClaw agent shield (Shirudo, Preview)

A Shirudo upatch that refuses, in the kernel, what DefenseClaw's kernel
controls refuse on Tetragon, for the processes an AI agent starts: writes to
the agent's hook configuration and reads of cloud and CLI credential files.

The source is here so that you build and sign the shield yourself, with your
own Shirudo key. DefenseClaw ships no signed shield and holds no Shirudo key.

## How it decides

- **Anchor.** At exec, a task that runs an agent binary is labeled the root
  of an agent lineage. The executed file must be one the plan resolved (its
  device and inode are in the rodata) and its names must match that agent's
  pattern: a copy, or a new file at a matching path, is not an agent; a hard
  link of the planned file is. The label lives in the shield's own task storage and
  `lsm/task_alloc` copies it: a new thread keeps its creator's label, a forked
  child is a descendant. An agent root that execs another program becomes a
  descendant; an agent binary run by a descendant is a root again (its own
  hooks apply).
- **Targets.** For descendants only, the shield matches the file name and up
  to three folders above it on open, truncate, rename (onto or away), unlink,
  create, link and symlink. The kernel sees the file itself, so every spelling
  of its path (a symbolic link, `..`, `/proc/self/root`, a relative path) is
  the same file. The agent process is never covered: it edits its own
  settings, and its provider SDK reads credentials in process. Those stay hook
  decisions.
- **Modes.** Each target either refuses with `EACCES` (enforce) or records a
  would-deny and allows (observe).
- **Records.** `dc_events` holds one record per process, rule and operation;
  `decoders/events.lua` turns it into JSON for the Shirudo map export, which
  DefenseClaw reads. `dc_counters` counts anchors, descendants, refusals,
  would-denies and records that found no room.

## Files

| File | What it is |
|---|---|
| `agent-shield.bpf.c` | the BPF LSM programs |
| `policy.h` | the rodata layout; `internal/sensor/kernelbackend/shirudo` writes the same bytes and its tests pin every size |
| `decoders/events.lua` | the signed decoder of `dc_events` |
| `Beefile` | the Shirudo package |
| `gen_rodata.py` | the rodata generator: checks the policy DefenseClaw encoded for the host (`dc_policy.bin`) and copies it |

## Limits

- The policy is compiled into the signed upatch, one build per host. A change
  of agent installs or of the control set is a new build or a `bpm config
  update` of the rodata.
- Agents are anchored on the device and inode of the files the plan
  resolved. An agent update or reinstall writes a new file, which is not an
  agent until the policy is planned, built, signed and installed again
  (DefenseClaw's `kernel verify` reports `shirudo_plan_stale`). Agent files
  must be on ext4, xfs or tmpfs, whose stat reports the kernel's device.
- The kernel names the root of every mount `/`: a home that is its own
  mount, or a mount inside a home, hides the names the targets use, so the
  plan refuses it. Files are matched by their name and up to three folders
  above it, so a copy elsewhere with the same last names is refused too.
- A hard link made before the shield loaded, a descriptor opened before the
  agent started, and a request to an already-running process outside the
  lineage (a `tmux` server, `systemd-run --user`, `ssh localhost`) are not
  covered.
- Root can unload the shield with any published unload directive. Loads and
  unloads are measured, so the shield's presence is tamper-evident, not
  tamper-proof.
- Linux only, on a Shirudo-enforcing kernel. Container sandboxes are not
  supported on such hosts.
- DefenseClaw's file coverage status assumes Shirudo's default five-second
  map export timer. It treats a shield export older than ten seconds as
  unknown. If you lengthen the timer interval, status may show file coverage
  as unknown between exports while the shield remains loaded. Keep the
  default timer interval for this Preview feature.

The BPF programs carry the license string `Dual BSD/GPL`; this directory is
`GPL-2.0 OR BSD-2-Clause`. Building it needs clang and LLVM 23 and the
Shirudo build headers (`decoder.h`), which the Shirudo operator tools provide.
