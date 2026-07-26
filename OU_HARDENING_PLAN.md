# WinMUGEN `ou` countermeasure implementation plan

## Scope

This document describes the next implementation pass for `main.cpp`. It is
based on the static analysis of `chars/ou/ou`, but this change contains no C++
edits.

The target remains the verified 32-bit WinMUGEN image:

```text
SHA-256: e891c97af03bc1a3ccb7e1b478c480130b9ebe03bd5a67622c30e66642ca9f89
ImageBase: 0x00400000
.text: 0x00401000..0x0049EFFF (0x9E000 bytes)
entry point: 0x00494A80
```

The implementation must preserve the current `player.dll` presentation path,
the `chars/syren/bin` clean image, and the existing delayed child startup.

## Threat model derived from `ou`

`ou` uses five mechanisms that the current watchdog does not fully cover:

1. It replaces the complete MUGEN `.text` section from a clean image and then
   reapplies its own inline patches.
2. It creates a thread suspended with start address `0x00494A80`, changes the
   suspended context so `Eip` points at `MEM_PRIVATE` code, and resumes it. A
   scan that checks only `ThreadQuerySetWin32StartAddress` sees a normal MUGEN
   entry point.
3. It enumerates existing threads and suspends unrecognized threads through
   `NtSuspendThread`.
4. It directly overwrites player structures, including the name, state `5150`,
   variables, animation data, collision data, and global match fields.
5. It hooks `WinExec` and conditionally starts a clean replacement MUGEN.

The useful design pattern is the ordering: restore a trusted baseline first,
establish private execution paths second, then enforce thread and player-state
invariants. The implementation below follows that ordering without depending
on target-specific character names.

## Current gaps

### `RestoreAndInject`

- Opens and parses `bin` on every watchdog iteration.
- Copies all `0x9E000` bytes every millisecond even when no page changed.
- Preserves only the three `player.dll` selection patches and the KO byte.
- Has no manifest for other intentional patches.
- Does not flush the instruction cache after restoring executable pages.
- A partial read can currently be copied because all `ReadFile` results are not
  validated against the requested size.

### Thread handling

- `KillEnemyThreads` classifies only by reported start address and
  `MEM_PRIVATE`.
- A thread reporting `0x00494A80` but currently executing private code passes.
- A DLL-backed attacker thread uses `MEM_IMAGE` and also passes.
- Trusted threads are identified by a few global TIDs rather than an explicit
  registry.
- `TerminateThread` is used immediately, including while a thread could own a
  loader or heap lock.

### API integrity

- Hooks and trampolines are captured from the live function bytes. If the
  function was already patched, the trampoline preserves the foreign patch.
- `FindTramp` is therefore a routing helper, not a trusted API source.
- `WinExec`, `CreateProcessA`, `NtCreateUserProcess`, `NtSuspendThread`,
  `NtQueryInformationThread`, and `VirtualProtect` do not share one verified
  call-gate policy.

### Player integrity and restart

- `CheckStatsOliviaSyren` waits until the complete presentation duration before
  checking protected state.
- The check detects destruction but does not distinguish a repairable pointer
  change from a condition requiring a hard restart.
- The integrated restart path does not yet carry the complete old-window
  placement logic from `hard_restart_demo.cpp`.

## Proposed architecture

### 1. Trusted image cache

Load `chars/syren/bin` once during bootstrap and keep its verified executable
sections in private read-only memory.

```cpp
struct CleanSection {
    DWORD va;
    DWORD size;
    BYTE* bytes;
    DWORD pageCount;
    DWORD* pageCrc32;
};

struct CleanImage {
    HANDLE file;
    HANDLE mapping;
    BYTE* view;
    IMAGE_NT_HEADERS32 nt;
    CleanSection text;
    BYTE sha256[32];
    BOOL verified;
};

static int LoadAndVerifyCleanImage(CleanImage* image);
static void ReleaseCleanImage(CleanImage* image);
```

Validation requirements:

- exact pinned SHA-256;
- `IMAGE_FILE_MACHINE_I386`;
- image base `0x00400000`;
- entry point `0x00094A80`;
- `.text` RVA `0x1000`, raw size `0x9E000`;
- every file read must return the exact requested byte count;
- keep the file open without write or delete sharing for the lifetime of the
  process.

This removes disk parsing from the watchdog loop and closes the replacement
window between validation and repair.

### 2. Patch overlay manifest

Every intentional modification that must survive a `.text` repair belongs in
one manifest. Do not preserve arbitrary live bytes around an address.

```cpp
enum PatchOwner {
    PATCH_CORE,
    PATCH_PLAYER,
    PATCH_MATCH
};

struct PatchOverlay {
    DWORD address;
    BYTE length;
    BYTE expectedClean[16];
    BYTE replacement[16];
    PatchOwner owner;
    volatile LONG enabled;
};

static int CapturePlayerOverlay(HMODULE player);
static int ValidatePatchManifest(const CleanImage* image);
static void ApplyPatchOverlay(DWORD pageVa, DWORD pageSize);
```

Initial entries:

- `0x0041080C`, length 2, `player.dll` owner;
- `0x0041083D`, length 2, `player.dll` owner;
- `0x00410880`, length 2, `player.dll` owner;
- `ADDR_KO_PATCH`, length 1, match owner.

`CapturePlayerOverlay` runs once after `player.dll` has initialized. It first
checks that each clean byte matches the pinned image, then records only the
known replacement bytes. A later repair restores clean pages and reapplies the
manifest. Live bytes from an unknown patch are never promoted to trusted data.

### 3. Page-based code integrity

Replace the current full-copy loop with page hashes and targeted repair.

```cpp
enum RepairReason {
    REPAIR_PERIODIC,
    REPAIR_EXECUTION_FAULT,
    REPAIR_PLAYER_CORRUPTION,
    REPAIR_RESTART_PREP
};

struct RepairResult {
    DWORD dirtyPages;
    DWORD repairedPages;
    DWORD failedPage;
    DWORD win32Error;
};

static RepairResult RepairMugenText(RepairReason reason, BOOL forceFull);
```

For each 4 KiB page:

1. Compute the current CRC32 and compare it with the cached clean-page CRC.
2. Skip a clean page after checking that its enabled overlays still match.
3. For a dirty page, change only that page to `PAGE_EXECUTE_READWRITE`.
4. Copy the clean 4 KiB page from the private cache.
5. Reapply overlays intersecting that page.
6. Call `FlushInstructionCache` for the page.
7. Restore the original protection and verify the final bytes again.

If more than 16 pages are dirty in one pass, enter quarantine and perform a
full `.text` restore. This catches an `ou.cure`-style replacement while keeping
steady-state CPU and memory bandwidth low.

### 4. Verified API call gates

Create a single table for operations used by the watchdog and restart path.
Each entry stores the export address, a verified clean prefix, and a private
call stub.

```cpp
enum GateId {
    GATE_NT_OPEN_THREAD,
    GATE_NT_QUERY_THREAD,
    GATE_NT_SUSPEND_THREAD,
    GATE_NT_RESUME_THREAD,
    GATE_NT_TERMINATE_THREAD,
    GATE_NT_TERMINATE_PROCESS,
    GATE_NT_CREATE_USER_PROCESS,
    GATE_VIRTUAL_PROTECT,
    GATE_CREATE_PROCESS_A,
    GATE_COUNT
};

struct ApiGate {
    const wchar_t* module;
    const char* name;
    PVOID live;
    PVOID clean;
    PVOID gate;
    BYTE cleanPrefix[32];
    BYTE prefixLength;
    BOOL verified;
};

static int BuildApiGates(void);
static int VerifyApiGates(BOOL repairLivePrefix);
static PVOID GetApiGate(GateId id);
```

Build the reference bytes from a read-only clean image mapping of the matching
system DLL version. Validate PE timestamp, image size, export RVA, relocation
range, and forwarded exports before using it. The restart coordinator and
thread inspector must call `GetApiGate`, not a trampoline made from arbitrary
live bytes.

Monitor these entry points explicitly:

```text
CreateThread
CreateRemoteThreadEx
CreateProcessA/W
WinExec
NtCreateThreadEx
NtCreateUserProcess
NtQueryInformationThread
NtSuspendThread
NtResumeThread
NtTerminateThread
NtTerminateProcess
VirtualProtect / NtProtectVirtualMemory
```

### 5. Dual-provenance thread inspector

Use a trusted-thread registry and inspect both the reported start address and
the current execution context.

```cpp
enum ThreadRole {
    THREAD_BOOTSTRAP,
    THREAD_WATCHDOG,
    THREAD_STATS,
    THREAD_PLAYER,
    THREAD_RESTART,
    THREAD_MUGEN_MAIN
};

struct TrustedThread {
    DWORD tid;
    ThreadRole role;
    DWORD expectedStart;
    DWORD moduleBase;
    DWORD moduleEnd;
};

struct ThreadEvidence {
    DWORD tid;
    PVOID reportedStart;
    DWORD currentEip;
    DWORD currentEsp;
    DWORD teb;
    DWORD allocationBase;
    DWORD memoryType;
    DWORD suspiciousReturns;
    DWORD flags;
};

static void RegisterTrustedThread(DWORD tid, ThreadRole role);
static int InspectThread(DWORD tid, ThreadEvidence* evidence);
static void QuarantineUnknownThreads(DWORD scanBudgetMs);
```

Inspection sequence for an unregistered thread:

1. Open it through `GATE_NT_OPEN_THREAD`.
2. Query `ThreadQuerySetWin32StartAddress`.
3. Suspend it once and record whether it was already suspended.
4. Read `CONTEXT_CONTROL | CONTEXT_INTEGER`.
5. Classify both `reportedStart` and `Eip` with `VirtualQuery`.
6. Inspect up to 32 aligned stack values inside the TEB stack limits and count
   return addresses in untrusted private/image regions.
7. Resume only after classification if this scan added the suspension.

Classification rules:

- Registry membership is the primary trust signal.
- `reportedStart == 0x00494A80` is not sufficient by itself.
- MUGEN start plus private current `Eip` is quarantined immediately; this is
  the exact shape of the `ou` context-switch thread.
- Any current `Eip` in an unregistered `MEM_PRIVATE` executable page is
  quarantined.
- A `MEM_IMAGE` thread is trusted only when its allocation base belongs to the
  baseline module registry or `player.dll` in the expected directory.
- A new thread inside `syren.dll` or `player.dll` is registered only through a
  controlled creation wrapper, never by path/name alone.

Quarantine first means leaving the suspicious thread suspended and rescanning
its evidence. Termination follows after two matching classifications or
immediately when its current `Eip` lies in a dirty MUGEN page being repaired.
This avoids killing a thread while it owns the loader lock during an ambiguous
sample.

### 6. Player-state invariants

Split the existing end-of-presentation check into a fast integrity probe and a
full result check.

```cpp
struct PlayerInvariant {
    DWORD mainBase;
    DWORD syrenInfo;
    DWORD syrenEntity;
    DWORD syrenEntityId;
    DWORD redirectInfo;
    DWORD animTable;
    DWORD requiredExplodOwner;
    DWORD capturedAt;
};

enum PlayerCheckResult {
    PLAYER_OK,
    PLAYER_NOT_READY,
    PLAYER_REPAIRABLE,
    PLAYER_DESTROYED
};

static int CapturePlayerInvariant(PlayerInvariant* state);
static PlayerCheckResult CheckPlayerInvariant(const PlayerInvariant* state);
static int RepairPlayerInvariant(const PlayerInvariant* state);
```

Fast checks run throughout the presentation:

- slot pointer still references the captured Syren entity;
- name is `syren` and display name is `Olivia Syren`;
- `info + 972` still reaches the captured redirect/animation structure;
- entity ID and required explod ownership remain unique;
- key pointers are committed, readable, correctly aligned, and inside their
  captured allocation ranges;
- the state has not been forced to `5150` before the expected presentation
  transition.

Repair only stable identity pointers and manifest-owned bytes. Do not restore a
whole live player structure because position, animation time, hit state, and
controller data legitimately change every frame. A changed allocation base,
destroyed entity table, or repeated state rewrite returns `PLAYER_DESTROYED`
and requests a hard restart.

The existing complete explod validation remains the final presentation check.

### 7. Restart coordinator

Move restart logic behind an explicit state machine:

```cpp
enum RuntimePhase {
    PHASE_BOOTSTRAP,
    PHASE_SELECTION_QUARANTINE,
    PHASE_PRESENTATION,
    PHASE_VERIFY,
    PHASE_RESTART_PREP,
    PHASE_TERMINATING
};

enum RestartCause {
    RESTART_TEXT_REWRITE,
    RESTART_PLAYER_DESTROYED,
    RESTART_API_GATE_LOST,
    RESTART_WATCHDOG_ATTACKED
};

static volatile LONG g_runtimePhase;
static volatile LONG g_restartCause;
static void RequestRestart(RestartCause cause);
static DWORD WINAPI RestartCoordinator(LPVOID);
```

The coordinator performs this sequence once:

1. Set `PHASE_RESTART_PREP` with `InterlockedCompareExchange`.
2. Capture the old MUGEN window rectangle and Z-order intent.
3. Force a final full `.text` and API-gate verification.
4. Verify and hold `chars/syren/bin` open without write/delete sharing.
5. Create the child suspended through the verified process-creation gate.
6. Validate the child image path and command line from its PEB.
7. Install the existing parent-wait startup stub.
8. Apply the restricted child process DACL.
9. Resume the child, then freeze unregistered old-process threads.
10. Terminate the old process through `GATE_NT_TERMINATE_PROCESS`.
11. In the child, wait for the old process object, apply the configured delay,
    continue the original entry point, then move the new window to the captured
    rectangle and place it above the old window position.

The coordinator must not route through `WinExec`. This removes the exact hook
surface used by `ou`.

## Bootstrap order

Heavy initialization should leave `DllMain`. `DllMain` records the module path,
calls `DisableThreadLibraryCalls`, and starts one bootstrap thread. The
bootstrap thread then executes:

```text
1. LoadAndVerifyCleanImage
2. BuildApiGates
3. Capture baseline module registry
4. Register bootstrap and MUGEN main threads
5. RepairMugenText(forceFull = TRUE)
6. InstallAllHooks using verified clean prefixes
7. Load player.dll through the verified LdrLoadDll path
8. CapturePlayerOverlay and CapturePlayerInvariant
9. Register player-owned threads created by controlled wrappers
10. Start watchdog, stats, and restart-coordinator threads
11. Enter PHASE_SELECTION_QUARANTINE
```

If `ou` has already run, steps 5 and 6 remove its MUGEN patches before any
live MUGEN bytes are accepted into an overlay or trampoline.

## Watchdog schedule

Use two operating rates rather than a permanent full repair every millisecond.

### Selection quarantine: first 5 seconds after initialization

- API prefixes: every 2 ms;
- MUGEN page hashes: every 2 ms;
- thread census: every 4 ms;
- player invariant: every 5 ms once available;
- full repair immediately when more than one page changes in the same sample.

### Presentation and steady state

- API prefixes: every 16 ms;
- MUGEN page hashes: four rotating pages per millisecond, full coverage about
  every 160 ms;
- thread census: every 25 ms;
- player invariant: every 10 ms;
- full presentation/explod verification at the existing timeline deadline.

All loops use `WaitForSingleObject` on a stop event with a timeout. Avoid a
collection of independent `Sleep(1)` loops that cannot be stopped or
coordinated during restart.

## Logging

Add a fixed-size in-memory ring buffer so detection does not perform file I/O
from hot paths.

```cpp
struct SecurityEvent {
    DWORD tick;
    DWORD type;
    DWORD tid;
    DWORD address;
    DWORD detail;
};

static void RecordSecurityEvent(DWORD type, DWORD tid,
                                DWORD address, DWORD detail);
static void FlushSecurityEvents(void);
```

Flush once per second and immediately before restart. Required events include
dirty code page, API prefix mismatch, fake-start thread, private EIP, player
identity change, quarantine, termination, and restart cause.

## Implementation phases

### Phase A: deterministic restoration

- Add `CleanImage`, pinned hash validation, page CRCs, and the overlay manifest.
- Replace disk-backed `RestoreAndInject` with `RepairMugenText`.
- Preserve current player selection behavior and KO patch.
- Add instruction-cache flush and exact error checking.

### Phase B: thread provenance

- Add trusted-thread and baseline-module registries.
- Replace `KillEnemyThreads` with dual start/EIP inspection.
- Detect the `0x00494A80 -> MEM_PRIVATE Eip` transition explicitly.
- Keep `ScanAndKillEnemyDlls` as a secondary module pass, not the primary
  thread classifier.

### Phase C: call gates and player invariants

- Build verified API gates before installing hooks.
- Route watchdog and restart operations through gates.
- Add fast player invariant checks and repair/restart classification.

### Phase D: coordinated restart

- Merge the window capture/placement behavior from `hard_restart_demo.cpp`
  into `RestartCoordinator`.
- Replace nested infinite retry loops in `CheckStatsOliviaSyren` with
  `RequestRestart`.
- Make all worker threads observe the phase and stop event.

## Verification matrix

1. Clean match: no dirty pages, no quarantined threads, presentation and input
   restoration complete normally.
2. Single `E9` patch in MUGEN `.text`: only the containing page is restored and
   overlays remain present.
3. Full `.text` replacement: quarantine activates, all pages are restored, and
   the repair duration is logged.
4. Fake-start thread: reported start `0x00494A80`, current EIP in executable
   `MEM_PRIVATE`; it is suspended before its next scan interval.
5. DLL-backed thread: start and EIP in an unregistered `MEM_IMAGE`; it is
   quarantined even though it is not private memory.
6. Legitimate `player.dll` thread: registered creation and module path pass.
7. Patched `WinExec`: normal presentation is unaffected and restart still uses
   the verified process gate.
8. Patched `NtSuspendThread`: API verification repairs or bypasses the prefix;
   thread quarantine remains operational.
9. Syren name/state overwrite: fast invariant detects it before the final
   presentation deadline.
10. Child restart: old process exits first, child waits for the signaled parent,
    delays as configured, and opens at the captured rectangle above the old
    window location.
11. CPU test: steady-state watchdog stays below the agreed budget while still
    covering all `.text` pages within the documented interval.

## Completion criteria

- No file parsing or full `.text` copy occurs in the one-millisecond hot path.
- Every intentional MUGEN patch is represented by a validated overlay entry.
- Thread trust is based on registration plus current context, not an executable
  filename or reported start address alone.
- A fake MUGEN-entry thread is caught by a deterministic test.
- `player.dll` presentation completes and input unlocks on the clean path.
- Every restart request converges on one coordinator and one child process.
- Window position, child delay, command line, and `SYREN_RESTARTED` behavior are
  preserved.
