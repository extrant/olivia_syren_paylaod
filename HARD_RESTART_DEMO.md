# WinMUGEN clean child-process restart demo

The demo targets the analyzed 32-bit `winmugen.exe` image with SHA-256:

```text
e891c97af03bc1a3ccb7e1b478c480130b9ebe03bd5a67622c30e66642ca9f89
```

Build with:

```bat
build_hard_restart_demo.bat
```

Loading the DLL with `LoadLibraryA` triggers the sequence immediately:

1. Record the old window rectangle and verify the restart image
   SHA-256 while holding it open without write or delete sharing.
2. Create the child process suspended with:

   ```text
   "EXE" chars/syren/syren_clean.def chars/syren/233.def -rounds 1
   ```

3. Install an x86 startup stub and resume the child. The old process freezes
   itself immediately after the resume succeeds.
4. The child calls its clean `NtTerminateProcess` on the old process handle,
   waits until that handle is signaled, applies `child_delay_ms`, and only then
   continues its original startup path.
5. When the new graphics window is created, place it at the captured rectangle
   with topmost Z order.

The default `clean_exe` is the currently running image. To use the verified
copy already stored with the character, configure:

```ini
[demo]
clean_exe=chars\syren\bin
child_delay_ms=2000
```

Results are appended to `hard_restart_demo.log` next to the DLL. A setup error
leaves the current MUGEN running and terminates the incomplete child.
