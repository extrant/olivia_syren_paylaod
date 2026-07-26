/*
 * hard_restart_demo.dll - WinMUGEN clean child-process restart experiment.
 *
 * Loading this DLL starts the restart immediately. It creates a suspended
 * WinMUGEN with a fixed versus command line and installs a small x86 startup
 * stub. The child hard-terminates the parent, waits for the old process object
 * to become signaled, delays for the configured interval, and then continues
 * at its original startup EIP. The parent freezes itself after resuming the
 * child so no old game thread continues to run during the handoff.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <stddef.h>

struct WinampInputModule {
    int version;
    char* description;
    HWND mainWindow;
    HINSTANCE dllInstance;
    char* fileExtensions;
    int seekable;
    int usesOutputPlugin;
    void (__cdecl* Config)(HWND);
    void (__cdecl* About)(HWND);
    void (__cdecl* Init)();
    void (__cdecl* Quit)();
    void (__cdecl* GetFileInfo)(char*, char*, int*);
    int  (__cdecl* InfoBox)(char*, HWND);
    int  (__cdecl* IsOurFile)(char*);
    int  (__cdecl* Play)(char*);
    void (__cdecl* Pause)();
    void (__cdecl* UnPause)();
    int  (__cdecl* IsPaused)();
    void (__cdecl* Stop)();
    int  (__cdecl* GetLength)();
    int  (__cdecl* GetOutputTime)();
    void (__cdecl* SetOutputTime)(int);
    void (__cdecl* SetVolume)(int);
    void (__cdecl* SetPan)(int);
    void (__cdecl* SAVSAInit)(int, int);
    void (__cdecl* SAVSADeInit)();
    void (__cdecl* SAAddPCMData)(void*, int, int, int);
    int  (__cdecl* SAGetMode)();
    int  (__cdecl* SAAdd)(void*, int);
    void (__cdecl* VSAAddPCMData)(void*, int, int, int);
    int  (__cdecl* VSAGetMode)(int*, int*);
    int  (__cdecl* VSAAdd)(void*, int);
    void (__cdecl* VSASetInfo)(int, int);
    int  (__cdecl* DspIsActive)();
    int  (__cdecl* DspDoSamples)(short*, int, int, int, int);
    void (__cdecl* EqSet)(int, char[10], int);
    void (__cdecl* SetInfo)(int, int, int, int);
    void* outputModule;
};

static_assert(sizeof(void*) == 4, "hard restart demo must be built for x86");
static_assert(offsetof(WinampInputModule, Init) == 36,
              "unexpected Winamp input module layout");

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI* NtSuspendProcessFn)(HANDLE);

static HMODULE g_self = NULL;
static char g_selfPath[MAX_PATH] = {};
static char g_logPath[MAX_PATH] = {};
static char g_iniPath[MAX_PATH] = {};
static char g_cleanExeSetting[MAX_PATH] = {};
static volatile LONG g_initialized = FALSE;
static DWORD g_childDelayMs = 2000;
static volatile LONG g_standbyState = 0;
static PROCESS_INFORMATION g_standby = {};

struct RemoteStartState {
    PVOID code;
    PVOID data;
};

static RemoteStartState g_remoteStart = {};
static const DWORD kWinGetWindowIat = 0x0049F1A8;
static const DWORD kVideoModeReturn = 0x00425592;
static const DWORD kVideoModeContinue = 0x00425597;
static const DWORD kRemoteWindowRectOffset = 20;

enum StandbyState {
    kStandbyNone = 0,
    kStandbyPreparing = 1,
    kStandbyReady = 2,
    kStandbyCommitted = 3,
    kStandbyFailed = 4
};

static const BYTE kExpectedWinMugenSha256[32] = {
    0xE8, 0x91, 0xC9, 0x7A, 0xF0, 0x3B, 0xC1, 0xA3,
    0xCC, 0xB7, 0xE1, 0xB4, 0x78, 0xC4, 0x80, 0x13,
    0x0B, 0x9E, 0xBE, 0x03, 0xBD, 0x5A, 0x67, 0x62,
    0x2C, 0x30, 0xE6, 0x66, 0x42, 0xCA, 0x9F, 0x89
};

static void CopyBytes(void* destination, const void* source, SIZE_T size) {
    BYTE* out = static_cast<BYTE*>(destination);
    const BYTE* in = static_cast<const BYTE*>(source);
    while (size--)
        *out++ = *in++;
}

static BOOL BytesEqual(const void* left, const void* right, SIZE_T size) {
    const BYTE* a = static_cast<const BYTE*>(left);
    const BYTE* b = static_cast<const BYTE*>(right);
    while (size--) {
        if (*a++ != *b++)
            return FALSE;
    }
    return TRUE;
}

static BOOL BuildSiblingPath(char* output, DWORD capacity,
                             const char* name) {
    if (!output || !capacity || !g_selfPath[0])
        return FALSE;
    lstrcpynA(output, g_selfPath, capacity);
    char* fileName = output;
    for (char* p = output; *p; ++p) {
        if (*p == '\\' || *p == '/')
            fileName = p + 1;
    }
    *fileName = 0;
    if (lstrlenA(output) + lstrlenA(name) + 1 >= (int)capacity)
        return FALSE;
    lstrcatA(output, name);
    return TRUE;
}

static BOOL GetDirectoryName(const char* path, char* output,
                             DWORD capacity) {
    if (!path || !output || !capacity)
        return FALSE;
    lstrcpynA(output, path, capacity);
    char* separator = NULL;
    for (char* p = output; *p; ++p) {
        if (*p == '\\' || *p == '/')
            separator = p;
    }
    if (!separator)
        return FALSE;
    *separator = 0;
    return TRUE;
}

static BOOL IsAbsolutePath(const char* path) {
    return path && ((path[0] && path[1] == ':') ||
                    (path[0] == '\\' && path[1] == '\\'));
}

static BOOL CombinePath(char* output, DWORD capacity, const char* directory,
                        const char* relative) {
    if (!output || !capacity || !directory || !relative)
        return FALSE;
    int needed = lstrlenA(directory) + 1 + lstrlenA(relative) + 1;
    if (needed > (int)capacity)
        return FALSE;
    lstrcpyA(output, directory);
    int length = lstrlenA(output);
    if (length && output[length - 1] != '\\' && output[length - 1] != '/')
        lstrcatA(output, "\\");
    lstrcatA(output, relative);
    return TRUE;
}

static void Log(const char* text) {
    if (!text)
        return;
    OutputDebugStringA("[hard-restart-demo] ");
    OutputDebugStringA(text);
    OutputDebugStringA("\n");
    if (!g_logPath[0])
        return;
    HANDLE file = CreateFileA(g_logPath, FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return;
    SYSTEMTIME now = {};
    GetLocalTime(&now);
    char prefix[64] = {};
    wsprintfA(prefix, "%04u-%02u-%02u %02u:%02u:%02u.%03u ",
              now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
              now.wSecond, now.wMilliseconds);
    DWORD written = 0;
    WriteFile(file, prefix, lstrlenA(prefix), &written, NULL);
    WriteFile(file, text, lstrlenA(text), &written, NULL);
    WriteFile(file, "\r\n", 2, &written, NULL);
    CloseHandle(file);
}

static void LogError(const char* operation, DWORD error) {
    char line[256] = {};
    wsprintfA(line, "%s failed; error=%lu", operation, error);
    Log(line);
}

static void FormatHash(const BYTE hash[32], char output[65]) {
    static const char digits[] = "0123456789ABCDEF";
    for (DWORD i = 0; i < 32; ++i) {
        output[i * 2] = digits[hash[i] >> 4];
        output[i * 2 + 1] = digits[hash[i] & 15];
    }
    output[64] = 0;
}

static BOOL HashFileHandle(HANDLE file, BYTE output[32], DWORD* error) {
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    BYTE buffer[64 * 1024];
    DWORD objectLength = 0;
    DWORD hashLength = 0;
    DWORD resultLength = 0;
    BOOL success = FALSE;
    LARGE_INTEGER zero = {};

    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0)
        goto cleanup;
    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&objectLength),
                               sizeof(objectLength), &resultLength, 0);
    if (status < 0)
        goto cleanup;
    status = BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
                               reinterpret_cast<PUCHAR>(&hashLength),
                               sizeof(hashLength), &resultLength, 0);
    if (status < 0 || hashLength != 32)
        goto cleanup;
    object = static_cast<PUCHAR>(HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, objectLength));
    if (!object)
        goto cleanup;
    status = BCryptCreateHash(algorithm, &hash, object, objectLength,
                              NULL, 0, 0);
    if (status < 0)
        goto cleanup;

    if (!SetFilePointerEx(file, zero, NULL, FILE_BEGIN))
        goto cleanup;
    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(file, buffer, sizeof(buffer), &bytesRead, NULL))
            goto cleanup;
        if (!bytesRead)
            break;
        status = BCryptHashData(hash, buffer, bytesRead, 0);
        if (status < 0)
            goto cleanup;
    }
    status = BCryptFinishHash(hash, output, 32, 0);
    if (status < 0)
        goto cleanup;
    SetFilePointerEx(file, zero, NULL, FILE_BEGIN);
    success = TRUE;

cleanup:
    if (!success && error)
        *error = GetLastError() ? GetLastError() : ERROR_INVALID_DATA;
    if (hash)
        BCryptDestroyHash(hash);
    if (object)
        HeapFree(GetProcessHeap(), 0, object);
    if (algorithm)
        BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

static HANDLE OpenVerifiedImage(const char* path, DWORD* error) {
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                              NULL);
    if (file == INVALID_HANDLE_VALUE) {
        if (error)
            *error = GetLastError();
        return INVALID_HANDLE_VALUE;
    }
    BYTE hash[32] = {};
    if (!HashFileHandle(file, hash, error)) {
        CloseHandle(file);
        return INVALID_HANDLE_VALUE;
    }
    char hashText[65] = {};
    FormatHash(hash, hashText);
    char line[512] = {};
    wsprintfA(line, "restart image SHA-256=%s path=%s", hashText, path);
    Log(line);
    if (!BytesEqual(hash, kExpectedWinMugenSha256, sizeof(hash))) {
        if (error)
            *error = ERROR_CRC;
        Log("restart image hash mismatch");
        CloseHandle(file);
        return INVALID_HANDLE_VALUE;
    }
    return file;
}

static HMODULE FindRemoteModule(DWORD processId, const char* moduleName) {
    for (int attempt = 0; attempt < 20; ++attempt) {
        HANDLE snapshot = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
        if (snapshot != INVALID_HANDLE_VALUE) {
            MODULEENTRY32 entry = {};
            entry.dwSize = sizeof(entry);
            if (Module32First(snapshot, &entry)) {
                do {
                    if (lstrcmpiA(entry.szModule, moduleName) == 0) {
                        HMODULE result = entry.hModule;
                        CloseHandle(snapshot);
                        return result;
                    }
                } while (Module32Next(snapshot, &entry));
            }
            CloseHandle(snapshot);
        }
        Sleep(1);
    }
    return NULL;
}

static PVOID RemoteNtdllExport(HANDLE process, DWORD processId,
                               const char* name) {
    HMODULE localNtdll = GetModuleHandleA("ntdll.dll");
    HMODULE remoteNtdll = FindRemoteModule(processId, "ntdll.dll");
    FARPROC localExport = localNtdll
        ? GetProcAddress(localNtdll, name) : NULL;
    if (!localNtdll || !localExport)
        return NULL;
    if (!remoteNtdll) {
        MEMORY_BASIC_INFORMATION information = {};
        if (VirtualQueryEx(process, localExport, &information,
                           sizeof(information)) != sizeof(information) ||
            information.State != MEM_COMMIT ||
            (information.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return NULL;
        // 32-bit KnownDLL mappings share their boot-randomized address.
        return reinterpret_cast<PVOID>(localExport);
    }
    DWORD rva = (DWORD)(DWORD_PTR)localExport -
                (DWORD)(DWORD_PTR)localNtdll;
    return reinterpret_cast<PVOID>(
        (DWORD)(DWORD_PTR)remoteNtdll + rva);
}

static void PutDword(BYTE* output, DWORD* position, DWORD value) {
    CopyBytes(output + *position, &value, sizeof(value));
    *position += sizeof(value);
}

static void CloseRemoteHandle(HANDLE process, HANDLE remoteHandle) {
    if (!process || !remoteHandle)
        return;
    HANDLE localCopy = NULL;
    if (DuplicateHandle(process, remoteHandle, GetCurrentProcess(),
                        &localCopy, 0, FALSE,
                        DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS))
        CloseHandle(localCopy);
}

#if 0
static BOOL InstallDelayedChildStart(HANDLE process, HANDLE thread,
                                     DWORD processId, DWORD delayMs,
                                     const RECT* windowRect,
                                     RemoteStartState* installed,
                                     DWORD* error) {
    PVOID ntWait = RemoteNtdllExport(
        process, processId, "NtWaitForSingleObject");
    PVOID ntDelay = RemoteNtdllExport(
        process, processId, "NtDelayExecution");
    PVOID ntClose = RemoteNtdllExport(
        process, processId, "NtClose");
    PVOID ntTerminate = RemoteNtdllExport(
        process, processId, "NtTerminateProcess");
    PVOID ntCreateThread = RemoteNtdllExport(
        process, processId, "NtCreateThreadEx");
    HMODULE user32 = GetModuleHandleA("user32.dll");
    PVOID setWindowPos = user32
        ? reinterpret_cast<PVOID>(GetProcAddress(user32, "SetWindowPos"))
        : NULL;
    if (!ntWait || !ntDelay || !ntClose || !ntTerminate ||
        (windowRect && (!ntCreateThread || !setWindowPos))) {
        if (error)
            *error = ERROR_PROC_NOT_FOUND;
        return FALSE;
    }

    HANDLE childParentHandle = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), process,
                         &childParentHandle,
                         SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0)) {
        if (error)
            *error = GetLastError();
        return FALSE;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(thread, &context)) {
        if (error)
            *error = GetLastError();
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    const DWORD codeSize = 384;
    const DWORD workerOffset = 192;
    const DWORD dataSize = 64;
    const DWORD postExitIntervalOffset = 0;
    const DWORD pollIntervalOffset = 8;
    const DWORD threadHandleOffset = 16;
    const DWORD windowRectOffset = 24;
    PVOID remoteCode = VirtualAllocEx(
        process, NULL, codeSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    PVOID remoteData = VirtualAllocEx(
        process, NULL, dataSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteCode || !remoteData) {
        if (error)
            *error = GetLastError();
        if (remoteCode)
            VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        if (remoteData)
            VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    BYTE payload[codeSize] = {};
    BYTE data[dataSize] = {};
    DWORD p = 0;
    payload[p++] = 0x9C;                         // pushfd
    payload[p++] = 0x60;                         // pushad
    payload[p++] = 0x6A; payload[p++] = 0x00;   // exit status = 0
    payload[p++] = 0x68; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)childParentHandle);
    payload[p++] = 0xB8; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)ntTerminate);
    payload[p++] = 0xFF; payload[p++] = 0xD0;   // hard-close old PID
    payload[p++] = 0x6A; payload[p++] = 0x00;   // timeout = NULL
    payload[p++] = 0x6A; payload[p++] = 0x00;   // alertable = FALSE
    payload[p++] = 0x68; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)childParentHandle);
    payload[p++] = 0xB8; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)ntWait);
    payload[p++] = 0xFF; payload[p++] = 0xD0;   // call eax
    payload[p++] = 0x68; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)remoteData +
                                      postExitIntervalOffset);
    payload[p++] = 0x6A; payload[p++] = 0x00;   // alertable = FALSE
    payload[p++] = 0xB8; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)ntDelay);
    payload[p++] = 0xFF; payload[p++] = 0xD0;   // call eax
    payload[p++] = 0x68; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)childParentHandle);
    payload[p++] = 0xB8; PutDword(payload, &p,
                                  (DWORD)(DWORD_PTR)ntClose);
    payload[p++] = 0xFF; payload[p++] = 0xD0;   // call eax

    if (windowRect) {
        // NtCreateThreadEx(&thread, all, NULL, self, worker, NULL, 0, ...)
        for (int i = 0; i < 6; ++i) {
            payload[p++] = 0x6A;
            payload[p++] = 0x00;
        }
        payload[p++] = 0x68; PutDword(
            payload, &p, (DWORD)(DWORD_PTR)remoteCode + workerOffset);
        payload[p++] = 0x6A; payload[p++] = 0xFF;  // current process
        payload[p++] = 0x6A; payload[p++] = 0x00;  // object attributes
        payload[p++] = 0x68; PutDword(payload, &p, 0x001FFFFF);
        payload[p++] = 0x68; PutDword(
            payload, &p,
            (DWORD)(DWORD_PTR)remoteData + threadHandleOffset);
        payload[p++] = 0xB8; PutDword(payload, &p,
                                      (DWORD)(DWORD_PTR)ntCreateThread);
        payload[p++] = 0xFF; payload[p++] = 0xD0;
        payload[p++] = 0xA1; PutDword(
            payload, &p,
            (DWORD)(DWORD_PTR)remoteData + threadHandleOffset);
        payload[p++] = 0x85; payload[p++] = 0xC0;
        DWORD skipThreadClose = p;
        payload[p++] = 0x74; payload[p++] = 0x00;
        payload[p++] = 0x50;
        payload[p++] = 0xB8; PutDword(payload, &p,
                                      (DWORD)(DWORD_PTR)ntClose);
        payload[p++] = 0xFF; payload[p++] = 0xD0;
        payload[skipThreadClose + 1] =
            static_cast<BYTE>(p - (skipThreadClose + 2));
    }

    payload[p++] = 0x61;                         // popad
    payload[p++] = 0x9D;                         // popfd
    payload[p++] = 0x68; PutDword(payload, &p, context.Eip);
    payload[p++] = 0xC3;                         // return to original EIP

    if (p >= workerOffset) {
        if (error)
            *error = ERROR_INSUFFICIENT_BUFFER;
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    if (windowRect) {
        p = workerOffset;
        payload[p++] = 0x55;                         // push ebp
        payload[p++] = 0x8B; payload[p++] = 0xEC;   // mov ebp, esp
        payload[p++] = 0x53;                         // push ebx
        payload[p++] = 0x56;                         // push esi
        payload[p++] = 0x57;                         // push edi
        payload[p++] = 0xBF; PutDword(payload, &p, 200);
        DWORD pollLoop = p;
        payload[p++] = 0x68; PutDword(
            payload, &p,
            (DWORD)(DWORD_PTR)remoteData + pollIntervalOffset);
        payload[p++] = 0x6A; payload[p++] = 0x00;
        payload[p++] = 0xB8; PutDword(payload, &p,
                                      (DWORD)(DWORD_PTR)ntDelay);
        payload[p++] = 0xFF; payload[p++] = 0xD0;
        payload[p++] = 0xA1; PutDword(payload, &p, kWinGetWindowIat);
        payload[p++] = 0x83; payload[p++] = 0xF8; payload[p++] = 0xFF;
        DWORD unresolvedJump = p;
        payload[p++] = 0x74; payload[p++] = 0x00;
        payload[p++] = 0x85; payload[p++] = 0xC0;
        DWORD emptyIatJump = p;
        payload[p++] = 0x74; payload[p++] = 0x00;
        payload[p++] = 0xFF; payload[p++] = 0xD0;
        payload[p++] = 0x85; payload[p++] = 0xC0;
        DWORD noWindowJump = p;
        payload[p++] = 0x74; payload[p++] = 0x00;
        payload[p++] = 0x8B; payload[p++] = 0xF0;   // mov esi, eax
        payload[p++] = 0x6A; payload[p++] = 0x14;   // no z-order/activate
        for (int i = 3; i >= 0; --i) {
            payload[p++] = 0xFF; payload[p++] = 0x35;
            PutDword(payload, &p,
                     (DWORD)(DWORD_PTR)remoteData + windowRectOffset + i * 4);
        }
        payload[p++] = 0x6A; payload[p++] = 0x00;
        payload[p++] = 0x56;
        payload[p++] = 0xB8; PutDword(payload, &p,
                                      (DWORD)(DWORD_PTR)setWindowPos);
        payload[p++] = 0xFF; payload[p++] = 0xD0;
        payload[p++] = 0x85; payload[p++] = 0xC0;
        DWORD positionedJump = p;
        payload[p++] = 0x75; payload[p++] = 0x00;
        DWORD nextPoll = p;
        payload[p++] = 0x4F;                         // dec edi
        payload[p++] = 0x0F; payload[p++] = 0x85;
        DWORD loopDisplacement = p;
        PutDword(payload, &p, 0);
        DWORD workerDone = p;
        payload[p++] = 0x5F;
        payload[p++] = 0x5E;
        payload[p++] = 0x5B;
        payload[p++] = 0x8B; payload[p++] = 0xE5;
        payload[p++] = 0x5D;
        payload[p++] = 0x33; payload[p++] = 0xC0;
        payload[p++] = 0xC2; payload[p++] = 0x04; payload[p++] = 0x00;

        payload[unresolvedJump + 1] = static_cast<BYTE>(
            nextPoll - (unresolvedJump + 2));
        payload[emptyIatJump + 1] = static_cast<BYTE>(
            nextPoll - (emptyIatJump + 2));
        payload[noWindowJump + 1] = static_cast<BYTE>(
            nextPoll - (noWindowJump + 2));
        payload[positionedJump + 1] = static_cast<BYTE>(
            workerDone - (positionedJump + 2));
        LONG loopDelta = static_cast<LONG>(pollLoop) -
                         static_cast<LONG>(loopDisplacement + 4);
        CopyBytes(payload + loopDisplacement, &loopDelta, sizeof(loopDelta));
    }

    LARGE_INTEGER postExitInterval = {};
    postExitInterval.QuadPart =
        -static_cast<LONGLONG>(delayMs) * 10000LL;
    CopyBytes(data + postExitIntervalOffset, &postExitInterval,
              sizeof(postExitInterval));
    LARGE_INTEGER pollInterval = {};
    pollInterval.QuadPart = -500000LL;
    CopyBytes(data + pollIntervalOffset, &pollInterval,
              sizeof(pollInterval));
    if (windowRect) {
        LONG position[4] = {
            windowRect->left,
            windowRect->top,
            windowRect->right - windowRect->left,
            windowRect->bottom - windowRect->top
        };
        CopyBytes(data + windowRectOffset, position, sizeof(position));
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remoteData, data, sizeof(data),
                            &written) || written != sizeof(data) ||
        !WriteProcessMemory(process, remoteCode, payload, sizeof(payload),
                            &written) || written != sizeof(payload)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }
    DWORD oldProtection = 0;
    if (!VirtualProtectEx(process, remoteCode, sizeof(payload),
                          PAGE_EXECUTE_READ, &oldProtection)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }
    FlushInstructionCache(process, remoteCode, sizeof(payload));
    context.Eip = (DWORD)(DWORD_PTR)remoteCode;
    if (!SetThreadContext(thread, &context)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    char line[256] = {};
    wsprintfA(line,
              "child hard-close stub installed pid=%lu code=%08lX "
              "data=%08lX "
              "post_exit_delay_ms=%lu",
              processId, (DWORD)(DWORD_PTR)remoteCode,
              (DWORD)(DWORD_PTR)remoteData, delayMs);
    Log(line);
    if (installed) {
        installed->code = remoteCode;
        installed->data = remoteData;
    }
    if (error)
        *error = ERROR_SUCCESS;
    return TRUE;
}

static BOOL UpdateStandbyWindowRect(const RECT& rectangle) {
    if (!g_standby.hProcess || !g_remoteStart.data)
        return FALSE;
    LONG position[4] = {
        rectangle.left,
        rectangle.top,
        rectangle.right - rectangle.left,
        rectangle.bottom - rectangle.top
    };
    SIZE_T written = 0;
    return WriteProcessMemory(
        g_standby.hProcess,
        static_cast<BYTE*>(g_remoteStart.data) + 24,
        position, sizeof(position), &written) &&
        written == sizeof(position);
}
#endif

static void EmitProtectCall(BYTE* code, DWORD* position, PVOID ntProtect,
                            DWORD dataAddress, DWORD newProtection) {
    code[(*position)++] = 0x68;
    PutDword(code, position, dataAddress + 16);  // old protection output
    if (newProtection == PAGE_EXECUTE_READWRITE) {
        code[(*position)++] = 0x6A;
        code[(*position)++] = PAGE_EXECUTE_READWRITE;
    } else {
        code[(*position)++] = 0xA1;
        PutDword(code, position, dataAddress + 16);
        code[(*position)++] = 0x50;
    }
    code[(*position)++] = 0x68;
    PutDword(code, position, dataAddress + 12);  // region size pointer
    code[(*position)++] = 0x68;
    PutDword(code, position, dataAddress + 8);   // base address pointer
    code[(*position)++] = 0x6A;
    code[(*position)++] = 0xFF;                  // current process
    code[(*position)++] = 0xB8;
    PutDword(code, position, (DWORD)(DWORD_PTR)ntProtect);
    code[(*position)++] = 0xFF;
    code[(*position)++] = 0xD0;
}

static void EmitFlushHook(BYTE* code, DWORD* position, PVOID ntFlush) {
    code[(*position)++] = 0x6A;
    code[(*position)++] = 0x05;
    code[(*position)++] = 0x68;
    PutDword(code, position, kVideoModeReturn);
    code[(*position)++] = 0x6A;
    code[(*position)++] = 0xFF;
    code[(*position)++] = 0xB8;
    PutDword(code, position, (DWORD)(DWORD_PTR)ntFlush);
    code[(*position)++] = 0xFF;
    code[(*position)++] = 0xD0;
}

static BOOL InstallMinimalChildStart(HANDLE process, HANDLE thread,
                                     DWORD processId, DWORD delayMs,
                                     const RECT* windowRect,
                                     RemoteStartState* installed,
                                     DWORD* error) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PVOID ntWait = ntdll
        ? reinterpret_cast<PVOID>(
              GetProcAddress(ntdll, "NtWaitForSingleObject")) : NULL;
    PVOID ntDelay = ntdll
        ? reinterpret_cast<PVOID>(
              GetProcAddress(ntdll, "NtDelayExecution")) : NULL;
    PVOID ntClose = ntdll
        ? reinterpret_cast<PVOID>(GetProcAddress(ntdll, "NtClose")) : NULL;
    PVOID ntTerminate = ntdll
        ? reinterpret_cast<PVOID>(
              GetProcAddress(ntdll, "NtTerminateProcess")) : NULL;
    PVOID ntProtect = ntdll
        ? reinterpret_cast<PVOID>(
              GetProcAddress(ntdll, "NtProtectVirtualMemory")) : NULL;
    PVOID ntFlush = ntdll
        ? reinterpret_cast<PVOID>(
              GetProcAddress(ntdll, "NtFlushInstructionCache")) : NULL;
    HMODULE user32 = GetModuleHandleA("user32.dll");
    PVOID setWindowPos = user32
        ? reinterpret_cast<PVOID>(GetProcAddress(user32, "SetWindowPos"))
        : NULL;
    if (!ntWait || !ntDelay || !ntClose || !ntTerminate ||
        (windowRect && (!ntProtect || !ntFlush || !setWindowPos))) {
        if (error)
            *error = ERROR_PROC_NOT_FOUND;
        return FALSE;
    }

    HANDLE childParentHandle = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), process,
                         &childParentHandle,
                         SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0)) {
        if (error)
            *error = GetLastError();
        return FALSE;
    }

    CONTEXT context = {};
    context.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(thread, &context)) {
        if (error)
            *error = GetLastError();
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    const BYTE expectedHook[5] = {0x83, 0xC4, 0x24, 0x85, 0xC0};
    BYTE actualHook[5] = {};
    SIZE_T transferred = 0;
    if (windowRect &&
        (!ReadProcessMemory(process,
                            reinterpret_cast<PVOID>(kVideoModeReturn),
                            actualHook, sizeof(actualHook), &transferred) ||
         transferred != sizeof(actualHook) ||
         !BytesEqual(actualHook, expectedHook, sizeof(expectedHook)))) {
        if (error)
            *error = ERROR_BAD_EXE_FORMAT;
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    const DWORD codeSize = 512;
    const DWORD hookOffset = 256;
    const DWORD dataSize = 48;
    PVOID remoteCode = VirtualAllocEx(
        process, NULL, codeSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    PVOID remoteData = VirtualAllocEx(
        process, NULL, dataSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteCode || !remoteData) {
        if (error)
            *error = GetLastError();
        if (remoteCode)
            VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        if (remoteData)
            VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    BYTE code[codeSize] = {};
    BYTE data[dataSize] = {};
    DWORD remoteCodeAddress = (DWORD)(DWORD_PTR)remoteCode;
    DWORD remoteDataAddress = (DWORD)(DWORD_PTR)remoteData;
    DWORD p = 0;
    code[p++] = 0x9C;
    code[p++] = 0x60;
    code[p++] = 0x6A; code[p++] = 0x00;
    code[p++] = 0x68; PutDword(
        code, &p, (DWORD)(DWORD_PTR)childParentHandle);
    code[p++] = 0xB8; PutDword(
        code, &p, (DWORD)(DWORD_PTR)ntTerminate);
    code[p++] = 0xFF; code[p++] = 0xD0;
    code[p++] = 0x6A; code[p++] = 0x00;
    code[p++] = 0x6A; code[p++] = 0x00;
    code[p++] = 0x68; PutDword(
        code, &p, (DWORD)(DWORD_PTR)childParentHandle);
    code[p++] = 0xB8; PutDword(code, &p, (DWORD)(DWORD_PTR)ntWait);
    code[p++] = 0xFF; code[p++] = 0xD0;
    code[p++] = 0x68; PutDword(code, &p, remoteDataAddress);
    code[p++] = 0x6A; code[p++] = 0x00;
    code[p++] = 0xB8; PutDword(code, &p, (DWORD)(DWORD_PTR)ntDelay);
    code[p++] = 0xFF; code[p++] = 0xD0;
    code[p++] = 0x68; PutDword(
        code, &p, (DWORD)(DWORD_PTR)childParentHandle);
    code[p++] = 0xB8; PutDword(code, &p, (DWORD)(DWORD_PTR)ntClose);
    code[p++] = 0xFF; code[p++] = 0xD0;

    if (windowRect) {
        EmitProtectCall(code, &p, ntProtect, remoteDataAddress,
                        PAGE_EXECUTE_READWRITE);
        code[p++] = 0xC6; code[p++] = 0x05;
        PutDword(code, &p, kVideoModeReturn);
        code[p++] = 0xE9;
        code[p++] = 0xC7; code[p++] = 0x05;
        PutDword(code, &p, kVideoModeReturn + 1);
        DWORD hookDelta = remoteCodeAddress + hookOffset -
                          (kVideoModeReturn + 5);
        PutDword(code, &p, hookDelta);
        EmitFlushHook(code, &p, ntFlush);
        EmitProtectCall(code, &p, ntProtect, remoteDataAddress, 0);
    }

    code[p++] = 0x61;
    code[p++] = 0x9D;
    code[p++] = 0x68; PutDword(code, &p, context.Eip);
    code[p++] = 0xC3;
    if (p >= hookOffset) {
        if (error)
            *error = ERROR_INSUFFICIENT_BUFFER;
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    if (windowRect) {
        p = hookOffset;
        code[p++] = 0x83; code[p++] = 0xC4; code[p++] = 0x24;
        code[p++] = 0x85; code[p++] = 0xC0;
        code[p++] = 0x9C;
        code[p++] = 0x60;
        EmitProtectCall(code, &p, ntProtect, remoteDataAddress,
                        PAGE_EXECUTE_READWRITE);
        code[p++] = 0xC7; code[p++] = 0x05;
        PutDword(code, &p, kVideoModeReturn);
        PutDword(code, &p, 0x8524C483);
        code[p++] = 0xC6; code[p++] = 0x05;
        PutDword(code, &p, kVideoModeReturn + 4);
        code[p++] = 0xC0;
        EmitFlushHook(code, &p, ntFlush);
        EmitProtectCall(code, &p, ntProtect, remoteDataAddress, 0);
        code[p++] = 0xA1; PutDword(code, &p, kWinGetWindowIat);
        code[p++] = 0xFF; code[p++] = 0xD0;
        code[p++] = 0x85; code[p++] = 0xC0;
        DWORD noWindowJump = p;
        code[p++] = 0x74; code[p++] = 0x00;
        code[p++] = 0x8B; code[p++] = 0xF0;
        code[p++] = 0x6A; code[p++] = 0x40;
        for (int i = 3; i >= 0; --i) {
            code[p++] = 0xFF; code[p++] = 0x35;
            PutDword(code, &p,
                     remoteDataAddress + kRemoteWindowRectOffset + i * 4);
        }
        code[p++] = 0x6A; code[p++] = 0xFF;
        code[p++] = 0x56;
        code[p++] = 0xB8; PutDword(
            code, &p, (DWORD)(DWORD_PTR)setWindowPos);
        code[p++] = 0xFF; code[p++] = 0xD0;
        code[noWindowJump + 1] =
            static_cast<BYTE>(p - (noWindowJump + 2));
        code[p++] = 0x61;
        code[p++] = 0x9D;
        code[p++] = 0xE9;
        DWORD continueDelta = kVideoModeContinue -
                              (remoteCodeAddress + p + 4);
        PutDword(code, &p, continueDelta);
        if (p > codeSize) {
            if (error)
                *error = ERROR_INSUFFICIENT_BUFFER;
            VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
            VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
            CloseRemoteHandle(process, childParentHandle);
            return FALSE;
        }
    }

    LARGE_INTEGER interval = {};
    interval.QuadPart = -static_cast<LONGLONG>(delayMs) * 10000LL;
    CopyBytes(data, &interval, sizeof(interval));
    DWORD hookBase = kVideoModeReturn & ~0xFFFu;
    DWORD hookSize = 0x1000;
    CopyBytes(data + 8, &hookBase, sizeof(hookBase));
    CopyBytes(data + 12, &hookSize, sizeof(hookSize));
    if (windowRect) {
        LONG position[4] = {
            windowRect->left,
            windowRect->top,
            windowRect->right - windowRect->left,
            windowRect->bottom - windowRect->top
        };
        CopyBytes(data + kRemoteWindowRectOffset,
                  position, sizeof(position));
    }

    transferred = 0;
    if (!WriteProcessMemory(process, remoteData, data, sizeof(data),
                            &transferred) || transferred != sizeof(data) ||
        !WriteProcessMemory(process, remoteCode, code, sizeof(code),
                            &transferred) || transferred != sizeof(code)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }
    DWORD oldProtection = 0;
    if (!VirtualProtectEx(process, remoteCode, sizeof(code),
                          PAGE_EXECUTE_READ, &oldProtection)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }
    FlushInstructionCache(process, remoteCode, sizeof(code));
    context.Eip = remoteCodeAddress;
    if (!SetThreadContext(thread, &context)) {
        if (error)
            *error = GetLastError();
        VirtualFreeEx(process, remoteCode, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteData, 0, MEM_RELEASE);
        CloseRemoteHandle(process, childParentHandle);
        return FALSE;
    }

    if (installed) {
        installed->code = remoteCode;
        installed->data = remoteData;
    }
    char line[256] = {};
    wsprintfA(line,
              "triggered terminate/wait stub installed pid=%lu code=%08lX "
              "topmost_window_hook=%d delay_ms=%lu",
              processId, remoteCodeAddress, windowRect != NULL, delayMs);
    Log(line);
    if (error)
        *error = ERROR_SUCCESS;
    return TRUE;
}

static BOOL UpdateStandbyWindowRect(const RECT& rectangle) {
    if (!g_standby.hProcess || !g_remoteStart.data)
        return FALSE;
    LONG position[4] = {
        rectangle.left,
        rectangle.top,
        rectangle.right - rectangle.left,
        rectangle.bottom - rectangle.top
    };
    SIZE_T written = 0;
    return WriteProcessMemory(
        g_standby.hProcess,
        static_cast<BYTE*>(g_remoteStart.data) + kRemoteWindowRectOffset,
        position, sizeof(position), &written) &&
        written == sizeof(position);
}

static void TerminateChild(PROCESS_INFORMATION* processInfo, DWORD code) {
    if (!processInfo)
        return;
    if (processInfo->hProcess) {
        TerminateProcess(processInfo->hProcess, code);
        WaitForSingleObject(processInfo->hProcess, 1000);
    }
    if (processInfo->hThread)
        CloseHandle(processInfo->hThread);
    if (processInfo->hProcess)
        CloseHandle(processInfo->hProcess);
    processInfo->hThread = NULL;
    processInfo->hProcess = NULL;
}

static BOOL ResolveRestartPaths(char currentExe[MAX_PATH],
                                char workingDirectory[MAX_PATH],
                                char childExe[MAX_PATH]) {
    if (!GetModuleFileNameA(NULL, currentExe, MAX_PATH) ||
        !GetDirectoryName(currentExe, workingDirectory, MAX_PATH))
        return FALSE;
    if (!g_cleanExeSetting[0]) {
        lstrcpynA(childExe, currentExe, MAX_PATH);
        return TRUE;
    }
    if (IsAbsolutePath(g_cleanExeSetting)) {
        lstrcpynA(childExe, g_cleanExeSetting, MAX_PATH);
        return TRUE;
    }
    return CombinePath(childExe, MAX_PATH, workingDirectory,
                       g_cleanExeSetting);
}

struct WindowSearch {
    DWORD processId;
    HWND window;
    LONG area;
};

static BOOL CALLBACK FindProcessWindowCallback(HWND window, LPARAM value) {
    WindowSearch* search = reinterpret_cast<WindowSearch*>(value);
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    if (processId != search->processId || !IsWindowVisible(window) ||
        GetWindow(window, GW_OWNER))
        return TRUE;
    char title[64] = {};
    GetWindowTextA(window, title, sizeof(title));
    if (lstrcmpiA(title, "M.U.G.E.N") == 0) {
        search->window = window;
        return FALSE;
    }
    RECT rectangle = {};
    if (GetWindowRect(window, &rectangle)) {
        LONG area = (rectangle.right - rectangle.left) *
                    (rectangle.bottom - rectangle.top);
        if (area > search->area) {
            search->area = area;
            search->window = window;
        }
    }
    return TRUE;
}

static BOOL CaptureCurrentWindowRect(RECT* rectangle) {
    if (!rectangle)
        return FALSE;
    WindowSearch search = {GetCurrentProcessId(), NULL, 0};
    EnumWindows(FindProcessWindowCallback,
                reinterpret_cast<LPARAM>(&search));
    return search.window && GetWindowRect(search.window, rectangle);
}

static void RestoreRestartMarker(BOOL hadMarker, const char* previous) {
    if (hadMarker)
        SetEnvironmentVariableA("SYREN_RESTARTED", previous);
    else
        SetEnvironmentVariableA("SYREN_RESTARTED", NULL);
}

static void FreezeCurrentProcessForChild() {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtSuspendProcessFn suspendNative = ntdll
        ? reinterpret_cast<NtSuspendProcessFn>(
              GetProcAddress(ntdll, "NtSuspendProcess"))
        : NULL;
    Log("child resumed; freezing old process until child terminates it");
    if (suspendNative)
        suspendNative(GetCurrentProcess());
    Sleep(INFINITE);
}

static BOOL PrepareStandbyMugen() {
    LONG previous = InterlockedCompareExchange(
        &g_standbyState, kStandbyPreparing, kStandbyNone);
    if (previous == kStandbyReady)
        return TRUE;
    if (previous != kStandbyNone) {
        if (previous == kStandbyFailed &&
            InterlockedCompareExchange(&g_standbyState,
                                       kStandbyPreparing,
                                       kStandbyFailed) == kStandbyFailed) {
            // Retry after an earlier setup failure.
        } else {
            return FALSE;
        }
    }
    char marker[64] = {};
    DWORD markerLength = GetEnvironmentVariableA(
        "SYREN_RESTARTED", marker, sizeof(marker));
    if (markerLength) {
        Log("restart marker already present; standby preparation skipped");
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return FALSE;
    }

    char currentExe[MAX_PATH] = {};
    char workingDirectory[MAX_PATH] = {};
    char childExe[MAX_PATH] = {};
    if (!ResolveRestartPaths(currentExe, workingDirectory, childExe)) {
        LogError("ResolveRestartPaths", GetLastError());
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return FALSE;
    }

    DWORD setupError = ERROR_SUCCESS;
    HANDLE verifiedImage = OpenVerifiedImage(childExe, &setupError);
    if (verifiedImage == INVALID_HANDLE_VALUE) {
        LogError("OpenVerifiedImage", setupError);
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return FALSE;
    }

    char commandLine[MAX_PATH * 3] = {};
    wsprintfA(commandLine,
              "\"%s\" chars/syren/syren_clean.def "
              "chars/syren/233.def -rounds 1",
              childExe);

    char line[MAX_PATH * 3 + 64] = {};
    wsprintfA(line, "creating suspended restart child: %s", commandLine);
    Log(line);

    BOOL hadMarker = FALSE;
    char previousMarker[64] = {};
    DWORD previousLength = GetEnvironmentVariableA(
        "SYREN_RESTARTED", previousMarker, sizeof(previousMarker));
    if (previousLength && previousLength < sizeof(previousMarker))
        hadMarker = TRUE;
    SetEnvironmentVariableA("SYREN_RESTARTED", "1");

    STARTUPINFOA startup = {};
    PROCESS_INFORMATION processInfo = {};
    startup.cb = sizeof(startup);
    RECT currentWindow = {};
    BOOL hasWindowRect = CaptureCurrentWindowRect(&currentWindow);
    if (hasWindowRect) {
        startup.dwFlags |= STARTF_USEPOSITION | STARTF_USESIZE;
        startup.dwX = currentWindow.left;
        startup.dwY = currentWindow.top;
        startup.dwXSize = currentWindow.right - currentWindow.left;
        startup.dwYSize = currentWindow.bottom - currentWindow.top;
        wsprintfA(line, "captured window rect x=%lu y=%lu w=%lu h=%lu",
                  startup.dwX, startup.dwY,
                  startup.dwXSize, startup.dwYSize);
        Log(line);
    }
    BOOL created = CreateProcessA(
        childExe, commandLine, NULL, NULL, FALSE,
        CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
        NULL, workingDirectory, &startup, &processInfo);
    DWORD createError = created ? ERROR_SUCCESS : GetLastError();
    RestoreRestartMarker(hadMarker, previousMarker);
    CloseHandle(verifiedImage);

    if (!created) {
        LogError("CreateProcessA", createError);
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return FALSE;
    }

    ZeroMemory(&g_remoteStart, sizeof(g_remoteStart));
    if (!InstallMinimalChildStart(
            processInfo.hProcess, processInfo.hThread,
            processInfo.dwProcessId, g_childDelayMs,
            hasWindowRect ? &currentWindow : NULL,
            &g_remoteStart, &setupError)) {
        LogError("InstallMinimalChildStart", setupError);
        TerminateChild(&processInfo,
                       setupError ? setupError : ERROR_INVALID_DATA);
        ZeroMemory(&g_remoteStart, sizeof(g_remoteStart));
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return FALSE;
    }

    g_standby = processInfo;
    InterlockedExchange(&g_standbyState, kStandbyReady);
    wsprintfA(line,
              "restart child ready pid=%lu; primary thread remains suspended",
              processInfo.dwProcessId);
    Log(line);
    return TRUE;
}

static void CommitStandbyRestart() {
    if (InterlockedCompareExchange(&g_standbyState,
                                   kStandbyCommitted,
                                   kStandbyReady) != kStandbyReady) {
        Log("creating suspended child for immediate restart");
        if (!PrepareStandbyMugen() ||
            InterlockedCompareExchange(&g_standbyState,
                                       kStandbyCommitted,
                                       kStandbyReady) != kStandbyReady) {
            Log("standby preparation did not reach ready state");
            return;
        }
    }

    PROCESS_INFORMATION processInfo = g_standby;
    char line[256] = {};
    RECT latestWindow = {};
    if (CaptureCurrentWindowRect(&latestWindow)) {
        BOOL updated = UpdateStandbyWindowRect(latestWindow);
        wsprintfA(line,
                  "restart window rect x=%ld y=%ld w=%ld h=%ld updated=%d",
                  latestWindow.left, latestWindow.top,
                  latestWindow.right - latestWindow.left,
                  latestWindow.bottom - latestWindow.top, updated);
        Log(line);
    }
    wsprintfA(line,
              "resuming child pid=%lu; child will terminate parent pid=%lu",
              processInfo.dwProcessId, GetCurrentProcessId());
    Log(line);
    if (ResumeThread(processInfo.hThread) == (DWORD)-1) {
        DWORD resumeError = GetLastError();
        LogError("ResumeThread", resumeError);
        TerminateChild(&processInfo, resumeError);
        ZeroMemory(&g_standby, sizeof(g_standby));
        ZeroMemory(&g_remoteStart, sizeof(g_remoteStart));
        InterlockedExchange(&g_standbyState, kStandbyFailed);
        return;
    }

    ZeroMemory(&g_standby, sizeof(g_standby));
    ZeroMemory(&g_remoteStart, sizeof(g_remoteStart));
    wsprintfA(line,
              "committed child pid=%lu; freezing parent pid=%lu",
              processInfo.dwProcessId, GetCurrentProcessId());
    Log(line);
    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);
    FreezeCurrentProcessForChild();
}

static void LoadConfig() {
    g_childDelayMs = GetPrivateProfileIntA(
        "demo", "child_delay_ms", 2000, g_iniPath);
    if (g_childDelayMs > 60000)
        g_childDelayMs = 60000;
    GetPrivateProfileStringA("demo", "clean_exe", "",
                             g_cleanExeSetting,
                             sizeof(g_cleanExeSetting), g_iniPath);
    char line[640] = {};
    wsprintfA(line, "config child_delay_ms=%lu clean_exe=%s",
              g_childDelayMs,
              g_cleanExeSetting[0] ? g_cleanExeSetting : "<current exe>");
    Log(line);
}

static void InitializeDemoOnce() {
    if (InterlockedCompareExchange(&g_initialized, TRUE, FALSE))
        return;
    char processLine[96] = {};
    wsprintfA(processLine, "initializing in pid=%lu", GetCurrentProcessId());
    Log(processLine);
    LoadConfig();
    char marker[64] = {};
    DWORD markerLength = GetEnvironmentVariableA(
        "SYREN_RESTARTED", marker, sizeof(marker));
    if (markerLength) {
        Log("loaded in restarted child; restart loop guard is active");
        return;
    }
    Log("hard restart module loaded; committing restart immediately");
    CommitStandbyRestart();
}

static DWORD WINAPI BootstrapThread(void*) {
    Sleep(1);
    Log("LoadLibraryA bootstrap thread started");
    InitializeDemoOnce();
    return 0;
}

static void __cdecl StubVoid() {}
static void __cdecl StubWindow(HWND) {}
static void __cdecl StubInt(int) {}
static void __cdecl StubTwoInts(int, int) {}
static void __cdecl StubPcm(void*, int, int, int) {}
static void __cdecl StubSetInfo(int, int, int, int) {}
static void __cdecl StubEq(int, char[10], int) {}
static int __cdecl StubZero() { return 0; }
static int __cdecl StubFile(char*) { return 0; }
static int __cdecl StubInfoBox(char*, HWND) { return 0; }
static int __cdecl StubPlay(char*) { return -1; }
static int __cdecl StubSaAdd(void*, int) { return 0; }
static int __cdecl StubVsaAdd(void*, int) { return 0; }
static int __cdecl StubVsaMode(int* spectrum, int* wave) {
    if (spectrum)
        *spectrum = 0;
    if (wave)
        *wave = 0;
    return 0;
}
static int __cdecl StubDsp(short*, int samples, int, int, int) {
    return samples;
}
static void __cdecl StubFileInfo(char*, char* title, int* length) {
    if (title)
        *title = 0;
    if (length)
        *length = 0;
}

static void __cdecl DemoInit() {
    InitializeDemoOnce();
}

static void __cdecl DemoQuit() {
    Log("Winamp Quit callback received");
}

static WinampInputModule g_module = {};
static volatile LONG g_moduleReady = FALSE;

extern "C" __declspec(dllexport)
WinampInputModule* winampGetInModule2() {
    if (!InterlockedCompareExchange(&g_moduleReady, TRUE, FALSE)) {
        static char description[] = "WinMUGEN clean restart demo";
        static char extensions[] = "";
        g_module.version = 0x100;
        g_module.description = description;
        g_module.dllInstance = g_self;
        g_module.fileExtensions = extensions;
        g_module.Config = StubWindow;
        g_module.About = StubWindow;
        g_module.Init = DemoInit;
        g_module.Quit = DemoQuit;
        g_module.GetFileInfo = StubFileInfo;
        g_module.InfoBox = StubInfoBox;
        g_module.IsOurFile = StubFile;
        g_module.Play = StubPlay;
        g_module.Pause = StubVoid;
        g_module.UnPause = StubVoid;
        g_module.IsPaused = StubZero;
        g_module.Stop = StubVoid;
        g_module.GetLength = StubZero;
        g_module.GetOutputTime = StubZero;
        g_module.SetOutputTime = StubInt;
        g_module.SetVolume = StubInt;
        g_module.SetPan = StubInt;
        g_module.SAVSAInit = StubTwoInts;
        g_module.SAVSADeInit = StubVoid;
        g_module.SAAddPCMData = StubPcm;
        g_module.SAGetMode = StubZero;
        g_module.SAAdd = StubSaAdd;
        g_module.VSAAddPCMData = StubPcm;
        g_module.VSAGetMode = StubVsaMode;
        g_module.VSAAdd = StubVsaAdd;
        g_module.VSASetInfo = StubTwoInts;
        g_module.DspIsActive = StubZero;
        g_module.DspDoSamples = StubDsp;
        g_module.EqSet = StubEq;
        g_module.SetInfo = StubSetInfo;
    }
    return &g_module;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = module;
        DisableThreadLibraryCalls(module);
        GetModuleFileNameA(module, g_selfPath, MAX_PATH);
        BuildSiblingPath(g_logPath, MAX_PATH, "hard_restart_demo.log");
        BuildSiblingPath(g_iniPath, MAX_PATH, "hard_restart_demo.ini");
        HMODULE pinned = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCSTR>(&DllMain), &pinned);
        HANDLE bootstrap = CreateThread(
            NULL, 0, BootstrapThread, NULL, 0, NULL);
        if (bootstrap)
            CloseHandle(bootstrap);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (InterlockedCompareExchange(&g_standbyState, 0, 0) ==
                kStandbyReady && g_standby.hProcess) {
            TerminateProcess(g_standby.hProcess, ERROR_CANCELLED);
            if (g_standby.hThread)
                CloseHandle(g_standby.hThread);
            CloseHandle(g_standby.hProcess);
            ZeroMemory(&g_standby, sizeof(g_standby));
            ZeroMemory(&g_remoteStart, sizeof(g_remoteStart));
        }
    }
    return TRUE;
}
