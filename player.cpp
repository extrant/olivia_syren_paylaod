/*
 * player.cpp - WinMUGEN/Allegro 4 in-process presentation (32-bit DLL)
 *
 * Put frames next to the DLL:
 *   player_frames\frame000.pcx
 *   player_frames\frame001.pcx
 *   player_frames\frame002.pcx
 *   ...
 *
 * Put player_audio.wav (preferred) or player_audio.mp3 next to the DLL.
 * Frames should be PCX files. player_presentation.ini controls the timeline.
 * Audio is the animation clock. F8 pauses/resumes audio and video together.
 */

#include <windows.h>
#include <mmsystem.h>
#include <stddef.h>

#pragma comment(lib, "winmm.lib")

// The first two fields of Allegro 4's BITMAP are stable and public. The rest
// stays opaque because this demo only needs the current render dimensions.
struct AllegroBitmap {
    int width;
    int height;
};

typedef AllegroBitmap* (__cdecl* LoadBitmapFn)(const char* filename, void* palette);
typedef void    (__cdecl* DestroyBitmapFn)(AllegroBitmap* bitmap);
typedef int     (__cdecl* BitmapColorDepthFn)(AllegroBitmap* bitmap);
typedef AllegroBitmap* (__cdecl* CreateBitmapExFn)(int colorDepth,
                                                    int width, int height);
typedef void    (__cdecl* BlitFn)(AllegroBitmap* src, AllegroBitmap* dst,
                                  int srcX, int srcY, int dstX, int dstY,
                                  int width, int height);
typedef void    (__cdecl* StretchSpriteFn)(AllegroBitmap* dst, AllegroBitmap* src,
                                            int x, int y, int w, int h);
typedef void    (__cdecl* StretchBlitFn)(AllegroBitmap* src, AllegroBitmap* dst,
                                         int srcX, int srcY, int srcW, int srcH,
                                         int dstX, int dstY, int dstW, int dstH);
typedef void    (__cdecl* SetColorConversionFn)(int mode);
typedef int     (__cdecl* ShowVideoBitmapFn)(AllegroBitmap* bitmap);
typedef void    (__cdecl* KeyboardLowlevelCallbackFn)(int scanCode);
typedef void    (__cdecl* JoystickInputCallbackFn)(int control, int pressed);

// WinMUGEN loads music DLLs through Winamp's classic In_Module ABI. MUGEN
// replaces several callbacks after this structure is returned, but the base
// layout and the remaining callbacks still need to be valid.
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
    int  (__cdecl* SAAdd)(void*, int, int);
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

static_assert(sizeof(void*) == 4, "player.dll must be compiled for x86");
static_assert(offsetof(WinampInputModule, Init) == 36,
              "unexpected Winamp In_Module layout");
static_assert(offsetof(WinampInputModule, SetVolume) == 88,
              "unexpected Winamp In_Module layout");

static const int kMaxDiscoverableFrames = 100000;
static const int kFrameCacheSlots = 48;
static const int kPrefetchFrames = 40;
static const int kAllegroKeyCount = 128;
static const int kColorConvTotal = 0x00FFFFFF;
static const int kColorConvKeepTrans = 0x04000000;
static const DWORD kMugenMainStatePointerRva = 0x000B5B4C;
static const DWORD kMugenInputStateRva = 0x000B6AA0;
static const DWORD kMugenKeyboardStateRva = 0x000B6980;
static const DWORD kMugenInputQueueReadRva = 0x000B5948;
static const DWORD kMugenInputQueueWriteRva = 0x000B594C;
static const DWORD kMugenJoystickCallbackRva = 0x000B5FAC;
static const DWORD kKeyboardInputSignatureRva = 0x00029D92;
static const DWORD kJoystickInputSignatureRva = 0x00029F68;
static const DWORD kRosterPointerOffset = 0x00000CD0;
static const DWORD kRosterCountOffset = 0x00000CD4;
static const DWORD kRosterCapacityOffset = 0x00000CDC;
static const DWORD kStagePathOffset = 0x00000414;
static const DWORD kVsScreenTimeOffset = 0x00002640;
static const DWORD kRosterEntrySize = 0x00000E30;
static const DWORD kRosterDefOffset = 0x0000020C;
static const DWORD kRosterFolderOffset = 0x0000040C;
static const DWORD kTeamBlockOffset = 0x000026CC;
static const DWORD kTeamBlockStride = 0x00001A9C;
static const DWORD kSelectExitBranchRva = 0x0001080C;
static const DWORD kSelectCopyBranchRva = 0x0001083D;
static const DWORD kSelectReturnValueRva = 0x00010880;

enum PresentationState {
    PRESENTATION_IDLE = 0,
    PRESENTATION_INTRO,
    PRESENTATION_FIGHT,
    PRESENTATION_KO,
    PRESENTATION_RESULT,
    PRESENTATION_HOLD,
    PRESENTATION_FINISHED
};

enum PresentationEndMode {
    PRESENTATION_END_HOLD = 0,
    PRESENTATION_END_RESTORE,
    PRESENTATION_END_CLOSE
};

struct PresentationConfig {
    int fps;
    int triggerFrame;
    int koFrame;
    int resultFrame;
    int holdFrame;
    BOOL inputLock;
    BOOL opaque;
    BOOL nativeMatch;
    PresentationEndMode endMode;
    char stageDef[MAX_PATH];
    char targetDef[MAX_PATH];
    char targetDisplayName[128];
};

struct FrameCacheEntry {
    int frameIndex;
    AllegroBitmap* bitmap;
    ULONGLONG lastUse;
};

static HMODULE g_self = NULL;
static int g_frameCount = 0;
static int g_screenDepth = 0;
static FrameCacheEntry g_frameCache[kFrameCacheSlots] = {};
static CRITICAL_SECTION g_cacheLock;
static BOOL g_cacheLockInitialized = FALSE;
static ULONGLONG g_cacheClock = 0;
static volatile LONG g_requestedFrame = 0;
static volatile LONG g_prefetchStop = FALSE;
static HANDLE g_prefetchThread = NULL;
static ULONGLONG g_animationStart = 0;
static ULONGLONG g_fallbackPausedAt = 0;
static ULONGLONG g_fallbackPausedTotal = 0;
static volatile LONG g_enabled = TRUE;
static volatile LONG g_playbackReady = FALSE;
static volatile LONG g_playbackRequested = TRUE;
static volatile LONG g_playbackActive = FALSE;
static volatile LONG g_presentationVisible = FALSE;
static volatile LONG g_presentationState = PRESENTATION_IDLE;
static volatile LONG g_fightStarted = FALSE;
static volatile LONG g_endHandled = FALSE;
static volatile LONG g_nativeMatchPhase = 0;
static BOOL g_nativeSelectPatchApplied = FALSE;
static MCIDEVICEID g_audioDevice = 0;
static DWORD g_audioLengthMs = 0;
static DWORD g_pausedAudioMs = 0;
static ULONGLONG g_audioCommandTick = 0;
static volatile LONG g_audioCommand = 0;
static volatile LONG g_audioPositionMs = 0;
static volatile LONG g_audioMode = MCI_MODE_STOP;
static volatile LONG g_audioOwnerReady = FALSE;
static volatile LONG g_audioClockAvailable = FALSE;
static volatile LONG g_audioFinished = FALSE;
static PresentationConfig g_config = {};

enum AudioCommand {
    AUDIO_COMMAND_NONE = 0,
    AUDIO_COMMAND_START,
    AUDIO_COMMAND_PAUSE,
    AUDIO_COMMAND_RESUME,
    AUDIO_COMMAND_STOP
};

static LoadBitmapFn g_loadBitmap = NULL;
static DestroyBitmapFn g_destroyBitmap = NULL;
static BitmapColorDepthFn g_bitmapColorDepth = NULL;
static CreateBitmapExFn g_createBitmapEx = NULL;
static BlitFn g_blit = NULL;
static StretchSpriteFn g_stretchSprite = NULL;
static StretchBlitFn g_stretchBlit = NULL;
static SetColorConversionFn g_setColorConversion = NULL;
static ShowVideoBitmapFn g_originalShowVideoBitmap = NULL;
static void** g_showVideoBitmapIatSlot = NULL;
static WinampInputModule g_winampModule = {};
static LONG g_winampModuleInitialized = FALSE;

static BYTE* g_mugenInputState = NULL;
static BYTE* g_mugenKeyboardState = NULL;
static volatile LONG* g_mugenInputQueueRead = NULL;
static volatile LONG* g_mugenInputQueueWrite = NULL;
static JoystickInputCallbackFn* g_joystickCallbackSlot = NULL;
static JoystickInputCallbackFn g_originalJoystickCallback = NULL;
static volatile BYTE* g_allegroKeyState = NULL;
static KeyboardLowlevelCallbackFn* g_keyboardCallbackSlot = NULL;
static KeyboardLowlevelCallbackFn g_originalKeyboardCallback = NULL;
static volatile LONG g_inputGateEnabled = FALSE;
static BOOL g_mugenInputLayoutValid = FALSE;
static HWND g_mugenWindow = NULL;
static WNDPROC g_originalWindowProc = NULL;

static void __cdecl StubVoid(void) {}
static void __cdecl StubWindow(HWND) {}
static void __cdecl StubInt(int) {}
static void __cdecl StubTwoInts(int, int) {}
static void __cdecl StubPcm(void*, int, int, int) {}
static void __cdecl StubSetInfo(int, int, int, int) {}
static void __cdecl StubEq(int, char[10], int) {}
static int __cdecl StubZero(void) { return 0; }
static int __cdecl StubFile(char*) { return 0; }
static int __cdecl StubInfoBox(char*, HWND) { return 0; }
static int __cdecl StubPlay(char*) { return -1; }
static int __cdecl StubSaAdd(void*, int, int) { return 0; }
static int __cdecl StubVsaAdd(void*, int) { return 0; }
static int __cdecl StubVsaMode(int* spectrumChannels, int* waveChannels) {
    if (spectrumChannels) *spectrumChannels = 0;
    if (waveChannels) *waveChannels = 0;
    return 0;
}
static int __cdecl StubDsp(short*, int sampleCount, int, int, int) {
    return sampleCount;
}
static void __cdecl StubFileInfo(char*, char* title, int* lengthMs) {
    if (title) *title = '\0';
    if (lengthMs) *lengthMs = 0;
}

static void Debug(const char* text) {
    OutputDebugStringA("[player.dll] ");
    OutputDebugStringA(text);
    OutputDebugStringA("\n");
}

static BOOL BuildSiblingPath(char* output, UINT outputSize,
                             const char* fileName) {
    char dllPath[MAX_PATH];
    DWORD length = GetModuleFileNameA(g_self, dllPath, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return FALSE;

    char* dllName = dllPath;
    for (char* p = dllPath; *p; ++p) {
        if (*p == '\\' || *p == '/')
            dllName = p + 1;
    }
    *dllName = '\0';

    if (lstrlenA(dllPath) + lstrlenA(fileName) + 1 >=
        static_cast<int>(outputSize))
        return FALSE;
    lstrcpyA(output, dllPath);
    lstrcatA(output, fileName);
    return TRUE;
}

static BOOL BuildFramePath(char* output, UINT outputSize, int index,
                           const char* extension) {
    char relativePath[64];
    int written = wsprintfA(relativePath, "player_frames\\frame%03d.%s",
                            index, extension);
    if (written <= 0 || written >= static_cast<int>(sizeof(relativePath)))
        return FALSE;
    return BuildSiblingPath(output, outputSize, relativePath);
}

static void AudioLog(const char* text) {
    Debug(text);
    char path[MAX_PATH];
    if (!BuildSiblingPath(path, MAX_PATH, "player_audio.log"))
        return;
    HANDLE file = CreateFileA(path, FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return;
    DWORD written = 0;
    WriteFile(file, text, lstrlenA(text), &written, NULL);
    WriteFile(file, "\r\n", 2, &written, NULL);
    CloseHandle(file);
}

static int ClampInt(int value, int minimum, int maximum) {
    if (value < minimum)
        return minimum;
    if (value > maximum)
        return maximum;
    return value;
}

static BOOL AsciiEqualsIgnoreCase(const char* left, const char* right) {
    if (!left || !right)
        return FALSE;
    while (*left && *right) {
        char a = *left++;
        char b = *right++;
        if (a >= 'A' && a <= 'Z')
            a = static_cast<char>(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z')
            b = static_cast<char>(b + ('a' - 'A'));
        if (a != b)
            return FALSE;
    }
    return *left == *right;
}

static void LoadPresentationConfig(void) {
    char path[MAX_PATH];
    if (!BuildSiblingPath(path, MAX_PATH, "player_presentation.ini"))
        return;

    int lastFrame = g_frameCount > 0 ? g_frameCount - 1 : 0;
    int defaultTrigger = lastFrame < 200 ? lastFrame : 200;
    int defaultKo = (lastFrame * 3) / 4;
    if (defaultKo < defaultTrigger)
        defaultKo = defaultTrigger;
    int defaultResult = (lastFrame * 7) / 8;
    if (defaultResult < defaultKo)
        defaultResult = defaultKo;

    g_config.fps = ClampInt(static_cast<int>(GetPrivateProfileIntA(
        "presentation", "fps", 24, path)), 1, 240);
    g_config.triggerFrame = ClampInt(static_cast<int>(GetPrivateProfileIntA(
        "presentation", "trigger_frame", defaultTrigger, path)),
        0, lastFrame);
    g_config.koFrame = ClampInt(static_cast<int>(GetPrivateProfileIntA(
        "presentation", "ko_frame", defaultKo, path)),
        g_config.triggerFrame, lastFrame);
    g_config.resultFrame = ClampInt(static_cast<int>(GetPrivateProfileIntA(
        "presentation", "result_frame", defaultResult, path)),
        g_config.koFrame, lastFrame);
    g_config.holdFrame = ClampInt(static_cast<int>(GetPrivateProfileIntA(
        "presentation", "hold_frame", lastFrame, path)),
        g_config.resultFrame, lastFrame);
    g_config.inputLock = GetPrivateProfileIntA(
        "presentation", "input_lock", 1, path) != 0;
    // PCX frames use Allegro's magenta mask color. Keep masked rendering as
    // the default so a missing setting does not turn that mask into a fill.
    g_config.opaque = GetPrivateProfileIntA(
        "presentation", "opaque", 0, path) != 0;
    g_config.nativeMatch = GetPrivateProfileIntA(
        "presentation", "native_match", 1, path) != 0;

    char endMode[32] = {};
    GetPrivateProfileStringA("presentation", "end_mode", "hold",
                             endMode, sizeof(endMode), path);
    if (AsciiEqualsIgnoreCase(endMode, "restore"))
        g_config.endMode = PRESENTATION_END_RESTORE;
    else if (AsciiEqualsIgnoreCase(endMode, "close"))
        g_config.endMode = PRESENTATION_END_CLOSE;
    else
        g_config.endMode = PRESENTATION_END_HOLD;

    GetPrivateProfileStringA("target", "def", "chars/TARGET/TARGET.def",
                             g_config.targetDef,
                             sizeof(g_config.targetDef), path);
    GetPrivateProfileStringA("target", "display_name", "TARGET",
                             g_config.targetDisplayName,
                             sizeof(g_config.targetDisplayName), path);
    GetPrivateProfileStringA("target", "stage",
                             "chars/syren/Stage/World of Shadow.def",
                             g_config.stageDef,
                             sizeof(g_config.stageDef), path);

    char message[512];
    wsprintfA(message,
              "config fps=%d trigger=%d ko=%d result=%d hold=%d "
              "lock=%d opaque=%d native=%d end=%d target=%s stage=%s",
              g_config.fps, g_config.triggerFrame, g_config.koFrame,
              g_config.resultFrame, g_config.holdFrame,
              g_config.inputLock, g_config.opaque, g_config.nativeMatch,
              g_config.endMode, g_config.targetDef, g_config.stageDef);
    AudioLog(message);
}

static BOOL MemoryMatches(const BYTE* address, const BYTE* expected,
                          SIZE_T size) {
    if (!address || !expected)
        return FALSE;
    for (SIZE_T i = 0; i < size; ++i) {
        if (address[i] != expected[i])
            return FALSE;
    }
    return TRUE;
}

static BOOL ResolveMugenInputLayout(void) {
    BYTE* module = reinterpret_cast<BYTE*>(GetModuleHandleA(NULL));
    if (!module || reinterpret_cast<DWORD_PTR>(module) != 0x00400000)
        return FALSE;

    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    IMAGE_NT_HEADERS32* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(
        module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        nt->OptionalHeader.SizeOfImage < kMugenInputStateRva + 385)
        return FALSE;

    static const BYTE signature[] = {
        0x0F, 0xBE, 0x87, 0xA0, 0x6A, 0x4B, 0x00
    };
    if (!MemoryMatches(module + kKeyboardInputSignatureRva,
                       signature, sizeof(signature)) ||
        !MemoryMatches(module + kJoystickInputSignatureRva,
                       signature, sizeof(signature)))
        return FALSE;

    g_mugenInputState = module + kMugenInputStateRva;
    g_mugenKeyboardState = module + kMugenKeyboardStateRva;
    g_mugenInputQueueRead = reinterpret_cast<volatile LONG*>(
        module + kMugenInputQueueReadRva);
    g_mugenInputQueueWrite = reinterpret_cast<volatile LONG*>(
        module + kMugenInputQueueWriteRva);
    g_joystickCallbackSlot = reinterpret_cast<JoystickInputCallbackFn*>(
        module + kMugenJoystickCallbackRva);
    return TRUE;
}

static void __cdecl BlockedKeyboardCallback(int) {}
static void __cdecl BlockedJoystickCallback(int, int) {}

static void ClearMugenInputState(void) {
    if (g_allegroKeyState)
        SecureZeroMemory(const_cast<BYTE*>(g_allegroKeyState),
                         kAllegroKeyCount);
    if (!g_mugenInputLayoutValid)
        return;

    SecureZeroMemory(g_mugenInputState, 385);
    SecureZeroMemory(g_mugenKeyboardState, 257);
    InterlockedExchange(g_mugenInputQueueRead, 0);
    InterlockedExchange(g_mugenInputQueueWrite, 0);
}

static BOOL CALLBACK FindMugenWindowCallback(HWND window, LPARAM parameter) {
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    if (processId != GetCurrentProcessId() || GetWindow(window, GW_OWNER) ||
        !IsWindowVisible(window))
        return TRUE;
    *reinterpret_cast<HWND*>(parameter) = window;
    return FALSE;
}

static HWND FindMugenWindow(void) {
    HWND window = NULL;
    EnumWindows(FindMugenWindowCallback,
                reinterpret_cast<LPARAM>(&window));
    return window;
}

static LRESULT CALLBACK PresentationWindowProc(HWND window, UINT message,
                                                WPARAM wParam,
                                                LPARAM lParam) {
    if (InterlockedCompareExchange(&g_inputGateEnabled, FALSE, FALSE)) {
        switch (message) {
            case WM_KEYDOWN:
            case WM_KEYUP:
            case WM_SYSKEYDOWN:
            case WM_SYSKEYUP:
            case WM_CHAR:
            case WM_DEADCHAR:
            case WM_SYSCHAR:
            case WM_SYSDEADCHAR:
                return 0;
        }
    }
    return g_originalWindowProc
        ? CallWindowProcA(g_originalWindowProc, window, message, wParam, lParam)
        : DefWindowProcA(window, message, wParam, lParam);
}

static void InstallWindowInputGate(void) {
    if (g_originalWindowProc)
        return;
    g_mugenWindow = FindMugenWindow();
    if (!g_mugenWindow)
        return;
    LONG_PTR previous = SetWindowLongPtrA(
        g_mugenWindow, GWLP_WNDPROC,
        reinterpret_cast<LONG_PTR>(PresentationWindowProc));
    if (previous) {
        g_originalWindowProc = reinterpret_cast<WNDPROC>(previous);
    } else {
        g_mugenWindow = NULL;
    }
}

static void EnableInputGate(void) {
    if (!g_config.inputLock ||
        InterlockedExchange(&g_inputGateEnabled, TRUE))
        return;

    ClearMugenInputState();
    if (g_keyboardCallbackSlot) {
        KeyboardLowlevelCallbackFn current = *g_keyboardCallbackSlot;
        if (current != BlockedKeyboardCallback)
            g_originalKeyboardCallback = current;
        InterlockedExchangePointer(
            reinterpret_cast<PVOID volatile*>(g_keyboardCallbackSlot),
            reinterpret_cast<PVOID>(BlockedKeyboardCallback));
    }
    if (g_mugenInputLayoutValid && g_joystickCallbackSlot) {
        JoystickInputCallbackFn current = *g_joystickCallbackSlot;
        if (current != BlockedJoystickCallback)
            g_originalJoystickCallback = current;
        InterlockedExchangePointer(
            reinterpret_cast<PVOID volatile*>(g_joystickCallbackSlot),
            reinterpret_cast<PVOID>(BlockedJoystickCallback));
    }
    InstallWindowInputGate();
    AudioLog("MUGEN input gate enabled");
}

static void DisableInputGate(void) {
    if (!InterlockedExchange(&g_inputGateEnabled, FALSE))
        return;

    ClearMugenInputState();
    if (g_keyboardCallbackSlot) {
        InterlockedCompareExchangePointer(
            reinterpret_cast<PVOID volatile*>(g_keyboardCallbackSlot),
            reinterpret_cast<PVOID>(g_originalKeyboardCallback),
            reinterpret_cast<PVOID>(BlockedKeyboardCallback));
    }
    if (g_joystickCallbackSlot) {
        InterlockedCompareExchangePointer(
            reinterpret_cast<PVOID volatile*>(g_joystickCallbackSlot),
            reinterpret_cast<PVOID>(g_originalJoystickCallback),
            reinterpret_cast<PVOID>(BlockedJoystickCallback));
    }
    if (g_mugenWindow && g_originalWindowProc &&
        reinterpret_cast<WNDPROC>(GetWindowLongPtrA(
            g_mugenWindow, GWLP_WNDPROC)) == PresentationWindowProc) {
        SetWindowLongPtrA(g_mugenWindow, GWLP_WNDPROC,
                          reinterpret_cast<LONG_PTR>(g_originalWindowProc));
    }
    g_originalWindowProc = NULL;
    AudioLog("MUGEN input gate disabled");
}

static BOOL IsWritableRange(void* address, SIZE_T size) {
    if (!address || !size)
        return FALSE;
    MEMORY_BASIC_INFORMATION memory = {};
    if (!VirtualQuery(address, &memory, sizeof(memory)) ||
        memory.State != MEM_COMMIT ||
        (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        return FALSE;
    DWORD protection = memory.Protect & 0xFF;
    if (protection != PAGE_READWRITE &&
        protection != PAGE_WRITECOPY &&
        protection != PAGE_EXECUTE_READWRITE &&
        protection != PAGE_EXECUTE_WRITECOPY)
        return FALSE;
    BYTE* end = static_cast<BYTE*>(address) + size;
    BYTE* regionEnd = static_cast<BYTE*>(memory.BaseAddress) +
                      memory.RegionSize;
    return end >= address && end <= regionEnd;
}

static BOOL AsciiPathEquals(const char* left, const char* right) {
    if (!left || !right)
        return FALSE;
    while (*left && *right) {
        char a = *left++;
        char b = *right++;
        if (a == '\\') a = '/';
        if (b == '\\') b = '/';
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b)
            return FALSE;
    }
    return *left == *right;
}

static BOOL SplitCharacterDef(const char* path, char* folder,
                              UINT folderSize, char* def, UINT defSize) {
    if (!path || !*path || !folder || folderSize < 2 ||
        !def || defSize < 2)
        return FALSE;
    const char* file = path;
    for (const char* cursor = path; *cursor; ++cursor) {
        if (*cursor == '/' || *cursor == '\\')
            file = cursor + 1;
    }
    if (file == path || !*file)
        return FALSE;
    SIZE_T folderLength = static_cast<SIZE_T>(file - path);
    if (folderLength >= folderSize || lstrlenA(file) >=
        static_cast<int>(defSize))
        return FALSE;
    CopyMemory(folder, path, folderLength);
    folder[folderLength] = '\0';
    lstrcpynA(def, file, defSize);
    return TRUE;
}

static BOOL PrepareNativeMatch(void) {
    BYTE* module = reinterpret_cast<BYTE*>(GetModuleHandleA(NULL));
    if (!module)
        return FALSE;
    BYTE** mainStateSlot = reinterpret_cast<BYTE**>(
        module + kMugenMainStatePointerRva);
    if (!IsWritableRange(mainStateSlot, sizeof(*mainStateSlot)) ||
        !*mainStateSlot)
        return FALSE;
    BYTE* mainState = *mainStateSlot;
    if (!IsWritableRange(mainState, 47200))
        return FALSE;

    BYTE** rosterSlot = reinterpret_cast<BYTE**>(
        mainState + kRosterPointerOffset);
    DWORD* rosterCountSlot = reinterpret_cast<DWORD*>(
        mainState + kRosterCountOffset);
    DWORD* rosterCapacitySlot = reinterpret_cast<DWORD*>(
        mainState + kRosterCapacityOffset);
    BYTE* roster = *rosterSlot;
    DWORD rosterCount = *rosterCountSlot;
    DWORD rosterCapacity = *rosterCapacitySlot;
    if (!roster || !rosterCount || rosterCount > 4096 ||
        rosterCapacity < rosterCount || rosterCapacity > 4096 ||
        !IsWritableRange(roster,
            static_cast<SIZE_T>(rosterCount) * kRosterEntrySize))
        return FALSE;

    char targetFolder[MAX_PATH] = {};
    char targetDef[MAX_PATH] = {};
    if (!SplitCharacterDef(g_config.targetDef, targetFolder,
                           sizeof(targetFolder), targetDef,
                           sizeof(targetDef)))
        return FALSE;

    DWORD playerOneIndex = 0xFFFFFFFF;
    DWORD targetIndex = 0xFFFFFFFF;
    for (DWORD index = 0; index < rosterCount; ++index) {
        BYTE* entry = roster + index * kRosterEntrySize;
        char* entryDef = reinterpret_cast<char*>(
            entry + kRosterDefOffset);
        char* entryFolder = reinterpret_cast<char*>(
            entry + kRosterFolderOffset);
        if (AsciiPathEquals(entryFolder, targetFolder) &&
            AsciiEqualsIgnoreCase(entryDef, "syren.def")) {
            playerOneIndex = index;
        } else if (AsciiPathEquals(entryFolder, targetFolder) &&
                   AsciiEqualsIgnoreCase(entryDef, targetDef)) {
            targetIndex = index;
        }
    }
    if (playerOneIndex == 0xFFFFFFFF)
        return FALSE;

    if (targetIndex == 0xFFFFFFFF) {
        if (rosterCount >= rosterCapacity ||
            !IsWritableRange(roster,
                static_cast<SIZE_T>(rosterCount + 1) *
                    kRosterEntrySize))
            return FALSE;

        targetIndex = rosterCount;
        BYTE* injectedEntry = roster + targetIndex * kRosterEntrySize;
        SecureZeroMemory(injectedEntry, kRosterEntrySize);
        lstrcpynA(reinterpret_cast<char*>(
                      injectedEntry + kRosterFolderOffset),
                  targetFolder, 512);
        lstrcpynA(reinterpret_cast<char*>(
                      injectedEntry + kRosterDefOffset),
                  targetDef, 512);
        *rosterCountSlot = rosterCount + 1;

        char injectedMessage[160];
        wsprintfA(injectedMessage,
                  "native target injected at roster index %lu",
                  targetIndex);
        AudioLog(injectedMessage);
    }
    if (targetIndex == playerOneIndex)
        return FALSE;

    typedef int (__cdecl* ResolvePaletteFn)(int paletteIndex,
                                             int rosterIndex);
    ResolvePaletteFn resolvePalette = reinterpret_cast<ResolvePaletteFn>(
        module + 0x00012E20);
    int playerOnePalette = resolvePalette(0, playerOneIndex);
    int targetPalette = resolvePalette(0, targetIndex);

    BYTE* playerOneTeam = mainState + kTeamBlockOffset;
    BYTE* targetTeam = playerOneTeam + kTeamBlockStride;
    SecureZeroMemory(playerOneTeam, 104);
    SecureZeroMemory(targetTeam, 104);

    *reinterpret_cast<DWORD*>(playerOneTeam + 4) = 1;
    *reinterpret_cast<DWORD*>(playerOneTeam + 8) = 1;
    *reinterpret_cast<DWORD*>(playerOneTeam + 20) = 1;
    *reinterpret_cast<DWORD*>(playerOneTeam + 24) = 1;
    *reinterpret_cast<DWORD*>(playerOneTeam + 28) = playerOneIndex;
    *reinterpret_cast<DWORD*>(playerOneTeam + 32) = playerOnePalette;
    *reinterpret_cast<DWORD*>(playerOneTeam + 36) = 0;

    *reinterpret_cast<DWORD*>(targetTeam + 4) = 1;
    *reinterpret_cast<DWORD*>(targetTeam + 8) = 1;
    *reinterpret_cast<DWORD*>(targetTeam + 20) = 1;
    *reinterpret_cast<DWORD*>(targetTeam + 24) = 2;
    *reinterpret_cast<DWORD*>(targetTeam + 28) = targetIndex;
    *reinterpret_cast<DWORD*>(targetTeam + 32) = targetPalette;
    *reinterpret_cast<DWORD*>(targetTeam + 36) = 1;

    *reinterpret_cast<DWORD*>(mainState + 9892) = 0;
    *reinterpret_cast<DWORD*>(mainState + 9896) = 0;
    *reinterpret_cast<DWORD*>(mainState + 9900) = 1;
    *reinterpret_cast<DWORD*>(mainState + 9912) = 0;
    *reinterpret_cast<DWORD*>(mainState + 9916) = 0;
    *reinterpret_cast<DWORD*>(mainState + 47188) = 1;
    *reinterpret_cast<DWORD*>(mainState + 47192) = 1;
    *reinterpret_cast<DWORD*>(mainState + kVsScreenTimeOffset) = 1;

    lstrcpynA(reinterpret_cast<char*>(mainState + kStagePathOffset),
              g_config.stageDef, 512);
    char message[512];
    wsprintfA(message,
              "native match prepared: p1=%lu p2=%lu target=%s stage=%s",
              playerOneIndex, targetIndex, g_config.targetDef,
              g_config.stageDef);
    AudioLog(message);
    return TRUE;
}

static BOOL PatchNativeSelectCompletion(BOOL enable) {
    BYTE* module = reinterpret_cast<BYTE*>(GetModuleHandleA(NULL));
    if (!module)
        return FALSE;
    BYTE* exitBranch = module + kSelectExitBranchRva;
    BYTE* copyBranch = module + kSelectCopyBranchRva;
    BYTE* returnValue = module + kSelectReturnValueRva;
    static const BYTE originalExit[] = {0x75, 0x25};
    static const BYTE originalCopy[] = {0x75, 0x4B};
    static const BYTE originalReturn[] = {0x33, 0xC0};
    static const BYTE patchedExit[] = {0xEB, 0x25};
    static const BYTE patchedCopy[] = {0x90, 0x90};
    static const BYTE patchedReturn[] = {0x0C, 0x01};

    const BYTE* expectedExit = enable ? originalExit : patchedExit;
    const BYTE* expectedCopy = enable ? originalCopy : patchedCopy;
    const BYTE* expectedReturn = enable ? originalReturn : patchedReturn;
    if (!MemoryMatches(exitBranch, expectedExit, sizeof(originalExit)) ||
        !MemoryMatches(copyBranch, expectedCopy, sizeof(originalCopy)) ||
        !MemoryMatches(returnValue, expectedReturn,
                       sizeof(originalReturn)))
        return FALSE;

    DWORD oldProtection = 0;
    if (!VirtualProtect(exitBranch, 0x80, PAGE_EXECUTE_READWRITE,
                        &oldProtection))
        return FALSE;
    CopyMemory(exitBranch, enable ? patchedExit : originalExit,
               sizeof(originalExit));
    CopyMemory(copyBranch, enable ? patchedCopy : originalCopy,
               sizeof(originalCopy));
    CopyMemory(returnValue, enable ? patchedReturn : originalReturn,
               sizeof(originalReturn));
    DWORD ignored = 0;
    VirtualProtect(exitBranch, 0x80, oldProtection, &ignored);
    FlushInstructionCache(GetCurrentProcess(), exitBranch, 0x80);
    g_nativeSelectPatchApplied = enable;
    return TRUE;
}

static void BeginNativeMatchTakeover(void) {
    if (!g_config.nativeMatch ||
        InterlockedCompareExchange(&g_nativeMatchPhase, 1, 0) != 0)
        return;
    if (!PrepareNativeMatch()) {
        InterlockedExchange(&g_nativeMatchPhase, -1);
        AudioLog("native match preparation failed");
        return;
    }
    if (!PatchNativeSelectCompletion(TRUE)) {
        InterlockedExchange(&g_nativeMatchPhase, -1);
        AudioLog("native selection completion patch failed");
        return;
    }

    // The native match loads underneath the presentation. Audio, timeline,
    // and transparent frame composition continue until the configured end.
    AudioLog("native match completion committed under presentation");
}

static void DriveNativeMatchTakeover(void) {
    if (InterlockedCompareExchange(&g_nativeMatchPhase, 0, 0) != 1)
        return;
    if (g_nativeSelectPatchApplied &&
        PatchNativeSelectCompletion(FALSE)) {
        InterlockedExchange(&g_nativeMatchPhase, 2);
        AudioLog("native selection branch restored; MUGEN loader owns match");
    }
}

static void AudioLogError(const char* operation, MCIERROR error) {
    char errorText[160] = {};
    char message[256];
    mciGetErrorStringA(error, errorText, sizeof(errorText));
    wsprintfA(message, "%s failed: %lu (%s)",
              operation, error, errorText);
    AudioLog(message);
}

static BOOL GetAudioStatus(DWORD item, DWORD* value) {
    if (!g_audioDevice || !value)
        return FALSE;
    MCI_STATUS_PARMS status = {};
    status.dwItem = item;
    if (mciSendCommandA(g_audioDevice, MCI_STATUS, MCI_STATUS_ITEM,
                        reinterpret_cast<DWORD_PTR>(&status)) != 0)
        return FALSE;
    *value = static_cast<DWORD>(status.dwReturn);
    return TRUE;
}

static void CloseAudio(void) {
    InterlockedExchange(&g_audioClockAvailable, FALSE);
    if (!g_audioDevice)
        return;
    mciSendCommandA(g_audioDevice, MCI_STOP, 0, 0);
    mciSendCommandA(g_audioDevice, MCI_CLOSE, MCI_WAIT, 0);
    g_audioDevice = 0;
    g_audioLengthMs = 0;
    g_pausedAudioMs = 0;
}

static BOOL TryOpenAudio(const char* fileName, const char* deviceType) {
    char path[MAX_PATH];
    if (!BuildSiblingPath(path, MAX_PATH, fileName) ||
        GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES)
        return FALSE;

    MCI_OPEN_PARMSA open = {};
    open.lpstrDeviceType = deviceType;
    open.lpstrElementName = path;
    DWORD flags = MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_WAIT;
    MCIERROR error = mciSendCommandA(
        0, MCI_OPEN, flags, reinterpret_cast<DWORD_PTR>(&open));
    if (error) {
        AudioLogError("MCI_OPEN", error);
        return FALSE;
    }

    g_audioDevice = open.wDeviceID;
    MCI_SET_PARMS set = {};
    set.dwTimeFormat = MCI_FORMAT_MILLISECONDS;
    error = mciSendCommandA(g_audioDevice, MCI_SET,
                            MCI_SET_TIME_FORMAT | MCI_WAIT,
                            reinterpret_cast<DWORD_PTR>(&set));
    if (error ||
        !GetAudioStatus(MCI_STATUS_LENGTH, &g_audioLengthMs) ||
        !g_audioLengthMs) {
        if (error)
            AudioLogError("MCI_SET_TIME_FORMAT", error);
        else
            AudioLog("MCI_STATUS_LENGTH failed or returned zero");
        CloseAudio();
        return FALSE;
    }

    char message[128];
    wsprintfA(message, "opened %s (%lu ms)", fileName, g_audioLengthMs);
    AudioLog(message);
    return TRUE;
}

static BOOL OpenAudio(void) {
    if (TryOpenAudio("player_audio.wav", "waveaudio"))
        return TRUE;
    if (TryOpenAudio("player_audio.mp3", "mpegvideo"))
        return TRUE;
    AudioLog("audio open failed; expected player_audio.wav or player_audio.mp3");
    return FALSE;
}

static BOOL PlayAudioFrom(DWORD positionMs) {
    if (!g_audioDevice || !g_audioLengthMs)
        return FALSE;
    if (positionMs >= g_audioLengthMs)
        positionMs = 0;

    mciSendCommandA(g_audioDevice, MCI_STOP, MCI_WAIT, 0);
    MCI_PLAY_PARMS play = {};
    play.dwFrom = positionMs;
    play.dwTo = g_audioLengthMs;
    MCIERROR error = mciSendCommandA(
        g_audioDevice, MCI_PLAY, MCI_FROM | MCI_TO,
        reinterpret_cast<DWORD_PTR>(&play));
    if (!error) {
        g_pausedAudioMs = positionMs;
        g_audioCommandTick = GetTickCount64();
        char message[96];
        wsprintfA(message, "playing from %lu ms", positionMs);
        AudioLog(message);
    } else {
        AudioLogError("MCI_PLAY", error);
    }
    return error == 0;
}

static void PauseAudio(void) {
    InterlockedExchange(&g_audioCommand, AUDIO_COMMAND_PAUSE);
}

static void ResumeAudio(void) {
    InterlockedExchange(&g_audioCommand, AUDIO_COMMAND_RESUME);
}

static void StopAudioPlayback(void) {
    InterlockedExchange(&g_audioCommand, AUDIO_COMMAND_STOP);
}

static BOOL GetAudioClock(DWORD* positionMs) {
    if (!positionMs ||
        !InterlockedCompareExchange(&g_audioOwnerReady, FALSE, FALSE) ||
        !InterlockedCompareExchange(&g_audioClockAvailable, FALSE, FALSE))
        return FALSE;
    *positionMs = static_cast<DWORD>(
        InterlockedCompareExchange(&g_audioPositionMs, 0, 0));
    return TRUE;
}

static void BeginPlayback(void) {
    if (g_nativeSelectPatchApplied)
        PatchNativeSelectCompletion(FALSE);
    InterlockedExchange(&g_playbackActive, TRUE);
    InterlockedExchange(&g_presentationVisible, TRUE);
    InterlockedExchange(&g_presentationState, PRESENTATION_INTRO);
    InterlockedExchange(&g_fightStarted, FALSE);
    InterlockedExchange(&g_endHandled, FALSE);
    InterlockedExchange(&g_nativeMatchPhase, 0);
    InterlockedExchange(&g_enabled, TRUE);
    InterlockedExchange(&g_requestedFrame, 0);
    InterlockedExchange(&g_audioPositionMs, 0);
    InterlockedExchange(&g_audioMode, MCI_MODE_STOP);
    InterlockedExchange(&g_audioClockAvailable, FALSE);
    InterlockedExchange(&g_audioFinished, FALSE);
    g_animationStart = GetTickCount64();
    g_fallbackPausedAt = 0;
    g_fallbackPausedTotal = 0;
    EnableInputGate();
    InterlockedExchange(&g_audioCommand, AUDIO_COMMAND_START);
    AudioLog("presentation started");
}

__declspec(noreturn) static void AudioOwnerLoop(void) {
    BOOL completionLogged = FALSE;
    InterlockedExchange(&g_audioOwnerReady, TRUE);
    AudioLog("audio owner loop started");

    for (;;) {
        LONG command = InterlockedExchange(
            &g_audioCommand, AUDIO_COMMAND_NONE);

        if (command == AUDIO_COMMAND_START) {
            if (!g_audioDevice)
                OpenAudio();
            InterlockedExchange(&g_audioPositionMs, 0);
            InterlockedExchange(&g_audioMode, MCI_MODE_STOP);
            g_pausedAudioMs = 0;
            completionLogged = FALSE;
            BOOL playing = g_audioDevice && PlayAudioFrom(0);
            InterlockedExchange(&g_audioClockAvailable, playing);
            InterlockedExchange(&g_audioFinished, !playing);
        } else if (command == AUDIO_COMMAND_PAUSE) {
            if (g_audioDevice) {
                GetAudioStatus(MCI_STATUS_POSITION, &g_pausedAudioMs);
                InterlockedExchange(&g_audioPositionMs,
                                    static_cast<LONG>(g_pausedAudioMs));
                MCIERROR error = mciSendCommandA(
                    g_audioDevice, MCI_PAUSE, 0, 0);
                if (error)
                    mciSendCommandA(g_audioDevice, MCI_STOP, MCI_WAIT, 0);
                InterlockedExchange(&g_audioMode, MCI_MODE_PAUSE);
            }
        } else if (command == AUDIO_COMMAND_RESUME) {
            completionLogged = FALSE;
            BOOL playing = g_audioDevice && PlayAudioFrom(g_pausedAudioMs);
            InterlockedExchange(&g_audioClockAvailable, playing);
            if (!playing)
                InterlockedExchange(&g_audioFinished, TRUE);
        } else if (command == AUDIO_COMMAND_STOP) {
            if (g_audioDevice)
                mciSendCommandA(g_audioDevice, MCI_STOP, MCI_WAIT, 0);
            InterlockedExchange(&g_audioMode, MCI_MODE_STOP);
            InterlockedExchange(&g_audioClockAvailable, FALSE);
            InterlockedExchange(&g_audioFinished, TRUE);
        }

        if (g_audioDevice) {
            DWORD position = 0;
            DWORD mode = MCI_MODE_STOP;
            BOOL havePosition = GetAudioStatus(
                MCI_STATUS_POSITION, &position);
            BOOL haveMode = GetAudioStatus(MCI_STATUS_MODE, &mode);
            if (havePosition)
                InterlockedExchange(&g_audioPositionMs,
                                    static_cast<LONG>(position));
            if (haveMode)
                InterlockedExchange(&g_audioMode,
                                    static_cast<LONG>(mode));

            BOOL enabled = InterlockedCompareExchange(
                &g_enabled, FALSE, FALSE) != FALSE;
            BOOL clockAvailable = InterlockedCompareExchange(
                &g_audioClockAvailable, FALSE, FALSE) != FALSE;
            if (clockAvailable && enabled && haveMode &&
                (mode == MCI_MODE_STOP ||
                 (havePosition && position >= g_audioLengthMs)) &&
                GetTickCount64() - g_audioCommandTick >= 250) {
                InterlockedExchange(&g_audioPositionMs,
                                    static_cast<LONG>(g_audioLengthMs));
                InterlockedExchange(&g_audioFinished, TRUE);
                if (!completionLogged) {
                    AudioLog("playback completed");
                    completionLogged = TRUE;
                }
            }
        }

        Sleep(5);
    }
}

static AllegroBitmap* ConvertFrameToScreenDepth(AllegroBitmap* source,
                                                 int screenDepth) {
    if (!source)
        return NULL;
    if (g_bitmapColorDepth(source) == screenDepth)
        return source;
    if (source->width <= 0 || source->height <= 0)
        return source;

    AllegroBitmap* converted = g_createBitmapEx(
        screenDepth, source->width, source->height);
    if (!converted)
        return source;

    // Allegro's regular blit performs the supported cross-depth conversion.
    // stretch_sprite assumes matching formats on old Allegro 4 builds.
    g_blit(source, converted, 0, 0, 0, 0,
           source->width, source->height);
    g_destroyBitmap(source);
    return converted;
}

#if 0
static int FightColor(int red, int green, int blue) {
    return g_makecolDepth(g_screenDepth, red, green, blue);
}

static void FillFightRect(AllegroBitmap* bitmap, int left, int top,
                          int right, int bottom, int color) {
    if (!bitmap || !g_rectfill || bitmap->width <= 0 || bitmap->height <= 0)
        return;
    left = ClampInt(left, 0, bitmap->width - 1);
    right = ClampInt(right, 0, bitmap->width - 1);
    top = ClampInt(top, 0, bitmap->height - 1);
    bottom = ClampInt(bottom, 0, bitmap->height - 1);
    if (right >= left && bottom >= top)
        g_rectfill(bitmap, left, top, right, bottom, color);
}

static void DrawGeneratedFightBackground(AllegroBitmap* backBuffer,
                                         int frameIndex) {
    int width = backBuffer->width;
    int height = backBuffer->height;
    int horizon = (height * 2) / 3;

    // Banded sky, distant structures, and a perspective floor form a stable
    // full-screen fallback when no authored stage image is supplied.
    for (int band = 0; band < 10; ++band) {
        int top = horizon * band / 10;
        int bottom = horizon * (band + 1) / 10;
        FillFightRect(backBuffer, 0, top, width - 1, bottom,
                      FightColor(30 + band * 5,
                                 66 + band * 7,
                                 82 + band * 6));
    }

    int pulse = (frameIndex / 4) % 12;
    FillFightRect(backBuffer, 0, horizon - height / 14,
                  width - 1, horizon,
                  FightColor(28 + pulse, 48 + pulse, 42 + pulse / 2));
    FillFightRect(backBuffer, width / 14, horizon - height / 3,
                  width / 7, horizon,
                  FightColor(38, 52, 48));
    FillFightRect(backBuffer, width * 6 / 7, horizon - height * 2 / 5,
                  width * 13 / 14, horizon,
                  FightColor(38, 52, 48));
    FillFightRect(backBuffer, width / 4, horizon - height / 5,
                  width / 3, horizon,
                  FightColor(48, 64, 55));
    FillFightRect(backBuffer, width * 2 / 3, horizon - height / 4,
                  width * 3 / 4, horizon,
                  FightColor(48, 64, 55));

    FillFightRect(backBuffer, 0, horizon, width - 1, height - 1,
                  FightColor(58, 57, 53));
    for (int stripe = 1; stripe < 6; ++stripe) {
        int y = horizon + (height - horizon) * stripe * stripe / 36;
        FillFightRect(backBuffer, 0, y, width - 1,
                      y + (height >= 300 ? 1 : 0),
                      FightColor(92, 90, 80));
    }
    FillFightRect(backBuffer, width / 8, height * 4 / 5,
                  width * 7 / 8, height * 5 / 6,
                  FightColor(112, 103, 83));
    FillFightRect(backBuffer, width / 6, height * 5 / 6,
                  width * 5 / 6, height * 5 / 6 + height / 50,
                  FightColor(28, 30, 28));
}

static void DrawFightHud(AllegroBitmap* backBuffer, int frameIndex) {
    if (!g_config.drawHud)
        return;

    int width = backBuffer->width;
    int height = backBuffer->height;
    int margin = width / 32;
    int centerGap = width / 12;
    int barTop = height / 18;
    int barHeight = height / 24;
    if (barHeight < 4)
        barHeight = 4;
    int leftStart = margin;
    int leftEnd = width / 2 - centerGap;
    int rightStart = width / 2 + centerGap;
    int rightEnd = width - margin;
    int leftWidth = leftEnd - leftStart - 4;
    int rightWidth = rightEnd - rightStart - 4;

    int opponentPercent = 100;
    if (frameIndex >= g_config.koFrame) {
        opponentPercent = 0;
    } else if (frameIndex > g_config.triggerFrame &&
               g_config.koFrame > g_config.triggerFrame) {
        opponentPercent = 100 -
            (frameIndex - g_config.triggerFrame) * 100 /
            (g_config.koFrame - g_config.triggerFrame);
    }

    int border = FightColor(226, 226, 212);
    int panel = FightColor(18, 20, 20);
    FillFightRect(backBuffer, leftStart, barTop, leftEnd,
                  barTop + barHeight, border);
    FillFightRect(backBuffer, rightStart, barTop, rightEnd,
                  barTop + barHeight, border);
    FillFightRect(backBuffer, leftStart + 2, barTop + 2, leftEnd - 2,
                  barTop + barHeight - 2, panel);
    FillFightRect(backBuffer, rightStart + 2, barTop + 2, rightEnd - 2,
                  barTop + barHeight - 2, panel);
    FillFightRect(backBuffer, leftStart + 2, barTop + 2,
                  leftStart + 2 + leftWidth * 94 / 100,
                  barTop + barHeight - 2,
                  FightColor(92, 198, 88));
    FillFightRect(backBuffer,
                  rightEnd - 2 - rightWidth * opponentPercent / 100,
                  barTop + 2, rightEnd - 2,
                  barTop + barHeight - 2,
                  opponentPercent > 25 ? FightColor(222, 190, 58)
                                       : FightColor(210, 62, 48));

    int powerTop = barTop + barHeight + height / 70;
    int powerHeight = barHeight / 3;
    if (powerHeight < 2)
        powerHeight = 2;
    FillFightRect(backBuffer, leftStart, powerTop,
                  leftStart + leftWidth * 3 / 5, powerTop + powerHeight,
                  FightColor(46, 132, 214));
    FillFightRect(backBuffer, rightEnd - rightWidth * 2 / 5, powerTop,
                  rightEnd, powerTop + powerHeight,
                  FightColor(46, 132, 214));

    int timerHalfWidth = width / 24;
    FillFightRect(backBuffer, width / 2 - timerHalfWidth, barTop - 2,
                  width / 2 + timerHalfWidth,
                  barTop + barHeight + 2, panel);

    if ((g_textoutEx || g_textout) && g_allegroFont) {
        int textColor = FightColor(245, 245, 232);
        int seconds = 99;
        if (frameIndex > g_config.triggerFrame)
            seconds -= (frameIndex - g_config.triggerFrame) / g_config.fps;
        seconds = ClampInt(seconds, 0, 99);
        char timer[8];
        wsprintfA(timer, "%02d", seconds);
        if (g_textoutEx) {
            g_textoutEx(backBuffer, g_allegroFont, "SYREN",
                        leftStart, barTop - 10, textColor, -1);
            g_textoutEx(backBuffer, g_allegroFont, g_config.targetDisplayName,
                        rightStart, barTop - 10, textColor, -1);
            g_textoutEx(backBuffer, g_allegroFont, timer,
                        width / 2 - 8, barTop + 1, textColor, -1);
        } else {
            g_textout(backBuffer, g_allegroFont, "SYREN",
                      leftStart, barTop - 10, textColor);
            g_textout(backBuffer, g_allegroFont, g_config.targetDisplayName,
                      rightStart, barTop - 10, textColor);
            g_textout(backBuffer, g_allegroFont, timer,
                      width / 2 - 8, barTop + 1, textColor);
        }

        const char* phase = "ROUND 1";
        if (frameIndex >= g_config.resultFrame)
            phase = "WINNER";
        else if (frameIndex >= g_config.koFrame)
            phase = "K.O.";
        else if (frameIndex >= g_config.triggerFrame)
            phase = "FIGHT";
        if (g_textoutEx) {
            g_textoutEx(backBuffer, g_allegroFont, phase,
                        width / 2 - 28, powerTop + powerHeight + 3,
                        textColor, -1);
        } else {
            g_textout(backBuffer, g_allegroFont, phase,
                      width / 2 - 28, powerTop + powerHeight + 3,
                      textColor);
        }
    }
}

static void LoadFightBackground(void) {
    if (!g_config.fightUnderlay)
        return;

    char path[MAX_PATH];
    if (g_config.backgroundFile[0] &&
        BuildSiblingPath(path, MAX_PATH, g_config.backgroundFile)) {
        AllegroBitmap* loaded = g_loadBitmap(path, NULL);
        if (loaded)
            g_fightBackground = ConvertFrameToScreenDepth(loaded,
                                                           g_screenDepth);
    }

    if (g_fightBackground)
        AudioLog("fight underlay: loaded player_background.pcx");
    else
        AudioLog("fight underlay: using generated stage");
}

static void DrawFightUnderlay(AllegroBitmap* backBuffer, int frameIndex) {
    if (!g_config.fightUnderlay)
        return;
    if (g_fightBackground && g_stretchBlit) {
        g_stretchBlit(g_fightBackground, backBuffer,
                      0, 0, g_fightBackground->width,
                      g_fightBackground->height,
                      0, 0, backBuffer->width, backBuffer->height);
    } else {
        DrawGeneratedFightBackground(backBuffer, frameIndex);
    }
    DrawFightHud(backBuffer, frameIndex);
}
#endif

static BOOL FrameFileExists(int frameIndex) {
    char path[MAX_PATH];
    return BuildFramePath(path, MAX_PATH, frameIndex, "pcx") &&
           GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static BOOL DiscoverFrames(void) {
    g_frameCount = 0;
    while (g_frameCount < kMaxDiscoverableFrames &&
           FrameFileExists(g_frameCount))
        ++g_frameCount;

    if (g_frameCount <= 0) {
        Debug("no frames found; expected player_frames\\frame000.pcx");
        return FALSE;
    }

    char message[96];
    wsprintfA(message, "found %d contiguous frame(s)", g_frameCount);
    Debug(message);
    return TRUE;
}

static AllegroBitmap* LoadFrameFromDisk(int frameIndex) {
    if (frameIndex < 0 || frameIndex >= g_frameCount)
        return NULL;

    char path[MAX_PATH];
    AllegroBitmap* frame = NULL;
    if (BuildFramePath(path, MAX_PATH, frameIndex, "pcx"))
        frame = g_loadBitmap(path, NULL);
    return ConvertFrameToScreenDepth(frame, g_screenDepth);
}

static BOOL IsFrameCached(int frameIndex) {
    BOOL found = FALSE;
    EnterCriticalSection(&g_cacheLock);
    for (int i = 0; i < kFrameCacheSlots; ++i) {
        if (g_frameCache[i].bitmap &&
            g_frameCache[i].frameIndex == frameIndex) {
            found = TRUE;
            break;
        }
    }
    LeaveCriticalSection(&g_cacheLock);
    return found;
}

static BOOL CacheFrame(int frameIndex) {
    if (IsFrameCached(frameIndex))
        return TRUE;

    AllegroBitmap* loaded = LoadFrameFromDisk(frameIndex);
    if (!loaded)
        return FALSE;

    AllegroBitmap* evicted = NULL;
    EnterCriticalSection(&g_cacheLock);

    // Another loader pass may have filled it while disk I/O was in progress.
    for (int i = 0; i < kFrameCacheSlots; ++i) {
        if (g_frameCache[i].bitmap &&
            g_frameCache[i].frameIndex == frameIndex) {
            LeaveCriticalSection(&g_cacheLock);
            g_destroyBitmap(loaded);
            return TRUE;
        }
    }

    int slot = 0;
    for (int i = 0; i < kFrameCacheSlots; ++i) {
        if (!g_frameCache[i].bitmap) {
            slot = i;
            break;
        }
        if (g_frameCache[i].lastUse < g_frameCache[slot].lastUse)
            slot = i;
    }

    evicted = g_frameCache[slot].bitmap;
    g_frameCache[slot].frameIndex = frameIndex;
    g_frameCache[slot].bitmap = loaded;
    g_frameCache[slot].lastUse = ++g_cacheClock;
    LeaveCriticalSection(&g_cacheLock);

    if (evicted)
        g_destroyBitmap(evicted);
    return TRUE;
}

static void DrawCachedFrame(int requestedFrame, AllegroBitmap* backBuffer) {
    EnterCriticalSection(&g_cacheLock);

    int bestSlot = -1;
    int bestDistance = 0x7FFFFFFF;
    for (int i = 0; i < kFrameCacheSlots; ++i) {
        if (!g_frameCache[i].bitmap)
            continue;
        int distance = g_frameCache[i].frameIndex - requestedFrame;
        if (distance < 0)
            distance = -distance;
        if (distance < bestDistance) {
            bestDistance = distance;
            bestSlot = i;
            if (!distance)
                break;
        }
    }

    if (bestSlot >= 0) {
        g_frameCache[bestSlot].lastUse = ++g_cacheClock;
        AllegroBitmap* frame = g_frameCache[bestSlot].bitmap;
        if (g_config.opaque && g_stretchBlit) {
            g_stretchBlit(frame, backBuffer,
                          0, 0, frame->width, frame->height,
                          0, 0, backBuffer->width, backBuffer->height);
        } else {
            g_stretchSprite(backBuffer, frame,
                            0, 0, backBuffer->width, backBuffer->height);
        }
    }
    LeaveCriticalSection(&g_cacheLock);
}

static DWORD WINAPI PrefetchThread(void*) {
    while (!InterlockedCompareExchange(&g_prefetchStop, FALSE, FALSE)) {
        if (!InterlockedCompareExchange(
                &g_presentationVisible, FALSE, FALSE)) {
            Sleep(50);
            continue;
        }
        if (!InterlockedCompareExchange(&g_playbackActive, FALSE, FALSE)) {
            Sleep(50);
            continue;
        }
        int requested = static_cast<int>(
            InterlockedCompareExchange(&g_requestedFrame, 0, 0));
        for (int i = 0; i < kPrefetchFrames; ++i) {
            if (InterlockedCompareExchange(&g_prefetchStop, FALSE, FALSE))
                return 0;
            int frameIndex = requested + i;
            if (frameIndex >= g_frameCount)
                break;
            CacheFrame(frameIndex);
            int latest = static_cast<int>(
                InterlockedCompareExchange(&g_requestedFrame, 0, 0));
            if (latest != requested)
                break;
        }
        Sleep(4);
    }
    return 0;
}

static void StopPrefetch(void) {
    if (!g_prefetchThread)
        return;
    InterlockedExchange(&g_prefetchStop, TRUE);
    WaitForSingleObject(g_prefetchThread, 5000);
    CloseHandle(g_prefetchThread);
    g_prefetchThread = NULL;
}

static void ReleaseFrames(void) {
    if (!g_cacheLockInitialized || !g_destroyBitmap)
        return;
    EnterCriticalSection(&g_cacheLock);
    for (int i = 0; i < kFrameCacheSlots; ++i) {
        if (g_frameCache[i].bitmap)
            g_destroyBitmap(g_frameCache[i].bitmap);
        g_frameCache[i].bitmap = NULL;
        g_frameCache[i].frameIndex = -1;
        g_frameCache[i].lastUse = 0;
    }
    LeaveCriticalSection(&g_cacheLock);
}

static ULONGLONG GetFallbackElapsedMs(void) {
    ULONGLONG now = GetTickCount64();
    if (!InterlockedCompareExchange(&g_enabled, FALSE, FALSE) &&
        g_fallbackPausedAt)
        now = g_fallbackPausedAt;
    if (now <= g_animationStart + g_fallbackPausedTotal)
        return 0;
    return now - g_animationStart - g_fallbackPausedTotal;
}

static int ComputeTimelineFrame(void) {
    DWORD positionMs = 0;
    ULONGLONG elapsedMs = 0;
    if (GetAudioClock(&positionMs) &&
        !InterlockedCompareExchange(&g_audioFinished, FALSE, FALSE)) {
        elapsedMs = positionMs;
    } else {
        elapsedMs = GetFallbackElapsedMs();
    }

    ULONGLONG frame = elapsedMs * static_cast<ULONGLONG>(g_config.fps) /
                      1000;
    if (frame >= static_cast<ULONGLONG>(g_frameCount))
        return g_frameCount - 1;
    return static_cast<int>(frame);
}

static const char* PresentationStateName(LONG state) {
    switch (state) {
        case PRESENTATION_INTRO: return "INTRO";
        case PRESENTATION_FIGHT: return "FIGHT";
        case PRESENTATION_KO: return "KO";
        case PRESENTATION_RESULT: return "RESULT";
        case PRESENTATION_HOLD: return "HOLD";
        case PRESENTATION_FINISHED: return "FINISHED";
        default: return "IDLE";
    }
}

static void UpdatePresentationState(int frameIndex) {
    LONG nextState = PRESENTATION_INTRO;
    if (frameIndex >= g_config.holdFrame)
        nextState = PRESENTATION_HOLD;
    else if (frameIndex >= g_config.resultFrame)
        nextState = PRESENTATION_RESULT;
    else if (frameIndex >= g_config.koFrame)
        nextState = PRESENTATION_KO;
    else if (frameIndex >= g_config.triggerFrame)
        nextState = PRESENTATION_FIGHT;

    if (nextState >= PRESENTATION_FIGHT &&
        InterlockedCompareExchange(&g_fightStarted, TRUE, FALSE) == FALSE) {
        char triggerMessage[128];
        wsprintfA(triggerMessage, "match takeover triggered at frame %d",
                  frameIndex);
        AudioLog(triggerMessage);
        BeginNativeMatchTakeover();
    }

    LONG previous = InterlockedExchange(&g_presentationState, nextState);
    if (previous != nextState) {
        char stateMessage[128];
        wsprintfA(stateMessage, "state %s at frame %d",
                  PresentationStateName(nextState), frameIndex);
        AudioLog(stateMessage);
    }
}

static void HandlePresentationEnd(int frameIndex) {
    if (frameIndex < g_frameCount - 1 ||
        InterlockedCompareExchange(&g_endHandled, TRUE, FALSE) != FALSE)
        return;

    InterlockedExchange(&g_playbackActive, FALSE);
    InterlockedExchange(&g_requestedFrame, g_frameCount - 1);
    if (g_config.endMode == PRESENTATION_END_RESTORE) {
        InterlockedExchange(&g_presentationVisible, FALSE);
        InterlockedExchange(&g_presentationState, PRESENTATION_FINISHED);
        DisableInputGate();
        AudioLog("presentation finished: restored MUGEN view; audio continues");
    } else if (g_config.endMode == PRESENTATION_END_CLOSE) {
        InterlockedExchange(&g_presentationState, PRESENTATION_FINISHED);
        StopAudioPlayback();
        if (!g_mugenWindow)
            g_mugenWindow = FindMugenWindow();
        if (g_mugenWindow)
            PostMessageA(g_mugenWindow, WM_CLOSE, 0, 0);
        AudioLog("presentation finished: close requested");
    } else {
        InterlockedExchange(&g_presentationState, PRESENTATION_HOLD);
        InterlockedExchange(&g_presentationVisible, TRUE);
        AudioLog("presentation finished: holding final frame");
    }
}

static int __cdecl HookShowVideoBitmap(AllegroBitmap* backBuffer) {
    static SHORT previousF8 = 0;

    if (InterlockedCompareExchange(&g_playbackReady, FALSE, FALSE) &&
        InterlockedExchange(&g_playbackRequested, FALSE))
        BeginPlayback();

    SHORT currentF8 = GetAsyncKeyState(VK_F8);
    if ((currentF8 & 0x8000) && !(previousF8 & 0x8000) &&
        InterlockedCompareExchange(&g_playbackActive, FALSE, FALSE) &&
        InterlockedCompareExchange(
            &g_presentationVisible, FALSE, FALSE)) {
        LONG enabled = InterlockedCompareExchange(&g_enabled, FALSE, FALSE);
        LONG nextEnabled = enabled ? FALSE : TRUE;
        InterlockedExchange(&g_enabled, nextEnabled);
        if (nextEnabled) {
            ULONGLONG now = GetTickCount64();
            if (g_fallbackPausedAt && now > g_fallbackPausedAt)
                g_fallbackPausedTotal += now - g_fallbackPausedAt;
            g_fallbackPausedAt = 0;
            ResumeAudio();
        } else {
            g_fallbackPausedAt = GetTickCount64();
            PauseAudio();
        }
    }
    previousF8 = currentF8;

    if (InterlockedCompareExchange(&g_inputGateEnabled, FALSE, FALSE))
        ClearMugenInputState();
    DriveNativeMatchTakeover();

    if (backBuffer && backBuffer->width > 0 && backBuffer->height > 0 &&
        backBuffer->width <= 8192 && backBuffer->height <= 8192 &&
        g_frameCount > 0 &&
        InterlockedCompareExchange(
            &g_presentationVisible, FALSE, FALSE)) {
        int frameIndex = static_cast<int>(InterlockedCompareExchange(
            &g_requestedFrame, 0, 0));
        if (InterlockedCompareExchange(&g_playbackActive, FALSE, FALSE)) {
            frameIndex = ComputeTimelineFrame();
            InterlockedExchange(&g_requestedFrame, frameIndex);
            UpdatePresentationState(frameIndex);
            HandlePresentationEnd(frameIndex);
        }
        DrawCachedFrame(frameIndex, backBuffer);
    }

    return g_originalShowVideoBitmap(backBuffer);
}

static BOOL PatchMainModuleIat(const char* importedDll,
                               const char* importedFunction,
                               void* replacement,
                               void*** patchedSlot,
                               void** originalFunction) {
    BYTE* module = reinterpret_cast<BYTE*>(GetModuleHandleA(NULL));
    if (!module)
        return FALSE;

    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;

    IMAGE_NT_HEADERS32* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(
        module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return FALSE;

    const IMAGE_DATA_DIRECTORY& importDirectory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!importDirectory.VirtualAddress)
        return FALSE;

    IMAGE_IMPORT_DESCRIPTOR* descriptor =
        reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
            module + importDirectory.VirtualAddress);

    for (; descriptor->Name; ++descriptor) {
        const char* moduleName = reinterpret_cast<const char*>(
            module + descriptor->Name);
        if (lstrcmpiA(moduleName, importedDll) != 0)
            continue;

        IMAGE_THUNK_DATA32* names = descriptor->OriginalFirstThunk
            ? reinterpret_cast<IMAGE_THUNK_DATA32*>(
                  module + descriptor->OriginalFirstThunk)
            : NULL;
        IMAGE_THUNK_DATA32* iat = reinterpret_cast<IMAGE_THUNK_DATA32*>(
            module + descriptor->FirstThunk);

        if (!names) {
            // This WinMUGEN build has OriginalFirstThunk == 0 for alleg40.dll.
            // The loader has already replaced the IAT values with function
            // addresses, so match the resolved export instead of its name.
            HMODULE importedModule = GetModuleHandleA(moduleName);
            void* expected = importedModule
                ? reinterpret_cast<void*>(
                      GetProcAddress(importedModule, importedFunction))
                : NULL;
            if (!expected)
                return FALSE;

            for (; iat->u1.Function; ++iat) {
                if (reinterpret_cast<void*>(iat->u1.Function) != expected)
                    continue;

                void** slot = reinterpret_cast<void**>(&iat->u1.Function);
                DWORD oldProtection = 0;
                if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE,
                                    &oldProtection))
                    return FALSE;
                *originalFunction =
                    InterlockedExchangePointer(slot, replacement);
                DWORD ignored = 0;
                VirtualProtect(slot, sizeof(void*), oldProtection, &ignored);
                FlushInstructionCache(GetCurrentProcess(), slot, sizeof(void*));
                *patchedSlot = slot;
                return TRUE;
            }
            return FALSE;
        }

        for (; names->u1.AddressOfData; ++names, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL32(names->u1.Ordinal))
                continue;

            IMAGE_IMPORT_BY_NAME* import =
                reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    module + names->u1.AddressOfData);
            if (lstrcmpA(reinterpret_cast<const char*>(import->Name),
                         importedFunction) != 0)
                continue;

            void** slot = reinterpret_cast<void**>(&iat->u1.Function);
            DWORD oldProtection = 0;
            if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE,
                                &oldProtection))
                return FALSE;

            *originalFunction = InterlockedExchangePointer(slot, replacement);
            DWORD ignored = 0;
            VirtualProtect(slot, sizeof(void*), oldProtection, &ignored);
            FlushInstructionCache(GetCurrentProcess(), slot, sizeof(void*));
            *patchedSlot = slot;
            return TRUE;
        }
    }

    return FALSE;
}

static void RestoreIat(void) {
    if (!g_showVideoBitmapIatSlot || !g_originalShowVideoBitmap)
        return;

    DWORD oldProtection = 0;
    if (VirtualProtect(g_showVideoBitmapIatSlot, sizeof(void*), PAGE_READWRITE,
                       &oldProtection)) {
        InterlockedExchangePointer(
            g_showVideoBitmapIatSlot,
            reinterpret_cast<void*>(g_originalShowVideoBitmap));
        DWORD ignored = 0;
        VirtualProtect(g_showVideoBitmapIatSlot, sizeof(void*), oldProtection,
                       &ignored);
    }
    g_showVideoBitmapIatSlot = NULL;
}

static DWORD WINAPI PlayerThread(void*) {
    HMODULE allegro = NULL;
    for (int i = 0; i < 600 && !allegro; ++i) {
        allegro = GetModuleHandleA("alleg40.dll");
        if (!allegro)
            Sleep(100);
    }
    if (!allegro) {
        Debug("alleg40.dll was not loaded");
        return 0;
    }

    g_loadBitmap = reinterpret_cast<LoadBitmapFn>(
        GetProcAddress(allegro, "load_bitmap"));
    g_destroyBitmap = reinterpret_cast<DestroyBitmapFn>(
        GetProcAddress(allegro, "destroy_bitmap"));
    g_bitmapColorDepth = reinterpret_cast<BitmapColorDepthFn>(
        GetProcAddress(allegro, "bitmap_color_depth"));
    g_createBitmapEx = reinterpret_cast<CreateBitmapExFn>(
        GetProcAddress(allegro, "create_bitmap_ex"));
    g_blit = reinterpret_cast<BlitFn>(GetProcAddress(allegro, "blit"));
    g_stretchSprite = reinterpret_cast<StretchSpriteFn>(
        GetProcAddress(allegro, "stretch_sprite"));
    g_stretchBlit = reinterpret_cast<StretchBlitFn>(
        GetProcAddress(allegro, "stretch_blit"));
    g_setColorConversion = reinterpret_cast<SetColorConversionFn>(
        GetProcAddress(allegro, "set_color_conversion"));
    g_originalShowVideoBitmap = reinterpret_cast<ShowVideoBitmapFn>(
        GetProcAddress(allegro, "show_video_bitmap"));
    g_allegroKeyState = reinterpret_cast<volatile BYTE*>(
        GetProcAddress(allegro, "key"));
    g_keyboardCallbackSlot =
        reinterpret_cast<KeyboardLowlevelCallbackFn*>(
            GetProcAddress(allegro, "keyboard_lowlevel_callback"));
    AllegroBitmap** screen = reinterpret_cast<AllegroBitmap**>(
        GetProcAddress(allegro, "screen"));

    if (!g_loadBitmap || !g_destroyBitmap || !g_bitmapColorDepth ||
        !g_createBitmapEx || !g_blit || !g_stretchSprite ||
        !g_stretchBlit || !g_setColorConversion ||
        !g_originalShowVideoBitmap || !screen) {
        Debug("required Allegro 4 exports were not found");
        return 0;
    }

    // Loading after Allegro creates its screen ensures the target color depth
    // and palette are already active.
    for (int i = 0; i < 600 && !*screen; ++i)
        Sleep(100);
    if (!*screen) {
        Debug("Allegro screen was not initialized");
        return 0;
    }

    g_screenDepth = g_bitmapColorDepth(*screen);
    if (g_screenDepth != 8 && g_screenDepth != 15 && g_screenDepth != 16 &&
        g_screenDepth != 24 && g_screenDepth != 32) {
        Debug("unsupported Allegro screen color depth");
        return 0;
    }

    // Allegro normally remaps its magenta mask color during cross-depth
    // conversion so it remains visible. Preserve it instead: PCX frames use
    // that exact color as transparent pixels for stretch_sprite.
    g_setColorConversion(kColorConvTotal | kColorConvKeepTrans);

    if (!DiscoverFrames())
        return 0;
    LoadPresentationConfig();

    g_mugenInputLayoutValid = ResolveMugenInputLayout();
    if (g_mugenInputLayoutValid)
        AudioLog("WinMUGEN input layout signature verified");
    else
        AudioLog("WinMUGEN input layout signature mismatch");

    InitializeCriticalSection(&g_cacheLock);
    g_cacheLockInitialized = TRUE;
    int initialFrames = g_frameCount < kFrameCacheSlots
        ? g_frameCount : kFrameCacheSlots;
    for (int i = 0; i < initialFrames; ++i)
        CacheFrame(i);
    if (!IsFrameCached(0)) {
        Debug("frame000 could not be loaded");
        ReleaseFrames();
        return 0;
    }

    g_prefetchThread = CreateThread(NULL, 0, PrefetchThread, NULL, 0, NULL);
    if (!g_prefetchThread) {
        Debug("frame prefetch thread could not be created");
        ReleaseFrames();
        return 0;
    }

    OpenAudio();

    void* original = NULL;
    if (!PatchMainModuleIat("alleg40.dll", "show_video_bitmap",
                            reinterpret_cast<void*>(HookShowVideoBitmap),
                            &g_showVideoBitmapIatSlot, &original)) {
        Debug("show_video_bitmap IAT entry was not found");
        StopPrefetch();
        CloseAudio();
        ReleaseFrames();
        return 0;
    }

    // Normally this is the same export resolved above. Keep the actual IAT
    // value in case this MUGEN build already wrapped the Allegro function.
    g_originalShowVideoBitmap = reinterpret_cast<ShowVideoBitmapFn>(original);
    InterlockedExchange(&g_audioOwnerReady, TRUE);
    InterlockedExchange(&g_playbackReady, TRUE);
    InterlockedExchange(&g_playbackRequested, TRUE);
    Debug("in-process presentation ready; F8 pauses/resumes timeline");
    AudioOwnerLoop();
}

extern "C" __declspec(dllexport) WinampInputModule* winampGetInModule2(void) {
    // A new character/plugin selection requests one complete playback. The
    // render hook consumes this flag on its next frame.
    InterlockedExchange(&g_playbackRequested, TRUE);
    if (InterlockedCompareExchange(&g_winampModuleInitialized, TRUE, FALSE) ==
        FALSE) {
        static char description[] = "MUGEN image sequence overlay demo";
        static char extensions[] = "";
        g_winampModule.version = 0x100;
        g_winampModule.description = description;
        g_winampModule.dllInstance = g_self;
        g_winampModule.fileExtensions = extensions;
        g_winampModule.seekable = FALSE;
        g_winampModule.usesOutputPlugin = FALSE;
        g_winampModule.Config = StubWindow;
        g_winampModule.About = StubWindow;
        g_winampModule.Init = StubVoid;
        g_winampModule.Quit = StubVoid;
        g_winampModule.GetFileInfo = StubFileInfo;
        g_winampModule.InfoBox = StubInfoBox;
        g_winampModule.IsOurFile = StubFile;
        g_winampModule.Play = StubPlay;
        g_winampModule.Pause = StubVoid;
        g_winampModule.UnPause = StubVoid;
        g_winampModule.IsPaused = StubZero;
        g_winampModule.Stop = StubVoid;
        g_winampModule.GetLength = StubZero;
        g_winampModule.GetOutputTime = StubZero;
        g_winampModule.SetOutputTime = StubInt;
        g_winampModule.SetVolume = StubInt;
        g_winampModule.SetPan = StubInt;
        g_winampModule.SAVSAInit = StubTwoInts;
        g_winampModule.SAVSADeInit = StubVoid;
        g_winampModule.SAAddPCMData = StubPcm;
        g_winampModule.SAGetMode = StubZero;
        g_winampModule.SAAdd = StubSaAdd;
        g_winampModule.VSAAddPCMData = StubPcm;
        g_winampModule.VSAGetMode = StubVsaMode;
        g_winampModule.VSAAdd = StubVsaAdd;
        g_winampModule.VSASetInfo = StubTwoInts;
        g_winampModule.DspIsActive = StubZero;
        g_winampModule.DspDoSamples = StubDsp;
        g_winampModule.EqSet = StubEq;
        g_winampModule.SetInfo = StubSetInfo;
    }
    return &g_winampModule;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = module;
        DisableThreadLibraryCalls(module);

        // Keep the DLL resident because MUGEN may release character resources
        // while the process-wide display hook is still active.
        HMODULE pinned = NULL;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCSTR>(&DllMain), &pinned);

        HANDLE thread = CreateThread(NULL, 0, PlayerThread, NULL, 0, NULL);
        if (thread)
            CloseHandle(thread);
    } else if (reason == DLL_PROCESS_DETACH) {
        RestoreIat();
        // During process shutdown Allegro may already be gone, so its bitmaps
        // are intentionally left for the OS to reclaim.
    }
    return TRUE;
}
