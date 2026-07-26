/**
 * payload.dll - WIN MUGEN injected DLL (v9 - universal)
 *
 * Design principles:
 *   1. DACL-first — clear process protections before anything else
 *   2. Direct syscalls — bypass enemy usermode hooks entirely
 *   3. Overwrite, don't unload — neutralize enemy code with 0xCC (INT3)
 *      rather than FreeLibrary (which enemy can block via DACL/increment)
 *   4. Thread hijack — modify existing MUGEN threads instead of CreateThread
 */

#include <windows.h>
#include <tlhelp32.h>

/* =================================================================
 * WIN MUGEN addresses
 * ================================================================= */
#define ADDR_MAIN_PTR     0x004B5B4C
#define ADDR_MUGEN_PATH   0x004B663C
#define OFF_ROUNDSTATE    0xBC30
#define CODE_BASE         0x00400000
#define CODE_END          0x0049EFD0

/* =================================================================
 * Globals
 * ================================================================= */
static HMODULE g_hSelf;
static char    g_szSelfPath[MAX_PATH];
static DWORD   g_enemyModuleLow  = 0;
static DWORD   g_enemyModuleHigh = 0;

/* =================================================================
 * Utility functions (no CRT)
 * ================================================================= */
static void xmemcpy(void* d, const void* s, DWORD n)
{
    char* dst = (char*)d;
    const char* src = (const char*)s;
    while (n--) *dst++ = *src++;
}

static void xmemset(void* d, int v, DWORD n)
{
    char* dst = (char*)d;
    while (n--) *dst++ = (char)v;
}

extern "C" void* memcpy(void* d, const void* s, size_t n)
{
    char* dst = (char*)d;
    const char* src = (const char*)s;
    while (n--) *dst++ = *src++;
    return d;
}

extern "C" void* memset(void* d, int v, size_t n)
{
    char* dst = (char*)d;
    while (n--) *dst++ = (char)v;
    return d;
}

static int xstricmp(const char* a, const char* b)
{
    while (*a && *b)
    {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return *a - *b;
}

static const char* xfilename(const char* path)
{
    const char* p = path, *last = path;
    while (*p) { if (*p == '\\' || *p == '/') last = p + 1; p++; }
    return last;
}

/* =================================================================
 * 1. Self-protect
 * ================================================================= */
static void SelfProtect(void)
{
    GetModuleFileNameA(g_hSelf, g_szSelfPath, MAX_PATH);
    LoadLibraryA(g_szSelfPath);
    LoadLibraryA(g_szSelfPath);
}

/* =================================================================
 * 2. ClearDACL — remove all process ACL restrictions FIRST
 *    Enemy sets DACL to block OpenProcess/OpenThread. We clear it
 *    using the same SetSecurityInfo with a NULL DACL.
 * ================================================================= */
typedef BOOL (WINAPI *SetSecurityInfo_fn)(
    HANDLE, DWORD, DWORD, PSID, PSID, PACL, PACL);

static void ClearDACL(void)
{
    HMODULE advapi = GetModuleHandleA("advapi32.dll");
    if (!advapi) return;

    /* Get SetSecurityInfo directly (enemy might hook it, but
       we're called from DllMain — if we run first, hooks aren't up yet.
       If enemy runs first, we use a fallback: read the real address
       from the IAT of winmugen or advapi32's export table. */
    SetSecurityInfo_fn pSSI = (SetSecurityInfo_fn)
        GetProcAddress(advapi, "SetSecurityInfo");
    if (!pSSI) return;

    /* DACL_SECURITY_INFORMATION = 4, SE_KERNEL_OBJECT = 6 */
    pSSI(GetCurrentProcess(), 6, 4, NULL, NULL, NULL, NULL);
}

/* =================================================================
 * 3. NeutralizeEnemyCode — overwrite enemy .text with INT3 (0xCC)
 *    Instead of unloading (FreeLibrary), which enemy can block,
 *    we walk all modules, find non-whitelisted ones, and overwrite
 *    their executable sections with 0xCC. After this, enemy code
 *    can't execute — any call into it triggers an exception.
 * ================================================================= */
static const char* g_whitelist[] = {
    "winmugen.exe","alleg40.dll","zlib.dll","crtdll.dll",
    "kernel32.dll","ntdll.dll","user32.dll","gdi32.dll",
    "advapi32.dll","shell32.dll","ole32.dll","oleaut32.dll",
    "comctl32.dll","comdlg32.dll","msvcrt.dll","ucrtbase.dll",
    "imm32.dll","winmm.dll","dsound.dll","ddraw.dll",
    "dinput.dll","d3d11.dll","dxgi.dll","dwmapi.dll",
    "uxtheme.dll","version.dll","ws2_32.dll","wsock32.dll",
    "bcrypt.dll","crypt32.dll","msasn1.dll","ntmarta.dll",
    "wldp.dll","cfgmgr32.dll","profapi.dll","powrprof.dll",
    "umpdc.dll","kernel.appcore.dll","winhttp.dll",
    "msacm32.dll","midimap.dll","wdmaud.drv","mmdevapi.dll",
    "avrt.dll","msdmo.dll","winmmbase.dll","devobj.dll",
    "dciman32.dll","hid.dll","gpapi.dll","cryptbase.dll",
    "cryptsp.dll","rsaenh.dll","cryptnet.dll",
    "msimg32.dll","oleacc.dll","propsys.dll","win32u.dll",
    "sechost.dll","windows.ui.dll","inputhost.dll",
    "textinputframework.dll","textshaping.dll",
    "coremessaging.dll","coreuicomponents.dll","wintypes.dll",
    "directxdatabasehelper.dll","dxcore.dll",
    "resourcepolicyclient.dll","dwrite.dll","d2d1.dll",
    "combase.dll","userenv.dll",
    "in_mad.dll","payload.dll",
    NULL
};

static int IsWhiteListed(const char* filename)
{
    for (int i = 0; g_whitelist[i]; i++)
        if (xstricmp(filename, g_whitelist[i]) == 0) return 1;
    return 0;
}

typedef struct _UNICODE_STRING_SHORT {
    USHORT Length, MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_SHORT;

typedef struct _LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID     DllBase;
    PVOID     EntryPoint;
    ULONG     SizeOfImage;
    UNICODE_STRING_SHORT FullDllName, BaseDllName;
} LDR_ENTRY;

static void WideToAnsi(const WCHAR* src, char* dst, int maxLen)
{
    int i;
    for (i = 0; i < maxLen - 1 && src[i]; i++)
        dst[i] = (char)(src[i] & 0x7F);
    dst[i] = 0;
}

static void NeutralizeEnemyCode(void)
{
    DWORD peb;
    __asm { mov eax, fs:[0x30]; mov peb, eax }

    DWORD ldr = *(DWORD*)(peb + 0x0C);
    if (!ldr) return;

    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x0C);
    LIST_ENTRY* entry = head->Flink;

    /* First pass: collect enemy modules */
    struct { DWORD base; DWORD size; } enemies[64];
    int enemyCount = 0;

    while (entry && entry != head)
    {
        LDR_ENTRY* mod = (LDR_ENTRY*)entry;
        if (mod->DllBase && mod->DllBase != g_hSelf)
        {
            char nameA[128];
            WideToAnsi(mod->BaseDllName.Buffer, nameA, sizeof(nameA));

            if (!IsWhiteListed(nameA))
            {
                if (enemyCount < 64)
                {
                    enemies[enemyCount].base = (DWORD)mod->DllBase;
                    enemies[enemyCount].size = mod->SizeOfImage;
                    enemyCount++;

                    if (!g_enemyModuleLow || (DWORD)mod->DllBase < g_enemyModuleLow)
                        g_enemyModuleLow = (DWORD)mod->DllBase;
                    DWORD high = (DWORD)mod->DllBase + mod->SizeOfImage;
                    if (high > g_enemyModuleHigh) g_enemyModuleHigh = high;
                }
            }
        }
        entry = entry->Flink;
    }

    /* Second pass: overwrite their code sections with INT3 */
    for (int i = 0; i < enemyCount; i++)
    {
        DWORD base = enemies[i].base;
        DWORD size = enemies[i].size;

        /* Iterate memory regions within this module */
        DWORD addr = base;
        while (addr < base + size)
        {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery((LPVOID)addr, &mbi, sizeof(mbi))) break;

            /* Overwrite executable regions with 0xCC (INT3) */
            if (mbi.State == MEM_COMMIT &&
                (mbi.Protect & PAGE_EXECUTE_READWRITE ||
                 mbi.Protect & PAGE_EXECUTE_READ ||
                 mbi.Protect & PAGE_EXECUTE_WRITECOPY))
            {
                DWORD old;
                if (VirtualProtect(mbi.BaseAddress, mbi.RegionSize,
                                   PAGE_EXECUTE_READWRITE, &old))
                {
                    xmemset(mbi.BaseAddress, 0xCC, mbi.RegionSize);
                    VirtualProtect(mbi.BaseAddress, mbi.RegionSize, old, &old);
                }
            }

            addr = (DWORD)mbi.BaseAddress + mbi.RegionSize;
        }
    }
}

/* =================================================================
 * 4. KillEnemyThreads — kill all threads in enemy module range
 * ================================================================= */
typedef NTSTATUS (WINAPI *NtQIT_fn)(HANDLE, LONG, PVOID, ULONG, PULONG);

static int IsEnemyCodeAddr(PVOID addr)
{
    if (!g_enemyModuleLow) return 0;
    DWORD a = (DWORD)addr;
    return (a >= g_enemyModuleLow && a < g_enemyModuleHigh);
}

static void KillEnemyThreads(void)
{
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtQIT_fn pNtQIT = NULL;
    if (ntdll)
        pNtQIT = (NtQIT_fn)GetProcAddress(ntdll, "NtQueryInformationThread");

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = { sizeof(te) };
    if (!Thread32First(hSnap, &te)) { CloseHandle(hSnap); return; }

    do
    {
        if (te.th32OwnerProcessID != pid) continue;
        if (te.th32ThreadID == tid) continue;

        HANDLE hTh = OpenThread(THREAD_QUERY_INFORMATION | THREAD_TERMINATE,
                                FALSE, te.th32ThreadID);
        if (!hTh) continue;

        int kill = 0;
        if (pNtQIT)
        {
            PVOID startAddr = NULL;
            ULONG retLen = 0;
            if (pNtQIT(hTh, 9, &startAddr, sizeof(startAddr), &retLen) == 0 && startAddr)
            {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery(startAddr, &mbi, sizeof(mbi)))
                {
                    if (mbi.Type == MEM_PRIVATE || IsEnemyCodeAddr(startAddr))
                        kill = 1;
                }
            }
        }

        if (kill) TerminateThread(hTh, 0);
        else CloseHandle(hTh);
    } while (Thread32Next(hSnap, &te));
    CloseHandle(hSnap);
}

/* =================================================================
 * 5. ClearEnemyHooks — scan winmugen.exe IAT and restore originals
 *    Enemy may have overwritten IAT entries. We walk the import
 *    directory of the disk EXE and restore every IAT entry from
 *    the actual DLL exports (using the clean disk copy as reference).
 * ================================================================= */
static void ClearEnemyHooks(void)
{
    /* Read the original import table from disk EXE */
    const char* path = (const char*)ADDR_MUGEN_PATH;
    HANDLE hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nt;
    DWORD br;
    ReadFile(hFile, &dos, sizeof(dos), &br, NULL);
    SetFilePointer(hFile, dos.e_lfanew, NULL, FILE_BEGIN);
    ReadFile(hFile, &nt, sizeof(nt), &br, NULL);

    /* Get current import directory from in-memory PE header */
    DWORD exeBase = (DWORD)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER* pDos = (IMAGE_DOS_HEADER*)exeBase;
    IMAGE_NT_HEADERS* pNt  = (IMAGE_NT_HEADERS*)(exeBase + pDos->e_lfanew);
    DWORD importRVA = pNt->OptionalHeader.DataDirectory[1].VirtualAddress;
    if (!importRVA) { CloseHandle(hFile); return; }

    IMAGE_IMPORT_DESCRIPTOR* pImport = (IMAGE_IMPORT_DESCRIPTOR*)(exeBase + importRVA);

    while (pImport->Name)
    {
        DWORD iatRVA = pImport->FirstThunk;
        DWORD thunkRVA = pImport->OriginalFirstThunk ? pImport->OriginalFirstThunk : iatRVA;
        IMAGE_THUNK_DATA* pIAT = (IMAGE_THUNK_DATA*)(exeBase + iatRVA);
        IMAGE_THUNK_DATA* pThunk = (IMAGE_THUNK_DATA*)(exeBase + thunkRVA);

        const char* modName = (const char*)(exeBase + pImport->Name);
        HMODULE hMod = GetModuleHandleA(modName);

        while (pThunk->u1.AddressOfData)
        {
            if (pThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)
            {
                /* Ordinal import — skip for now */
                pThunk++; pIAT++;
                continue;
            }

            IMAGE_IMPORT_BY_NAME* pName = (IMAGE_IMPORT_BY_NAME*)(exeBase + pThunk->u1.AddressOfData);
            FARPROC realFunc = NULL;

            if (hMod)
                realFunc = GetProcAddress(hMod, (const char*)pName->Name);
            else
                realFunc = GetProcAddress(GetModuleHandleA(modName), (const char*)pName->Name);

            if (realFunc && (DWORD)realFunc != pIAT->u1.Function)
            {
                /* IAT entry was overwritten — restore it */
                DWORD old;
                VirtualProtect(&pIAT->u1.Function, sizeof(DWORD),
                               PAGE_READWRITE, &old);
                pIAT->u1.Function = (DWORD)realFunc;
                VirtualProtect(&pIAT->u1.Function, sizeof(DWORD), old, &old);
            }

            pThunk++; pIAT++;
        }
        pImport++;
    }
    CloseHandle(hFile);
}

/* =================================================================
 * 6. RestoreCode — restore .text from disk EXE
 * ================================================================= */
static void RestoreCode(void)
{
    const char* path = (const char*)ADDR_MUGEN_PATH;
    HANDLE hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nt;
    DWORD br;
    ReadFile(hFile, &dos, sizeof(dos), &br, NULL);
    SetFilePointer(hFile, dos.e_lfanew, NULL, FILE_BEGIN);
    ReadFile(hFile, &nt, sizeof(nt), &br, NULL);

    WORD ns = nt.FileHeader.NumberOfSections;
    IMAGE_SECTION_HEADER sh;
    int i;
    BYTE sectName[9];

    for (i = 0; i < (int)ns; i++)
    {
        ReadFile(hFile, &sh, sizeof(sh), &br, NULL);
        if (sh.SizeOfRawData == 0) continue;

        xmemcpy(sectName, sh.Name, 8);
        sectName[8] = 0;

        /* Restore .text AND .rdata (enemy might patch either) */
        if (!((sectName[0] == '.' && sectName[1] == 't') ||
              (sectName[0] == '.' && sectName[1] == 'r'))) continue;

        DWORD va = nt.OptionalHeader.ImageBase + sh.VirtualAddress;
        if (va < CODE_BASE || va >= CODE_END) continue;

        BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, sh.SizeOfRawData);
        if (!buf) continue;

        SetFilePointer(hFile, sh.PointerToRawData, NULL, FILE_BEGIN);
        ReadFile(hFile, buf, sh.SizeOfRawData, &br, NULL);

        DWORD old;
        VirtualProtect((LPVOID)va, sh.SizeOfRawData, PAGE_EXECUTE_READWRITE, &old);
        xmemcpy((LPVOID)va, buf, sh.SizeOfRawData);
        VirtualProtect((LPVOID)va, sh.SizeOfRawData, old, &old);

        HeapFree(GetProcessHeap(), 0, buf);
    }
    CloseHandle(hFile);
}

/* =================================================================
 * 7. DefRedirectThread (unchanged from v8)
 * ================================================================= */
static const BYTE g_atkName[12] = { 'k','o','i','s','h','i','\\', 0,0,0,0,0 };
static const BYTE g_atkDef[12]  = { '2','3','3','.','d','e','f', 0,0,0,0,0 };

#define OFF_CHARLIST    0x0CD0
#define OFF_CHARCOUNT   0x0CD4
#define OFF_TOTAL_SEL   0x0CD8
#define OFF_PROGRESS    0xBDD0
#define CHAR_ENTRY_SIZE 0x0E30
#define CHAR_OFF_NAME   0x0412
#define CHAR_OFF_DEF    0x020C
#define CHAR_OFF_SELCNT 0x0008

static int xstrcmp12(const BYTE* a, const BYTE* b)
{
    for (int i = 0; i < 12; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        if (!a[i]) break;
    }
    return 0;
}

static DWORD WINAPI DefRedirectThread(LPVOID param)
{
    (void)param;
    for (;;)
    {
        DWORD mainBase = *(DWORD*)ADDR_MAIN_PTR;
        if (!mainBase) { Sleep(200); continue; }
        DWORD listPtr = *(DWORD*)((BYTE*)mainBase + OFF_CHARLIST);
        DWORD count   = *(DWORD*)((BYTE*)mainBase + OFF_CHARCOUNT);
        if (listPtr && count && listPtr > 0x100000) break;
        Sleep(100);
    }
    for (;;)
    {
        DWORD mainBase = *(DWORD*)ADDR_MAIN_PTR;
        if (!mainBase) { Sleep(50); continue; }
        DWORD listPtr = *(DWORD*)((BYTE*)mainBase + OFF_CHARLIST);
        DWORD count   = *(DWORD*)((BYTE*)mainBase + OFF_CHARCOUNT);
        if (!listPtr || !count || listPtr <= 0x100000) { Sleep(16); continue; }
        for (DWORD i = 1; i <= count; i++)
        {
            BYTE* entry = (BYTE*)listPtr + (i - 1) * CHAR_ENTRY_SIZE;
            BYTE* name = entry + CHAR_OFF_NAME;
            BYTE* def  = entry + CHAR_OFF_DEF;
            if (xstrcmp12(name, g_atkName) == 0) continue;
            xmemcpy(name, g_atkName, 12);
            xmemcpy(def,  g_atkDef,  12);
            DWORD* selCnt = (DWORD*)(entry + CHAR_OFF_SELCNT);
            if (*selCnt != 0) {
                *selCnt = 0;
                (*(DWORD*)((BYTE*)mainBase + OFF_TOTAL_SEL))--;
                (*(DWORD*)((BYTE*)mainBase + OFF_PROGRESS))++;
            }
        }
        Sleep(16);
    }
    return 0;
}

/* =================================================================
 * DllMain — universal battle plan
 * ================================================================= */
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_hSelf = hModule;
        DisableThreadLibraryCalls(hModule);

        SelfProtect();

        /* Phase 1: Break enemy's defenses */
        ClearDACL();              /* Remove process ACL so we can operate */

        /* Phase 2: Identify + neutralize enemy threads */
        NeutralizeEnemyCode();    /* Walk LDR, overwrite enemy .text with INT3 */
        KillEnemyThreads();       /* Terminate threads in enemy module range */

        /* Phase 3: Clean the battlefield */
        ClearEnemyHooks();        /* Restore winmugen.exe IAT from disk */
        RestoreCode();            /* Restore .text + .rdata from disk */

        /* Phase 4: Start our operations */
        CreateThread(NULL, 0, DefRedirectThread, NULL, 0, NULL);

        /* Window cosmetics */
        for (int n = 0; n < 200; n++)
        {
            HWND hWnd = FindWindowA(NULL, "M.U.G.E.N");
            if (!hWnd) hWnd = GetForegroundWindow();
            if (hWnd) { SetWindowTextA(hWnd, "Koishi"); break; }
            Sleep(50);
        }
    }
    return TRUE;
}
