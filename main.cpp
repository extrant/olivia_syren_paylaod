/*
 * payload.dll - MUGEN defense DLL (v22 - safe hooks only)
 * IDA: MUGEN loads char DLLs via LoadLibraryA + GetProcAddress("winampGetInModule2").
 * CNS parser sub_46AA60: AssertSpecial "flag=" no length check -> stack overflow.
 *
 * Safe hooks (no MUGEN interference):
 *   LoadLibraryA/W/ExA/ExW + LdrLoadDll -- block \chars\ DLLs (except self)
 *   CreateRemoteThread -- always block
 *   CreateProcessA/W + NtCreateUserProcess -- always block
 *   TerminateProcess -- block self-kill
 *   NtTerminateThread + TerminateThread -> protect watchdog
 *   NtOpenThread -> protect watchdog
 *   NtWriteVirtualMemory -> block writes to MUGEN .text only (not data)
 *
 * Watchdog: Sleep(16) restore .text + kill MEM_PRIVATE threads + fix T32F
 */

#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

#define ADDR_MAIN_PTR     0x004B5B4C
#define ADDR_MUGEN_PATH   0x004B663C
#define CODE_BASE         0x00400000
#define CODE_END          0x0049EFD0
#define DATA_GUARD_START  0x004B5000
#define DATA_GUARD_END    0x004B7000

static HMODULE  g_hSelf;
static char     g_szSelfPath[MAX_PATH];
static DWORD    g_watchdogTID    = 0;
static DWORD    g_selfTID        = 0;
static DWORD    g_T32F_Addr      = 0;
static BYTE     g_T32F_Bytes[32] = {0};

typedef struct { const char* dll; const char* fn; BYTE orig[5]; PVOID tramp; } HK;
#define NH 21
static HK  g_hk[NH];
static int g_nh;

static void xmc(void* d, const void* s, DWORD n){char*D=(char*)d;const char*S=(const char*)s;while(n--)*D++=*S++;}
static int  xcmp(const void* a, const void* b, DWORD n){const BYTE*A=(const BYTE*)a;const BYTE*B=(const BYTE*)b;while(n--){if(*A!=*B)return*A-*B;A++;B++;}return 0;}
static int  xstricmp(const char* a, const char* b){while(*a&&*b){char ca=*a,cb=*b;if(ca>='A'&&ca<='Z')ca+=32;if(cb>='A'&&cb<='Z')cb+=32;if(ca!=cb)return ca-cb;a++;b++;}return*a-*b;}
static int  HasChars(const char* p){for(;*p;p++)if((*p=='\\'||*p=='/')&&(p[1]=='c'||p[1]=='C')&&(p[2]=='h'||p[2]=='H')&&(p[3]=='a'||p[3]=='A')&&(p[4]=='r'||p[4]=='R')&&(p[5]=='s'||p[5]=='S')&&(p[6]=='\\'||p[6]=='/'))return 1;return 0;}

static int  IsSelf(const char* p){const char* n=p;for(;*p;p++)if(*p=='\\'||*p=='/')n=p+1;return xstricmp(n,"syren.dll")==0;}
extern "C" void* memcpy(void* d,const void* s,size_t n){char*D=(char*)d;const char*S=(const char*)s;while(n--)*D++=*S++;return d;}
extern "C" void* memset(void* d,int v,size_t n){char*D=(char*)d;while(n--)*D++=(char)v;return d;}

static PVOID AllocNear(PVOID t){for(int a=0;a<512;a++){DWORD b=((DWORD)t&0xFFFF0000)-(a<<16);if(b<0x10000)break;PVOID m=VirtualAlloc((PVOID)b,64,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(m)return m;}return VirtualAlloc(NULL,64,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);}
static void AddHook(const char* dll,const char* fn,PVOID hook){if(g_nh>=NH)return;HMODULE h=GetModuleHandleA(dll);if(!h)return;PVOID tgt=GetProcAddress(h,fn);if(!tgt)return;HK*H=&g_hk[g_nh];H->dll=dll;H->fn=fn;xmc(H->orig,tgt,5);PVOID tr=AllocNear(tgt);if(!tr)return;BYTE*p=(BYTE*)tr;xmc(p,H->orig,5);p[5]=0xE9;*(DWORD*)(p+6)=(DWORD)tgt+5-(DWORD)tr-10;H->tramp=tr;DWORD old;if(!VirtualProtect(tgt,5,PAGE_EXECUTE_READWRITE,&old))return;p=(BYTE*)tgt;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)hook-(DWORD)tgt-5;VirtualProtect(tgt,5,old,&old);g_nh++;}
static PVOID T(int i){return(i<g_nh)?g_hk[i].tramp:NULL;}

/* 0 */ typedef HMODULE(WINAPI*LLA_t)(const char*);
static HMODULE WINAPI LLA_Hk(const char* n){if(n&&HasChars(n)&&!IsSelf(n))return NULL;return((LLA_t)T(0))(n);}
/* 1 */ typedef HMODULE(WINAPI*LLW_t)(const WCHAR*);
static HMODULE WINAPI LLW_Hk(const WCHAR* n){if(n){char b[260];int i;for(i=0;i<259&&n[i];i++)b[i]=(char)n[i];b[i]=0;if(HasChars(b)&&!IsSelf(b))return NULL;}return((LLW_t)T(1))(n);}
/* 2 */ typedef HMODULE(WINAPI*LLEA_t)(const char*,HANDLE,DWORD);
static HMODULE WINAPI LLEA_Hk(const char* n,HANDLE f,DWORD fl){if(n&&HasChars(n)&&!IsSelf(n))return NULL;return((LLEA_t)T(2))(n,f,fl);}
/* 3 */ typedef HMODULE(WINAPI*LLEW_t)(const WCHAR*,HANDLE,DWORD);
static HMODULE WINAPI LLEW_Hk(const WCHAR* n,HANDLE f,DWORD fl){if(n){char b[260];int i;for(i=0;i<259&&n[i];i++)b[i]=(char)n[i];b[i]=0;if(HasChars(b)&&!IsSelf(b))return NULL;}return((LLEW_t)T(3))(n,f,fl);}
/* 4 */ typedef NTSTATUS(WINAPI*LLD_t)(PWSTR,PULONG,PUNICODE_STRING,PHANDLE);
static NTSTATUS WINAPI LLD_Hk(PWSTR pw,PULONG fl,PUNICODE_STRING nm,PHANDLE hm){if(nm&&nm->Buffer){char b[260];int i;for(i=0;i<259&&i<(int)(nm->Length/2)&&nm->Buffer[i];i++)b[i]=(char)nm->Buffer[i];b[i]=0;if(HasChars(b)&&!IsSelf(b))return 0xC0000022;}return((LLD_t)T(4))(pw,fl,nm,hm);}
/* 5 */ typedef HANDLE(WINAPI*CRT_t)(HANDLE,LPSECURITY_ATTRIBUTES,SIZE_T,LPTHREAD_START_ROUTINE,PVOID,DWORD,LPDWORD);
static HANDLE WINAPI CRT_Hk(HANDLE a,LPSECURITY_ATTRIBUTES b,SIZE_T c,LPTHREAD_START_ROUTINE d,PVOID e,DWORD f,LPDWORD g){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;SetLastError(5);return NULL;}
/* 6 */ typedef BOOL(WINAPI*CPA_t)(const char*,char*,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,PVOID,const char*,LPSTARTUPINFOA,LPPROCESS_INFORMATION);
static BOOL WINAPI CPA_Hk(const char*a,char*b,LPSECURITY_ATTRIBUTES c,LPSECURITY_ATTRIBUTES d,BOOL e,DWORD f,PVOID g,const char*h,LPSTARTUPINFOA i,LPPROCESS_INFORMATION j){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;SetLastError(5);return FALSE;}
/* 7 */ typedef BOOL(WINAPI*CPW_t)(const WCHAR*,WCHAR*,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,PVOID,const WCHAR*,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
static BOOL WINAPI CPW_Hk(const WCHAR*a,WCHAR*b,LPSECURITY_ATTRIBUTES c,LPSECURITY_ATTRIBUTES d,BOOL e,DWORD f,PVOID g,const WCHAR*h,LPSTARTUPINFOW i,LPPROCESS_INFORMATION j){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;SetLastError(5);return FALSE;}
/* 8 */ typedef NTSTATUS(WINAPI*NCUP_t)(PHANDLE,PHANDLE,ACCESS_MASK,ACCESS_MASK,PVOID,PVOID,ULONG,ULONG,PVOID,PVOID,PVOID);
static NTSTATUS WINAPI NCUP_Hk(PHANDLE a,PHANDLE b,ACCESS_MASK c,ACCESS_MASK d,PVOID e,PVOID f,ULONG g,ULONG h,PVOID i,PVOID j,PVOID k){(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j;(void)k;return 0xC0000022;}
/* 9 */ typedef BOOL(WINAPI*TP_t)(HANDLE,UINT);
static BOOL WINAPI TP_Hk(HANDLE h,UINT c){if(h==(HANDLE)-1||h==0){(void)c;return TRUE;}return((TP_t)T(9))(h,c);}
/*10 */ typedef NTSTATUS(WINAPI*NTT_t)(HANDLE,NTSTATUS);
static NTSTATUS WINAPI NTT_Hk(HANDLE h,NTSTATUS s){if(g_watchdogTID&&GetThreadId(h)==g_watchdogTID)return 0xC0000022;return((NTT_t)T(10))(h,s);}
/*11 */ typedef BOOL(WINAPI*TT_t)(HANDLE,DWORD);
static BOOL WINAPI TT_Hk(HANDLE h,DWORD c){if(g_watchdogTID&&GetThreadId(h)==g_watchdogTID){(void)c;return TRUE;}return((TT_t)T(11))(h,c);}
/*12 */ typedef NTSTATUS(WINAPI*NOT_t)(PHANDLE,ACCESS_MASK,PVOID,HANDLE);
static NTSTATUS WINAPI NOT_Hk(PHANDLE h,ACCESS_MASK a,PVOID o,HANDLE cid){if(g_watchdogTID&&cid){DWORD*p=(DWORD*)cid;if(p[1]==g_watchdogTID)return 0xC0000022;}return((NOT_t)T(12))(h,a,o,cid);}
/*13 */ typedef NTSTATUS(WINAPI*NWVM_t)(HANDLE,PVOID,PVOID,SIZE_T,PSIZE_T);
static NTSTATUS WINAPI NWVM_Hk(HANDLE pr,PVOID addr,PVOID buf,SIZE_T sz,PSIZE_T wr){DWORD a=(DWORD)addr;if(a>=CODE_BASE&&a<CODE_END)return 0xC0000022;if(a>=DATA_GUARD_START&&a<DATA_GUARD_END)return 0xC0000022;return((NWVM_t)T(13))(pr,addr,buf,sz,wr);}
/*14 */ typedef HANDLE(WINAPI*OP_t)(DWORD,BOOL,DWORD);
static HANDLE WINAPI OP_Hk(DWORD access,BOOL inherit,DWORD pid){
    DWORD self=GetCurrentProcessId();
    if(pid!=self&&(access&(PROCESS_VM_WRITE|PROCESS_VM_OPERATION|PROCESS_CREATE_THREAD|PROCESS_VM_READ))){
        SetLastError(5);return NULL;
    }
    return((OP_t)T(14))(access,inherit,pid);
}

static void InstallAllHooks(void){
    AddHook("kernel32.dll","LoadLibraryA",         (PVOID)LLA_Hk);
    AddHook("kernel32.dll","LoadLibraryW",         (PVOID)LLW_Hk);
    AddHook("kernel32.dll","LoadLibraryExA",       (PVOID)LLEA_Hk);
    AddHook("kernel32.dll","LoadLibraryExW",       (PVOID)LLEW_Hk);
    AddHook("ntdll.dll",   "LdrLoadDll",           (PVOID)LLD_Hk);
    AddHook("kernel32.dll","CreateRemoteThread",   (PVOID)CRT_Hk);
    AddHook("kernel32.dll","CreateProcessA",       (PVOID)CPA_Hk);
    AddHook("kernel32.dll","CreateProcessW",       (PVOID)CPW_Hk);
    AddHook("ntdll.dll",   "NtCreateUserProcess",  (PVOID)NCUP_Hk);
    AddHook("kernel32.dll","TerminateProcess",     (PVOID)TP_Hk);
    AddHook("ntdll.dll",   "NtTerminateThread",    (PVOID)NTT_Hk);
    AddHook("kernel32.dll","TerminateThread",      (PVOID)TT_Hk);
    AddHook("ntdll.dll",   "NtOpenThread",         (PVOID)NOT_Hk);
    AddHook("ntdll.dll",   "NtWriteVirtualMemory", (PVOID)NWVM_Hk);
    AddHook("kernel32.dll","OpenProcess",           (PVOID)OP_Hk);
    }

static void UnpatchKernel32(void){
    HMODULE hk=GetModuleHandleA("kernel32.dll");if(!hk)return;
    char p[MAX_PATH];GetModuleFileNameA(hk,p,MAX_PATH);
    HANDLE f=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(f==INVALID_HANDLE_VALUE)return;
    IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS nt;DWORD br;
    ReadFile(f,&dos,sizeof(dos),&br,NULL);SetFilePointer(f,dos.e_lfanew,NULL,FILE_BEGIN);
    ReadFile(f,&nt,sizeof(nt),&br,NULL);
    DWORD xrva=nt.OptionalHeader.DataDirectory[0].VirtualAddress;
    SetFilePointer(f,xrva,NULL,FILE_BEGIN);
    IMAGE_EXPORT_DIRECTORY ed;ReadFile(f,&ed,sizeof(ed),&br,NULL);
    DWORD*nr=(DWORD*)HeapAlloc(GetProcessHeap(),0,ed.NumberOfNames*4);
    WORD*ox=(WORD*)HeapAlloc(GetProcessHeap(),0,ed.NumberOfNames*2);
    DWORD*fr=(DWORD*)HeapAlloc(GetProcessHeap(),0,ed.NumberOfFunctions*4);
    if(!nr||!ox||!fr)goto cl;
    SetFilePointer(f,ed.AddressOfNames,NULL,FILE_BEGIN);ReadFile(f,nr,ed.NumberOfNames*4,&br,NULL);
    SetFilePointer(f,ed.AddressOfNameOrdinals,NULL,FILE_BEGIN);ReadFile(f,ox,ed.NumberOfNames*2,&br,NULL);
    SetFilePointer(f,ed.AddressOfFunctions,NULL,FILE_BEGIN);ReadFile(f,fr,ed.NumberOfFunctions*4,&br,NULL);
    char nb[64];DWORD t32r=0;
    for(DWORD i=0;i<ed.NumberOfNames;i++){SetFilePointer(f,nr[i],NULL,FILE_BEGIN);ReadFile(f,nb,sizeof(nb)-1,&br,NULL);nb[br]=0;if(xstricmp(nb,"Thread32First")==0){t32r=fr[ox[i]];break;}}
    if(t32r){SetFilePointer(f,t32r,NULL,FILE_BEGIN);ReadFile(f,g_T32F_Bytes,sizeof(g_T32F_Bytes),&br,NULL);FARPROC t32f=GetProcAddress(hk,"Thread32First");if(t32f){g_T32F_Addr=(DWORD)t32f;DWORD old;VirtualProtect(t32f,32,PAGE_EXECUTE_READWRITE,&old);xmc(t32f,g_T32F_Bytes,32);VirtualProtect(t32f,32,old,&old);}}
cl: if(nr)HeapFree(GetProcessHeap(),0,nr);if(ox)HeapFree(GetProcessHeap(),0,ox);if(fr)HeapFree(GetProcessHeap(),0,fr);CloseHandle(f);
}

/* ---- force TIME UP win screen ---- */
#define ADDR_KO_PATCH     0x0041F8E3  /* change "mov [ecx+BC38],1" to 3 (TimeOver) */
#define OFF_ROUNDSTATE    0x0000BC30
#define OFF_WINSIDE       0x0000BC34
#define OFF_WINTYPE       0x0000BC38
#define OFF_TIMER         0x0000BC40
#define OFF_NAME_PTR      0x0000B650
#define OFF_INFO_BASE     0x0000B750
static const char g_SelfName[]="syren";
static int g_OurSide=0;

static void ForceTimeUp(void){
    DWORD base=*(DWORD*)ADDR_MAIN_PTR;
    if(!base||base<0x10000)return;
    /* detect our side */
    if(!g_OurSide){
        for(int idx=1;idx<=2;idx++){
            DWORD np=*(DWORD*)(base+idx*4+OFF_NAME_PTR);
            if(!np||np<0x10000)continue;
            const char*cn=(const char*)np;const char*sn=g_SelfName;
            while(*sn&&*cn&&*sn==*cn){sn++;cn++;}if(!*sn){g_OurSide=idx;break;}
        }
    }
    if(!g_OurSide)return;
    /* Only activate during actual fight (roundstate==2), not during loading */
    if(*(DWORD*)(base+OFF_ROUNDSTATE)!=2)return;
    DWORD old;
    VirtualProtect((PVOID)(base+OFF_WINSIDE),12,PAGE_READWRITE,&old);
    *(DWORD*)(base+OFF_WINSIDE)=g_OurSide;
    *(DWORD*)(base+OFF_WINTYPE)=3;
    *(DWORD*)(base+OFF_TIMER)=0;
    VirtualProtect((PVOID)(base+OFF_WINSIDE),12,old,&old);
    /* Also guard win counters from memory writes (Seija sub_100016C0) */
    DWORD old2;
    VirtualProtect((PVOID)(base+0xBC00),0x50,PAGE_READWRITE,&old2);
    if(g_OurSide==1){*(DWORD*)(base+0xBC08)=14;*(DWORD*)(base+0xBC0C)=0;}
    else           {*(DWORD*)(base+0xBC08)=0; *(DWORD*)(base+0xBC0C)=14;}
    VirtualProtect((PVOID)(base+0xBC00),0x50,old2,&old2);
}

static void RestoreAndInject(void){
    const char* path=(const char*)ADDR_MUGEN_PATH;
    HANDLE hFile=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(hFile==INVALID_HANDLE_VALUE)return;
    IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS nt;DWORD br;
    ReadFile(hFile,&dos,sizeof(dos),&br,NULL);SetFilePointer(hFile,dos.e_lfanew,NULL,FILE_BEGIN);
    ReadFile(hFile,&nt,sizeof(nt),&br,NULL);
    WORD ns=nt.FileHeader.NumberOfSections;IMAGE_SECTION_HEADER sh;BYTE sn[9];
    for(int i=0;i<(int)ns;i++){ReadFile(hFile,&sh,sizeof(sh),&br,NULL);if(sh.SizeOfRawData==0)continue;xmc(sn,sh.Name,8);sn[8]=0;if(sn[0]!='.'||sn[1]!='t')continue;DWORD va=nt.OptionalHeader.ImageBase+sh.VirtualAddress;if(va<CODE_BASE||va>=CODE_END)continue;BYTE*buf=(BYTE*)HeapAlloc(GetProcessHeap(),0,sh.SizeOfRawData);if(!buf)continue;SetFilePointer(hFile,sh.PointerToRawData,NULL,FILE_BEGIN);ReadFile(hFile,buf,sh.SizeOfRawData,&br,NULL);DWORD old;VirtualProtect((PVOID)va,sh.SizeOfRawData,PAGE_EXECUTE_READWRITE,&old);xmc((PVOID)va,buf,sh.SizeOfRawData);if(ADDR_KO_PATCH>=va&&ADDR_KO_PATCH<va+sh.SizeOfRawData){BYTE v3=3;xmc((PVOID)ADDR_KO_PATCH,&v3,1);}VirtualProtect((PVOID)va,sh.SizeOfRawData,old,&old);HeapFree(GetProcessHeap(),0,buf);}
    CloseHandle(hFile);
}

typedef NTSTATUS(WINAPI*NtQIT_t)(HANDLE,LONG,PVOID,ULONG,PULONG);
static void KillEnemyThreads(void){
    DWORD pid=GetCurrentProcessId(),tid=GetCurrentThreadId();
    HMODULE nd=GetModuleHandleA("ntdll.dll");NtQIT_t pQ=nd?(NtQIT_t)GetProcAddress(nd,"NtQueryInformationThread"):NULL;
    HANDLE hSnap=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);if(hSnap==INVALID_HANDLE_VALUE)return;
    THREADENTRY32 te={sizeof(te)};if(!Thread32First(hSnap,&te)){CloseHandle(hSnap);return;}
    do{if(te.th32OwnerProcessID!=pid||te.th32ThreadID==tid)continue;if(g_watchdogTID&&te.th32ThreadID==g_watchdogTID)continue;HANDLE hTh=OpenThread(THREAD_QUERY_INFORMATION|THREAD_TERMINATE,FALSE,te.th32ThreadID);if(!hTh)continue;int kill=0;if(pQ){PVOID sa=NULL;ULONG rl=0;if(pQ(hTh,9,&sa,sizeof(sa),&rl)==0&&sa){MEMORY_BASIC_INFORMATION mbi;if(VirtualQuery(sa,&mbi,sizeof(mbi))&&mbi.Type==MEM_PRIVATE)kill=1;}}if(kill)TerminateThread(hTh,0);CloseHandle(hTh);}while(Thread32Next(hSnap,&te));
    CloseHandle(hSnap);
}

/* ---- scan enemy DLL .data for thread handles → TerminateThread → FreeLibrary ---- */
typedef DWORD(WINAPI*GTI_t)(HANDLE);
static BOOL g_EnemyKilled[128]={0};
static void ScanAndKillEnemyDlls(void){
    MODULEENTRY32 me={sizeof(me)};
    HANDLE hs=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetCurrentProcessId());
    if(hs==INVALID_HANDLE_VALUE)return;
    HMODULE k32=GetModuleHandleA("kernel32.dll");
    GTI_t pGTI=k32?(GTI_t)GetProcAddress(k32,"GetThreadId"):NULL;
    if(!pGTI){CloseHandle(hs);return;}
    if(Module32First(hs,&me)){
        do{
            if(HasChars(me.szExePath) && !IsSelf(me.szExePath)){
                DWORD base=(DWORD)me.modBaseAddr;
                int slot=((base>>12)&0x7F);
                if(g_EnemyKilled[slot]==(BYTE)(base>>20))continue;
                IMAGE_DOS_HEADER*dos=(IMAGE_DOS_HEADER*)base;
                if(dos->e_magic!=IMAGE_DOS_SIGNATURE)continue;
                IMAGE_NT_HEADERS*nt=(IMAGE_NT_HEADERS*)(base+dos->e_lfanew);
                if(nt->Signature!=IMAGE_NT_SIGNATURE)continue;
                WORD ns=nt->FileHeader.NumberOfSections;
                IMAGE_SECTION_HEADER*sh=(IMAGE_SECTION_HEADER*)((BYTE*)&nt->OptionalHeader+nt->FileHeader.SizeOfOptionalHeader);
                for(int i=0;i<ns;i++){
                    if(!(sh[i].Characteristics&IMAGE_SCN_MEM_WRITE))continue;
                    if(sh[i].Characteristics&IMAGE_SCN_MEM_EXECUTE)continue;
                    DWORD va=base+sh[i].VirtualAddress;
                    DWORD sz=sh[i].Misc.VirtualSize;
                    if(sz>0x10000)sz=0x10000;
                    DWORD*dw=(DWORD*)va;
                    DWORD n=sz/4;
                    for(DWORD j=0;j<n;j++){
                        DWORD h=dw[j];
                        if(h<0x10||h==0xFFFFFFFF)continue;
                        DWORD tid=pGTI((HANDLE)h);
                        if(tid&&tid!=GetCurrentThreadId()&&tid!=g_watchdogTID&&tid!=g_selfTID){
                            TerminateThread((HANDLE)h,0);
                        }
                    }
                }
                /* FreeLibrary removed - too dangerous: MUGEN may have return addresses in enemy DLL */
                g_EnemyKilled[slot]=(BYTE)(base>>20);
            }
        }while(Module32Next(hs,&me));
    }
    CloseHandle(hs);
}
static DWORD WINAPI Watchdog(LPVOID p){(void)p;for(;;){KillEnemyThreads();ScanAndKillEnemyDlls();ForceTimeUp();RestoreAndInject();if(g_T32F_Addr&&g_T32F_Bytes[0]){if(xcmp((void*)g_T32F_Addr,g_T32F_Bytes,11)!=0){DWORD old;VirtualProtect((PVOID)g_T32F_Addr,32,PAGE_EXECUTE_READWRITE,&old);xmc((PVOID)g_T32F_Addr,g_T32F_Bytes,32);VirtualProtect((PVOID)g_T32F_Addr,32,old,&old);}}Sleep(1);}return 0;}

/* =================================================================
 * 4. DEF redirect + force fight — 选人界面DEF指向改 & 跳过VS直接对局
 *
 *    Thread-based: runs every frame during select screen (roundstate==1).
 *    Iterates the in-memory select.def character list and overwrites
 *    non-koishi entries to point at koishi's DEF.  When all slots are
 *    filled with koishi and the player selects, ForceFight sets
 *    roundstate=2 to skip the VS screen.
 *
 *    Offsets derived from S溢出DEF指向改原理.txt + validated in IDA.
 * ================================================================= */
/* tiny memcpy (custom, no CRT needed) */
static void xmemcpy(void* d, const void* s, DWORD n)
{
    char* dst = (char*)d;
    const char* src = (const char*)s;
    while (n--) *dst++ = *src++;
}

/* ---- attacker character name (folder name as stored in memory, incl. trailing '\\') ---- */
static const BYTE g_atkName[12] = {
    's','y','r','e','n','\\', 0,0,0,0,0,0
};

/* ---- DEF filename to redirect to ---- */
static const BYTE g_atkDef[12] = {
    '2','3','3','.','d','e','f', 0,0,0,0,0
};

/* Select-def character list offsets from mainBase */
#define OFF_CHARLIST    0x0CD0
#define OFF_CHARCOUNT   0x0CD4
#define OFF_TOTAL_SEL   0x0CD8
#define OFF_PROGRESS    0xBDD0

/* Character entry: N * 0xE30 from listPtr (no header) */
#define CHAR_ENTRY_SIZE 0x0E30
#define CHAR_OFF_NAME   0x0412   /* folder name (12 bytes) */
#define CHAR_OFF_DEF    0x020C   /* DEF filename (12 bytes) */
#define CHAR_OFF_SELCNT 0x0008   /* selection count (DWORD) */

/* ---- tiny string compare (no CRT) ---- */
static int xstrcmp12(const BYTE* a, const BYTE* b)
{
    int i;
    for (i = 0; i < 12; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        if (!a[i]) break;
    }
    return 0;
}

static DWORD WINAPI DefRedirectThread(LPVOID param)
{
    (void)param;

    /* Wait until character list is populated */
    for (;;)
    {
        DWORD mainBase = *(DWORD*)ADDR_MAIN_PTR;
        if (!mainBase) { Sleep(200); continue; }
        DWORD listPtr = *(DWORD*)((BYTE*)mainBase + OFF_CHARLIST);
        DWORD count   = *(DWORD*)((BYTE*)mainBase + OFF_CHARCOUNT);
        if (listPtr && count && listPtr > 0x100000) break;
        Sleep(100);
    }

    /* Per-frame: redirect all non-koishi characters */
    for (;;)
    {
        DWORD mainBase = *(DWORD*)ADDR_MAIN_PTR;
        if (!mainBase) { Sleep(50); continue; }

        /* ---- read character list ---- */
        DWORD listPtr = *(DWORD*)((BYTE*)mainBase + OFF_CHARLIST);
        DWORD count   = *(DWORD*)((BYTE*)mainBase + OFF_CHARCOUNT);
        if (!listPtr || !count || listPtr <= 0x100000) { Sleep(16); continue; }

        /* ---- iterate all characters (1-indexed) ---- */
        DWORD i;
        for (i = 1; i <= count; i++)
        {
            /* entry = listPtr + (i-1) * 0xE30  (no header!) */
            BYTE* entry = (BYTE*)listPtr
                        + (i - 1) * CHAR_ENTRY_SIZE;

            BYTE* name = entry + CHAR_OFF_NAME;
            BYTE* def  = entry + CHAR_OFF_DEF;

            /* check if this is our character */
            if (xstrcmp12(name, g_atkName) == 0)
                continue;  /* skip — don't redirect ourselves */

            /* overwrite name + DEF path */
            xmemcpy(name, g_atkName, 12);
            xmemcpy(def,  g_atkDef,  12);

            /* deselect this slot */
            DWORD* selCnt = (DWORD*)(entry + CHAR_OFF_SELCNT);
            if (*selCnt != 0)
            {
                *selCnt = 0;
                (*(DWORD*)((BYTE*)mainBase + OFF_TOTAL_SEL))--;
                (*(DWORD*)((BYTE*)mainBase + OFF_PROGRESS))++;
            }
        }

        Sleep(16);
    }
    return 0;
}

static LONG WINAPI SilentFilter(PEXCEPTION_POINTERS ep){
    (void)ep;
    return EXCEPTION_EXECUTE_HANDLER;
}
BOOL APIENTRY DllMain(HMODULE hMod,DWORD reason,PVOID reserved){
    (void)reserved;
    if(reason==DLL_PROCESS_ATTACH){g_hSelf=hMod;DisableThreadLibraryCalls(hMod);
        g_selfTID=GetCurrentThreadId();
        SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
        SetUnhandledExceptionFilter(SilentFilter);
        GetModuleFileNameA(g_hSelf,g_szSelfPath,MAX_PATH);LoadLibraryA(g_szSelfPath);LoadLibraryA(g_szSelfPath);
        InstallAllHooks();UnpatchKernel32();KillEnemyThreads();RestoreAndInject();
        HANDLE hW=CreateThread(NULL,0,Watchdog,NULL,0,NULL);if(hW){g_watchdogTID=GetThreadId(hW);CloseHandle(hW);}
        CreateThread(NULL,0,DefRedirectThread,NULL,0,NULL);
        for(int n=0;n<200;n++){HWND hw=FindWindowA(NULL,"M.U.G.E.N");if(!hw)hw=GetForegroundWindow();if(hw){SetWindowTextA(hw,"Olivia Syren");break;}Sleep(50);}}
    return TRUE;
}
