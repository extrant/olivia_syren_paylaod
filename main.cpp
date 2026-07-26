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
static char     g_cleanImagePath[MAX_PATH] = {0};
static volatile LONG g_restartAttempted = 0;
static volatile DWORD g_restartCreateTID = 0;

typedef struct { const char* dll; const char* fn; BYTE orig[5]; PVOID tramp; } HK;
#define NH 21
static HK  g_hk[NH];
static int g_nh;

static void xmc(void* d, const void* s, DWORD n){char*D=(char*)d;const char*S=(const char*)s;while(n--)*D++=*S++;}
static int  xcmp(const void* a, const void* b, DWORD n){const BYTE*A=(const BYTE*)a;const BYTE*B=(const BYTE*)b;while(n--){if(*A!=*B)return*A-*B;A++;B++;}return 0;}
static int  xstricmp(const char* a, const char* b){while(*a&&*b){char ca=*a,cb=*b;if(ca>='A'&&ca<='Z')ca+=32;if(cb>='A'&&cb<='Z')cb+=32;if(ca!=cb)return ca-cb;a++;b++;}return*a-*b;}
static int  HasChars(const char* p){for(;*p;p++)if((*p=='\\'||*p=='/')&&(p[1]=='c'||p[1]=='C')&&(p[2]=='h'||p[2]=='H')&&(p[3]=='a'||p[3]=='A')&&(p[4]=='r'||p[4]=='R')&&(p[5]=='s'||p[5]=='S')&&(p[6]=='\\'||p[6]=='/'))return 1;return 0;}

static int  IsSelf(const char* p){
    if(!p)return 0;
    const char* n=p;for(const char* q=p;*q;q++)if(*q=='\\'||*q=='/')n=q+1;
    if(xstricmp(n,"syren.dll")==0)return 1;
    if(xstricmp(n,"player.dll")!=0||!g_szSelfPath[0])return 0;
    char a[MAX_PATH],b[MAX_PATH];
    const char* pa=p;for(const char* q=p;*q;q++)if(*q=='\\'||*q=='/')pa=q+1;
    int plen=(int)(pa-p);if(plen<=0||plen>=MAX_PATH)return 0;
    for(int i=0;i<plen;i++)a[i]=p[i];a[plen]=0;
    const char* sb=g_szSelfPath;const char* sa=sb;
    for(const char* q=sb;*q;q++)if(*q=='\\'||*q=='/')sa=q+1;
    int slen=(int)(sa-sb);if(slen<=0||slen>=MAX_PATH)return 0;
    for(int i=0;i<slen;i++)b[i]=sb[i];b[slen]=0;
    return xstricmp(a,b)==0;
}
static int  BuildSiblingPath(const char* name,char out[MAX_PATH]){if(!name||!out||!g_szSelfPath[0])return 0;lstrcpynA(out,g_szSelfPath,MAX_PATH);char* file=out;for(char*p=out;*p;p++)if(*p=='\\'||*p=='/')file=p+1;*file=0;if(lstrlenA(out)+lstrlenA(name)+1>=MAX_PATH)return 0;lstrcatA(out,name);return 1;}
extern "C" void* memcpy(void* d,const void* s,size_t n){char*D=(char*)d;const char*S=(const char*)s;while(n--)*D++=*S++;return d;}
extern "C" void* memset(void* d,int v,size_t n){char*D=(char*)d;while(n--)*D++=(char)v;return d;}

static PVOID AllocNear(PVOID t){for(int a=0;a<512;a++){DWORD b=((DWORD)t&0xFFFF0000)-(a<<16);if(b<0x10000)break;PVOID m=VirtualAlloc((PVOID)b,64,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(m)return m;}return VirtualAlloc(NULL,64,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);}
static void AddHook(const char* dll,const char* fn,PVOID hook){if(g_nh>=NH)return;HMODULE h=GetModuleHandleA(dll);if(!h)return;PVOID tgt=GetProcAddress(h,fn);if(!tgt)return;HK*H=&g_hk[g_nh];H->dll=dll;H->fn=fn;xmc(H->orig,tgt,5);PVOID tr=AllocNear(tgt);if(!tr)return;BYTE*p=(BYTE*)tr;xmc(p,H->orig,5);p[5]=0xE9;*(DWORD*)(p+6)=(DWORD)tgt+5-(DWORD)tr-10;H->tramp=tr;DWORD old;if(!VirtualProtect(tgt,5,PAGE_EXECUTE_READWRITE,&old))return;p=(BYTE*)tgt;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)hook-(DWORD)tgt-5;VirtualProtect(tgt,5,old,&old);g_nh++;}
static PVOID T(int i){return(i<g_nh)?g_hk[i].tramp:NULL;}
static PVOID FindTramp(const char* dll,const char* fn){for(int i=0;i<g_nh;i++)if(xstricmp(g_hk[i].dll,dll)==0&&xstricmp(g_hk[i].fn,fn)==0)return g_hk[i].tramp;return NULL;}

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
static NTSTATUS WINAPI NCUP_Hk(PHANDLE a,PHANDLE b,ACCESS_MASK c,ACCESS_MASK d,PVOID e,PVOID f,ULONG g,ULONG h,PVOID i,PVOID j,PVOID k){if(g_restartCreateTID==GetCurrentThreadId()){NCUP_t original=(NCUP_t)FindTramp("ntdll.dll","NtCreateUserProcess");if(original)return original(a,b,c,d,e,f,g,h,i,j,k);}return 0xC0000022;}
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
    static HMODULE playerModule=NULL;
    static volatile LONG playerLoadAttempted=0;
    const char* path=g_cleanImagePath;

    if(!playerModule)playerModule=GetModuleHandleA("player.dll");
    BYTE playerSelectPatch[6]={0};
    int preservePlayerSelectPatch=playerModule!=NULL;
    if(preservePlayerSelectPatch){
        xmc(playerSelectPatch,(PVOID)0x0041080C,2);
        xmc(playerSelectPatch+2,(PVOID)0x0041083D,2);
        xmc(playerSelectPatch+4,(PVOID)0x00410880,2);
    }

    HANDLE hFile=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(hFile==INVALID_HANDLE_VALUE)return;
    IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS nt;DWORD br;
    ReadFile(hFile,&dos,sizeof(dos),&br,NULL);SetFilePointer(hFile,dos.e_lfanew,NULL,FILE_BEGIN);
    ReadFile(hFile,&nt,sizeof(nt),&br,NULL);
    WORD ns=nt.FileHeader.NumberOfSections;IMAGE_SECTION_HEADER sh;BYTE sn[9];
    for(int i=0;i<(int)ns;i++){ReadFile(hFile,&sh,sizeof(sh),&br,NULL);if(sh.SizeOfRawData==0)continue;xmc(sn,sh.Name,8);sn[8]=0;if(sn[0]!='.'||sn[1]!='t')continue;DWORD va=nt.OptionalHeader.ImageBase+sh.VirtualAddress;if(va<CODE_BASE||va>=CODE_END)continue;BYTE*buf=(BYTE*)HeapAlloc(GetProcessHeap(),0,sh.SizeOfRawData);if(!buf)continue;SetFilePointer(hFile,sh.PointerToRawData,NULL,FILE_BEGIN);ReadFile(hFile,buf,sh.SizeOfRawData,&br,NULL);DWORD old;VirtualProtect((PVOID)va,sh.SizeOfRawData,PAGE_EXECUTE_READWRITE,&old);xmc((PVOID)va,buf,sh.SizeOfRawData);if(ADDR_KO_PATCH>=va&&ADDR_KO_PATCH<va+sh.SizeOfRawData){BYTE v3=3;xmc((PVOID)ADDR_KO_PATCH,&v3,1);}if(preservePlayerSelectPatch&&0x0041080C>=va&&0x00410880+2<=va+sh.SizeOfRawData){xmc((PVOID)0x0041080C,playerSelectPatch,2);xmc((PVOID)0x0041083D,playerSelectPatch+2,2);xmc((PVOID)0x00410880,playerSelectPatch+4,2);}VirtualProtect((PVOID)va,sh.SizeOfRawData,old,&old);HeapFree(GetProcessHeap(),0,buf);}
    CloseHandle(hFile);

    if(!playerModule&&g_watchdogTID&&GetCurrentThreadId()==g_watchdogTID&&
       InterlockedCompareExchange(&playerLoadAttempted,1,0)==0){
        char playerPath[MAX_PATH];
        if(BuildSiblingPath("player.dll",playerPath)){
            WCHAR widePath[MAX_PATH];
            int chars=MultiByteToWideChar(CP_ACP,0,playerPath,-1,widePath,MAX_PATH);
            LLD_t originalLdr=(LLD_t)FindTramp("ntdll.dll","LdrLoadDll");
            HANDLE loaded=NULL;ULONG flags=0;NTSTATUS status=(NTSTATUS)0xC0000001;
            if(chars>0&&originalLdr){
                UNICODE_STRING nameString;
                nameString.Buffer=widePath;
                nameString.Length=(USHORT)((chars-1)*sizeof(WCHAR));
                nameString.MaximumLength=(USHORT)(chars*sizeof(WCHAR));
                status=originalLdr(NULL,&flags,&nameString,&loaded);
            }
            if(status>=0&&loaded)playerModule=(HMODULE)loaded;
            else InterlockedExchange(&playerLoadAttempted,0);
        }else InterlockedExchange(&playerLoadAttempted,0);
    }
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
static int ContainsAsciiNoCase(const char* text,const char* needle){
    for(DWORD i=0;text[i];i++){
        DWORD j=0;
        while(needle[j]){
            char a=text[i+j],b=needle[j];
            if(!a)return 0;
            if(a>='A'&&a<='Z')a+=32;
            if(b>='A'&&b<='Z')b+=32;
            if(a!=b)break;
            j++;
        }
        if(!needle[j])return 1;
    }
    return 0;
}

typedef NTSTATUS(WINAPI*NQIP_t)(HANDLE,PROCESSINFOCLASS,PVOID,ULONG,PULONG);
static int ReadChildCommandLine(HANDLE process,char* out,DWORD outSize){
    if(!out||outSize<2)return 0;
    out[0]=0;
    HMODULE ntdll=GetModuleHandleA("ntdll.dll");
    NQIP_t query=ntdll?(NQIP_t)GetProcAddress(ntdll,"NtQueryInformationProcess"):NULL;
    if(!query)return 0;
    PROCESS_BASIC_INFORMATION pbi;ULONG returned=0;SIZE_T read=0;
    memset(&pbi,0,sizeof(pbi));
    if(query(process,ProcessBasicInformation,&pbi,sizeof(pbi),&returned)<0||!pbi.PebBaseAddress)return 0;
    DWORD parameters=0;
    if(!ReadProcessMemory(process,(BYTE*)pbi.PebBaseAddress+0x10,&parameters,sizeof(parameters),&read)||read!=sizeof(parameters)||!parameters)return 0;
    UNICODE_STRING remoteCmd;
    if(!ReadProcessMemory(process,(PVOID)(parameters+0x40),&remoteCmd,sizeof(remoteCmd),&read)||read!=sizeof(remoteCmd)||!remoteCmd.Buffer)return 0;
    WCHAR wide[512];DWORD chars=remoteCmd.Length/sizeof(WCHAR);
    if(chars>=sizeof(wide)/sizeof(wide[0]))chars=sizeof(wide)/sizeof(wide[0])-1;
    if(!ReadProcessMemory(process,remoteCmd.Buffer,wide,chars*sizeof(WCHAR),&read))return 0;
    chars=(DWORD)(read/sizeof(WCHAR));wide[chars]=0;
    DWORD n=chars<outSize-1?chars:outSize-1;
    for(DWORD i=0;i<n;i++)out[i]=(wide[i]<128)?(char)wide[i]:'?';
    out[n]=0;return 1;
}

static int HardenChildProcess(HANDLE process,DWORD* error){
    SID worldSid;
    worldSid.Revision=SID_REVISION;
    worldSid.SubAuthorityCount=1;
    SID_IDENTIFIER_AUTHORITY worldAuthority=SECURITY_WORLD_SID_AUTHORITY;
    worldSid.IdentifierAuthority=worldAuthority;
    worldSid.SubAuthority[0]=SECURITY_WORLD_RID;
    BYTE aclBuffer[256];PACL acl=(PACL)aclBuffer;
    DWORD deny=PROCESS_TERMINATE|PROCESS_CREATE_THREAD|PROCESS_VM_OPERATION|
               PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_DUP_HANDLE|PROCESS_SUSPEND_RESUME;
    DWORD allow=SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION|READ_CONTROL;
    SECURITY_DESCRIPTOR sd;
    if(!InitializeAcl(acl,sizeof(aclBuffer),ACL_REVISION)||
       !AddAccessDeniedAce(acl,ACL_REVISION,deny,&worldSid)||
       !AddAccessAllowedAce(acl,ACL_REVISION,allow,&worldSid)||
       !InitializeSecurityDescriptor(&sd,SECURITY_DESCRIPTOR_REVISION)||
       !SetSecurityDescriptorDacl(&sd,TRUE,acl,FALSE)||
       !SetKernelObjectSecurity(process,DACL_SECURITY_INFORMATION,&sd)){
        if(error)*error=GetLastError();return 0;
    }
    HANDLE probe=OpenProcess(PROCESS_TERMINATE,FALSE,GetProcessId(process));
    if(probe){CloseHandle(probe);if(error)*error=ERROR_ACCESS_DENIED;return 0;}
    DWORD e=GetLastError();
    if(e!=ERROR_ACCESS_DENIED){if(error)*error=e;return 0;}
    if(error)*error=ERROR_SUCCESS;return 1;
}

static void PutDword(BYTE* buffer,DWORD* offset,DWORD value){
    xmc(buffer+*offset,&value,sizeof(value));*offset+=sizeof(value);
}

static int InstallDelayedChildStart(HANDLE process,HANDLE thread,DWORD delayMs,DWORD* error){
    HMODULE ntdll=GetModuleHandleA("ntdll.dll");
    PVOID ntWait=ntdll?(PVOID)GetProcAddress(ntdll,"NtWaitForSingleObject"):NULL;
    PVOID ntDelay=ntdll?(PVOID)GetProcAddress(ntdll,"NtDelayExecution"):NULL;
    PVOID ntClose=ntdll?(PVOID)GetProcAddress(ntdll,"NtClose"):NULL;
    if(!ntWait||!ntDelay||!ntClose){if(error)*error=ERROR_PROC_NOT_FOUND;return 0;}

    HANDLE childParentHandle=NULL;
    if(!DuplicateHandle(GetCurrentProcess(),GetCurrentProcess(),process,
                        &childParentHandle,SYNCHRONIZE,FALSE,0)){
        if(error)*error=GetLastError();return 0;
    }

    CONTEXT context;memset(&context,0,sizeof(context));context.ContextFlags=CONTEXT_FULL;
    if(!GetThreadContext(thread,&context)){
        if(error)*error=GetLastError();return 0;
    }

    BYTE payload[96];memset(payload,0,sizeof(payload));
    PVOID remote=VirtualAllocEx(process,NULL,sizeof(payload),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!remote){if(error)*error=GetLastError();return 0;}

    DWORD p=0;
    payload[p++]=0x9C;                         /* pushfd */
    payload[p++]=0x60;                         /* pushad */
    payload[p++]=0x6A;payload[p++]=0x00;       /* timeout = NULL */
    payload[p++]=0x6A;payload[p++]=0x00;       /* alertable = FALSE */
    payload[p++]=0x68;PutDword(payload,&p,(DWORD)childParentHandle);
    payload[p++]=0xB8;PutDword(payload,&p,(DWORD)ntWait);
    payload[p++]=0xFF;payload[p++]=0xD0;       /* NtWaitForSingleObject */
    payload[p++]=0x68;PutDword(payload,&p,(DWORD)remote+64);
    payload[p++]=0x6A;payload[p++]=0x00;       /* alertable = FALSE */
    payload[p++]=0xB8;PutDword(payload,&p,(DWORD)ntDelay);
    payload[p++]=0xFF;payload[p++]=0xD0;       /* NtDelayExecution */
    payload[p++]=0x68;PutDword(payload,&p,(DWORD)childParentHandle);
    payload[p++]=0xB8;PutDword(payload,&p,(DWORD)ntClose);
    payload[p++]=0xFF;payload[p++]=0xD0;       /* NtClose */
    payload[p++]=0x61;                         /* popad */
    payload[p++]=0x9D;                         /* popfd */
    payload[p++]=0x68;PutDword(payload,&p,context.Eip);
    payload[p++]=0xC3;                         /* return to original startup */
    LARGE_INTEGER interval;interval.QuadPart=-((LONGLONG)delayMs*10000LL);
    xmc(payload+64,&interval,sizeof(interval));

    SIZE_T written=0;
    if(!WriteProcessMemory(process,remote,payload,sizeof(payload),&written)||written!=sizeof(payload)){
        if(error)*error=GetLastError();return 0;
    }
    DWORD oldProtect;
    if(!VirtualProtectEx(process,remote,sizeof(payload),PAGE_EXECUTE_READ,&oldProtect)){
        if(error)*error=GetLastError();return 0;
    }
    FlushInstructionCache(process,remote,sizeof(payload));
    context.Eip=(DWORD)remote;
    if(!SetThreadContext(thread,&context)){
        if(error)*error=GetLastError();return 0;
    }
    if(error)*error=ERROR_SUCCESS;return 1;
}

static void TryRestartMugenTest(void){
    char marker[2];
    if(GetEnvironmentVariableA("SYREN_RESTARTED",marker,sizeof(marker)))return;
    if(InterlockedCompareExchange(&g_restartAttempted,1,0)!=0)return;

    CPA_t create=(CPA_t)FindTramp("kernel32.dll","CreateProcessA");
    if(!create){
        InterlockedExchange(&g_restartAttempted,0);return;
    }

    char exe[MAX_PATH],cwd[MAX_PATH],cmdLine[MAX_PATH+96];
    if(!GetModuleFileNameA(NULL,exe,MAX_PATH)||!GetCurrentDirectoryA(MAX_PATH,cwd)){
        InterlockedExchange(&g_restartAttempted,0);return;
    }
    wsprintfA(cmdLine,"\"%s\" chars/syren/syren_clean.def chars/syren/233.def -rounds 1",exe);

    SetEnvironmentVariableA("SYREN_RESTARTED","1");

    STARTUPINFOA si;PROCESS_INFORMATION pi;
    memset(&si,0,sizeof(si));memset(&pi,0,sizeof(pi));si.cb=sizeof(si);

    g_restartCreateTID=GetCurrentThreadId();
    BOOL ok=create(exe,cmdLine,NULL,NULL,FALSE,
                   CREATE_NEW_PROCESS_GROUP|CREATE_SUSPENDED,NULL,cwd,&si,&pi);
    g_restartCreateTID=0;

    if(!ok){
        SetEnvironmentVariableA("SYREN_RESTARTED",NULL);
        InterlockedExchange(&g_restartAttempted,0);return;
    }

    char actual[512];
    int valid=ReadChildCommandLine(pi.hProcess,actual,sizeof(actual))&&
              ContainsAsciiNoCase(actual,"chars/syren/syren_clean.def")&&
              ContainsAsciiNoCase(actual,"chars/syren/233.def");
    DWORD setupError=ERROR_SUCCESS;
    if(!valid||!InstallDelayedChildStart(pi.hProcess,pi.hThread,5000,&setupError)||
       !HardenChildProcess(pi.hProcess,&setupError)){
        TP_t terminate=(TP_t)FindTramp("kernel32.dll","TerminateProcess");
        if(terminate)terminate(pi.hProcess,setupError?setupError:ERROR_INVALID_DATA);
        WaitForSingleObject(pi.hProcess,1000);
        CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
        SetEnvironmentVariableA("SYREN_RESTARTED",NULL);
        InterlockedExchange(&g_restartAttempted,0);return;
    }

    if(ResumeThread(pi.hThread)==(DWORD)-1){
        TP_t terminate=(TP_t)FindTramp("kernel32.dll","TerminateProcess");
        if(terminate)terminate(pi.hProcess,GetLastError());
        CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
        SetEnvironmentVariableA("SYREN_RESTARTED",NULL);
        InterlockedExchange(&g_restartAttempted,0);return;
    }
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    TP_t terminateSelf=(TP_t)FindTramp("kernel32.dll","TerminateProcess");
    if(terminateSelf)terminateSelf(GetCurrentProcess(),0);
    ExitProcess(0);
}

static DWORD WINAPI CheckStatsOliviaSyren(LPVOID param){
    (void)param;
    DWORD presentationStartedAt=0;
    enum {
        REQUIRED_EXPLOD_COUNT=4,
        PLAYER_PRESENTATION_FRAMES=210,
        PLAYER_PRESENTATION_FPS=24,
        PLAYER_PRESENTATION_MS=(PLAYER_PRESENTATION_FRAMES*1000+
                                PLAYER_PRESENTATION_FPS-1)/
                               PLAYER_PRESENTATION_FPS,
        PLAYER_START_TOLERANCE_MS=1500
    };
    static const DWORD requiredExplodIds[REQUIRED_EXPLOD_COUNT]={2000,7761,3001,2002};

    for(;;){
        DWORD now=GetTickCount();
        if(!presentationStartedAt){
            if(GetModuleHandleA("player.dll"))presentationStartedAt=now;
            Sleep(50);continue;
        }
        if(now-presentationStartedAt<
           PLAYER_PRESENTATION_MS+PLAYER_START_TOLERANCE_MS){
            Sleep(50);continue;
        }

        MEMORY_BASIC_INFORMATION mbi;
        if(!VirtualQuery((PVOID)ADDR_MAIN_PTR,&mbi,sizeof(mbi))||
           mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))){
            for(;;){TryRestartMugenTest();Sleep(250);}
        }

        DWORD base=*(DWORD*)ADDR_MAIN_PTR;
        if(!base||base<0x10000||
           !VirtualQuery((PVOID)base,&mbi,sizeof(mbi))||
           mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
           (ULONGLONG)base+0xBD00>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize){
            for(;;){TryRestartMugenTest();Sleep(1000);}
        }

#if 0
        /* Replaced by the fixed player timeline plus tolerance above. */
        DWORD roundState=*(DWORD*)(base+OFF_ROUNDSTATE);
        DWORD matchNo=*(DWORD*)(base+0xBCF8);
        DWORD totalMatches=*(DWORD*)(base+0xBCFC);
#endif

        int syrenIdentity=0,memoriaIdentity=0;
        for(int slot=0;slot<4;slot++){
            DWORD info=*(DWORD*)(base+OFF_NAME_PTR+4+slot*4);
            if(!info||info<0x10000||
               !VirtualQuery((PVOID)info,&mbi,sizeof(mbi))||
               mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
               (ULONGLONG)info+0x30+13>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize)continue;

            const char* name=(const char*)info;
            const char* display=(const char*)(info+0x30);
            if(xcmp(name,"syren",6)==0&&xcmp(display,"Olivia Syren",13)==0){
                syrenIdentity=1;
            }
            if(xcmp(name,"Memoria",8)==0&&xcmp(display,"Memoria",8)==0)
                memoriaIdentity=1;
        }

        DWORD entityIds[60],entityAnimTables[60];
        BYTE entityIsSyren[60];
        int entityCount=0;
        for(int slot=0;slot<60;slot++){
            DWORD player=*(DWORD*)(base+OFF_INFO_BASE+4+slot*4);
            if(!player||player<0x10000||
               !VirtualQuery((PVOID)player,&mbi,sizeof(mbi))||
               mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
               (ULONGLONG)player+9760>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize||
               !*(DWORD*)(player+344))continue;

            DWORD info=*(DWORD*)player;
            if(!info||info<0x10000||
               !VirtualQuery((PVOID)info,&mbi,sizeof(mbi))||
               mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
               (ULONGLONG)info+976>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize)continue;

            int isSyren=xcmp((PVOID)info,"syren",6)==0&&
                        xcmp((PVOID)(info+0x30),"Olivia Syren",13)==0;
            DWORD animTable=0;
            if(isSyren){
                DWORD redirect=*(DWORD*)(info+972);
                if(redirect&&redirect>=0x10000&&
                   VirtualQuery((PVOID)redirect,&mbi,sizeof(mbi))&&
                   mbi.State==MEM_COMMIT&&!(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
                   (ULONGLONG)redirect+4<=(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize){
                    DWORD animInfo=*(DWORD*)redirect;
                    if(animInfo&&animInfo>=0x10000&&
                       VirtualQuery((PVOID)animInfo,&mbi,sizeof(mbi))&&
                       mbi.State==MEM_COMMIT&&!(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
                       (ULONGLONG)animInfo+28<=(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize)
                        animTable=*(DWORD*)(animInfo+24);
                }
            }
            entityIds[entityCount]=*(DWORD*)(player+4);
            entityAnimTables[entityCount]=animTable;
            entityIsSyren[entityCount]=(BYTE)isSyren;
            entityCount++;
        }

        int requiredCounts[REQUIRED_EXPLOD_COUNT]={0};
        int explodMismatch=0,explodTableReadable=0;
        DWORD descriptor=*(DWORD*)(base+41700);
        if(descriptor&&descriptor>=0x10000&&
           VirtualQuery((PVOID)descriptor,&mbi,sizeof(mbi))&&
           mbi.State==MEM_COMMIT&&!(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
           (ULONGLONG)descriptor+4<=(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize){
            DWORD explodBase=*(DWORD*)descriptor;
            if(explodBase&&explodBase>=0x10000&&
               VirtualQuery((PVOID)explodBase,&mbi,sizeof(mbi))&&
               mbi.State==MEM_COMMIT&&!(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
               (ULONGLONG)explodBase+228*2000<=(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize){
                explodTableReadable=1;
                for(int n=0;n<2000;n++){
                    DWORD explod=explodBase+228*n;
                    if(!*(DWORD*)explod)continue;
                    DWORD explodId=*(DWORD*)(explod+16),requiredIndex=REQUIRED_EXPLOD_COUNT;
                    for(DWORD k=0;k<REQUIRED_EXPLOD_COUNT;k++)if(explodId==requiredExplodIds[k]){requiredIndex=k;break;}
                    if(requiredIndex==REQUIRED_EXPLOD_COUNT)continue;

                    DWORD ownerId=*(DWORD*)(explod+12),anim=*(DWORD*)(explod+128);
                    int ownerMatches=0,ownerIsSyren=0;
                    DWORD animTable=0;
                    for(int e=0;e<entityCount;e++)if(entityIds[e]==ownerId){
                        ownerMatches++;
                        if(entityIsSyren[e]){ownerIsSyren=1;animTable=entityAnimTables[e];}
                    }
                    if(ownerMatches!=1||!ownerIsSyren||!animTable||!anim||anim<0x10000||
                       !VirtualQuery((PVOID)anim,&mbi,sizeof(mbi))||
                       mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
                       (ULONGLONG)anim+16>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize){
                        explodMismatch=1;continue;
                    }

                    DWORD sequence=*(DWORD*)(anim+12);
                    ULONGLONG animNoAddress=(ULONGLONG)animTable+16*sequence+12;
                    if(sequence>0x10000||animNoAddress>0x7FFEFFFF||
                       !VirtualQuery((PVOID)(DWORD)animNoAddress,&mbi,sizeof(mbi))||
                       mbi.State!=MEM_COMMIT||(mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
                       animNoAddress+4>(ULONGLONG)(DWORD)mbi.BaseAddress+mbi.RegionSize||
                       *(DWORD*)(DWORD)animNoAddress!=requiredExplodIds[requiredIndex]){
                        explodMismatch=1;continue;
                    }
                    requiredCounts[requiredIndex]++;
                }
            }
        }

        int requiredExplodsOk=explodTableReadable&&!explodMismatch;
        for(int k=0;k<REQUIRED_EXPLOD_COUNT;k++)if(requiredCounts[k]!=1)requiredExplodsOk=0;
        int protectedStateOk=syrenIdentity&&memoriaIdentity&&requiredExplodsOk;

        if(protectedStateOk){
            SetEnvironmentVariableA("SYREN_RESTARTED",NULL);
        }else{
            for(;;){TryRestartMugenTest();Sleep(1000);}
        }
        Sleep(50);
    }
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
        GetModuleFileNameA(g_hSelf,g_szSelfPath,MAX_PATH);BuildSiblingPath("bin",g_cleanImagePath);LoadLibraryA(g_szSelfPath);LoadLibraryA(g_szSelfPath);
        InstallAllHooks();UnpatchKernel32();KillEnemyThreads();RestoreAndInject();
        HANDLE hW=CreateThread(NULL,0,Watchdog,NULL,0,NULL);if(hW){g_watchdogTID=GetThreadId(hW);CloseHandle(hW);}
        HANDLE hC=CreateThread(NULL,0,CheckStatsOliviaSyren,NULL,0,NULL);if(hC)CloseHandle(hC);
        /* player.dll owns native roster selection; keep DEF redirect disabled. */
        for(int n=0;n<200;n++){HWND hw=FindWindowA(NULL,"M.U.G.E.N");if(!hw)hw=GetForegroundWindow();if(hw){SetWindowTextA(hw,"Olivia Syren");break;}Sleep(50);}}
    return TRUE;
}
