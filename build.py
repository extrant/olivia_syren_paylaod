"""
payload.dll 编译脚本 (Python)
通过临时 bat 调用 vcvars32.bat → cl.exe 编译 32-bit DLL
"""

import subprocess
import os
import sys
import tempfile

PAYLOAD_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(PAYLOAD_DIR, "main.cpp")
OUTPUT = os.path.join(PAYLOAD_DIR, "syren.dll")


def find_vcvars32():
    """搜索 vcvars32.bat (vswhere + 常见路径)"""
    candidates = []

    # 方法1: vswhere.exe
    for vsp in [
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe",
        "C:\\Program Files\\Microsoft Visual Studio\\Installer\\vswhere.exe",
    ]:
        if os.path.isfile(vsp):
            try:
                for args in [
                    [vsp, "-latest", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                    [vsp, "-latest", "-property", "installationPath"],
                ]:
                    r = subprocess.run(args, capture_output=True, timeout=10)
                    if r.returncode == 0 and r.stdout.strip():
                        ipath = r.stdout.decode("gbk", errors="replace").strip()
                        vc32 = os.path.join(ipath, "VC", "Auxiliary", "Build", "vcvars32.bat")
                        if os.path.isfile(vc32):
                            candidates.append(("vswhere", vc32))
                            break
            except Exception:
                pass

    # 方法2: 直接探测
    for vs_root in [
        r"D:\Program Files\VS2026",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community",
        r"C:\Program Files\Microsoft Visual Studio\2022\Professional",
        r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise",
        r"C:\Program Files (x86)\Microsoft Visual Studio\2019\Community",
    ]:
        vc32 = os.path.join(vs_root, "VC", "Auxiliary", "Build", "vcvars32.bat")
        if os.path.isfile(vc32) and vc32 not in [c[1] for c in candidates]:
            candidates.append(("直接探测", vc32))

    return candidates


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    print("=" * 56)
    print("  syren.dll — MUGEN defense DLL 编译 (32-bit)")
    print("=" * 56)

    if not os.path.isfile(SOURCE):
        print(f"[ERROR] 找不到源文件: {SOURCE}")
        sys.exit(1)

    candidates = find_vcvars32()
    if not candidates:
        print("[ERROR] 未找到 Visual Studio!")
        print("请安装 Visual Studio 2022 Community (勾选'使用C++的桌面开发')")
        print()
        print("手动编译:")
        print('  1. 打开 "x86 Native Tools Command Prompt for VS 2022"')
        print(f'  2. cd /d "{PAYLOAD_DIR}"')
        print('  3. cl /LD /MT /O1 /GS- main.cpp /Fe:payload.dll /link kernel32.lib user32.lib /NODEFAULTLIB /ENTRY:DllMain')
        sys.exit(1)

    print(f"找到 {len(candidates)} 个 VS:")
    for label, path in candidates:
        print(f"  [{label}] {path}")

    # 尝试每个
    for label, vc32_path in candidates:
        print(f"\n[INFO] 尝试: {label}")

        # 写临时 bat 文件，避免 cmd /c 嵌套引号问题
        bat_content = f'''@echo off
call "{vc32_path}" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
cl /LD /MT /O1 /GS- /Gy /Oi- /nologo main.cpp /Fe:syren.dll /link kernel32.lib user32.lib advapi32.lib libcmt.lib /ENTRY:DllMain /OPT:REF /OPT:ICF /MERGE:.rdata=.text /NOLOGO
'''

        with tempfile.NamedTemporaryFile(mode="w", suffix=".bat", delete=False, encoding="gbk", dir=PAYLOAD_DIR) as f:
            f.write(bat_content)
            bat_path = f.name

        try:
            result = subprocess.run(
                ["cmd", "/c", bat_path],
                capture_output=True,
                timeout=60,
                cwd=PAYLOAD_DIR,
            )
            stdout = result.stdout.decode("gbk", errors="replace")
            stderr = result.stderr.decode("gbk", errors="replace") if result.stderr else ""

            # 打印相关行
            for line in stdout.splitlines():
                s = line.strip()
                if s and any(kw in s.lower() for kw in ["error", "warning", "main.cpp", "payload", "正在", "compil"]):
                    print(f"  {s}")

            if result.returncode == 0 and os.path.isfile(OUTPUT):
                size = os.path.getsize(OUTPUT)
                print(f"\n[✓] 编译成功! {OUTPUT} ({size:,} bytes)")
                print(f"\n下一步: 复制到 MUGEN\\chars\\koishi\\")
                return
            else:
                print(f"  [FAIL] 返回码={result.returncode}")
                if stdout.strip():
                    # 只打印最后几行错误
                    lines = stdout.strip().splitlines()
                    for l in lines[-10:]:
                        print(f"  {l}")
        finally:
            os.unlink(bat_path)

    print("\n[✗] 所有尝试均失败。请用 VS 开发者命令行手动编译:")
    print(f'  cd /d "{PAYLOAD_DIR}"')
    print('  cl /LD /MT /O1 /GS- main.cpp /Fe:payload.dll /link kernel32.lib user32.lib /NODEFAULTLIB /ENTRY:DllMain')
    sys.exit(1)


if __name__ == "__main__":
    main()
