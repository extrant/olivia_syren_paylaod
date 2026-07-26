@echo off
setlocal EnableExtensions

cd /d "%~dp0"

set "VCVARS=D:\Program Files\VS2026\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars32.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"

if not exist "%VCVARS%" (
    echo [ERROR] vcvars32.bat was not found.
    exit /b 1
)

if not exist "player.cpp" (
    echo [ERROR] player.cpp was not found in %CD%.
    exit /b 1
)

echo [INFO] Toolchain: %VCVARS%
call "%VCVARS%" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize the x86 MSVC environment.
    exit /b 1
)

echo [INFO] Building player.dll...
cl /nologo /LD /MT /O2 /EHsc /W4 player.cpp /Fe:player.dll ^
    /link winmm.lib user32.lib /INCREMENTAL:NO
if errorlevel 1 (
    echo [ERROR] Build failed.
    exit /b 1
)

echo [OK] %CD%\player.dll
for %%F in (player.dll) do echo [OK] Size: %%~zF bytes
exit /b 0
