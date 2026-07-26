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

call "%VCVARS%" >nul
if errorlevel 1 exit /b 1

echo [INFO] Building hard_restart_demo.dll...
cl /nologo /LD /MT /O2 /W4 hard_restart_demo.cpp ^
    /Fe:hard_restart_demo.dll /link user32.lib bcrypt.lib /INCREMENTAL:NO
if errorlevel 1 exit /b 1

if exist hard_restart_demo.obj del /q hard_restart_demo.obj
if exist hard_restart_demo.lib del /q hard_restart_demo.lib
if exist hard_restart_demo.exp del /q hard_restart_demo.exp
for %%F in (hard_restart_demo.dll) do echo [OK] %%~fF [%%~zF bytes]
exit /b 0
