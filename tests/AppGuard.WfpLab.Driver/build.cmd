@echo off
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`call "%VSWHERE%" -products * -version "[17,18)" -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -latest -property installationPath`) do set "LABVS=%%i"
if not defined LABVS exit /b 1
call "%LABVS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
set "KIT=%ProgramFiles(x86)%\Windows Kits\10"
set "VER=10.0.26100.0"
set "OUT=%~dp0..\..\artifacts\phase3-driver"
if not exist "%OUT%" mkdir "%OUT%"
pushd "%OUT%"
cl /nologo /c /W4 /WX /kernel /GS /Zl /O2 /DNDIS61=1 /wd4201 /wd4324 /D_AMD64_ /DAMD64 /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000004 /I"%KIT%\Include\%VER%\km" /I"%KIT%\Include\%VER%\shared" "%~dp0stream.c"
if errorlevel 1 exit /b 1
link /nologo /driver /machine:x64 /subsystem:native /entry:GsDriverEntry /integritycheck /nodefaultlib /out:AppGuardStreamLab.sys /libpath:"%KIT%\Lib\%VER%\km\x64" stream.obj ntoskrnl.lib fwpkclnt.lib wdmsec.lib BufferOverflowFastFailK.lib
exit /b %errorlevel%
