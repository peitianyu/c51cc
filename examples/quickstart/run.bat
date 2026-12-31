@echo off
REM Build and run quickstart example (c251 + c51)
REM Locates binaries in: ..\..\bin (release package), ..\..\build\win64 or ..\..\build
setlocal
cd /d "%~dp0"

set BIN=..\..\bin
if not exist "%BIN%\c251cc.exe" set BIN=..\..\build\win64
if not exist "%BIN%\c251cc.exe" set BIN=..\..\build
if not exist "%BIN%\c251cc.exe" (
    echo [ERROR] c251cc.exe / c51cc.exe / c51sim.exe not found
    echo         Use the win64 release package, or build them first
    exit /b 1
)

"%BIN%\c251cc.exe" @c251.list || exit /b 1
"%BIN%\c51cc.exe" @c51.list || exit /b 1

echo == c251 ==
"%BIN%\c51sim.exe" -bios quickstart_c251.hex -d cpu --cycles 200000 2>&1 | findstr RETVAL
echo == c51 ==
"%BIN%\c51sim.exe" --arch 8051 -bios quickstart_c51.hex --steps 200000 --dump-every 0 --dump-ram quickstart_c51.dump 2>&1 | findstr R6:R7
