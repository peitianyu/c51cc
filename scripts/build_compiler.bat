@echo off
REM ======================================
REM  c51cc / c251cc 构建脚本 (TCC)
REM  用法: build_compiler.bat [c51cc.exe|c251cc.exe|路径\输出.exe]
REM    c51cc.exe  (默认) - 8051 后端 (scripts\c51cc.list)
REM    c251cc.exe         - MCS-251 后端 (scripts\c251cc.list)
REM  源文件列表见 scripts\*.list (tcc / gcc 均支持 @list 响应文件)
REM ======================================
setlocal
set OUT=%~1
if "%OUT%"=="" set OUT=c51cc.exe

REM 按文件名(非路径)判定后端: 允许 scripts\c251cc.exe 等带路径的 OUT
for %%F in ("%OUT%") do set OUTNAME=%%~nxF
if /i "%OUTNAME%"=="c251cc.exe" (
    set LIST=scripts\c251cc.list
) else (
    set LIST=scripts\c51cc.list
)

REM list 内路径相对仓库根目录
cd /d "%~dp0.."
tcc @%LIST% -o "%OUT%"
if %ERRORLEVEL% NEQ 0 (
    echo Build FAILED.
    exit /b 1
)
echo Build OK: %OUT%
