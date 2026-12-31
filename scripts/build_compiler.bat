@echo off
REM ======================================
REM  c51cc / c251cc 构建脚本 (TCC)
REM  用法: build_compiler.bat [c51cc.exe|c251cc.exe|路径\输出.exe]
REM    c51cc.exe  (默认) - 8051 后端 (compiler\c51cc.list)
REM    c251cc.exe         - MCS-251 后端 (compiler\c251cc.list)
REM  产物默认输出到 build\ (源文件列表在 compiler\, 用 @list 传给编译器)
REM ======================================
setlocal
set OUT=%~1
if "%OUT%"=="" set OUT=build\c51cc.exe

REM 按文件名(非路径)判定后端: 允许 build\c251cc.exe 等带路径的 OUT
for %%F in ("%OUT%") do set OUTNAME=%%~nxF
if /i "%OUTNAME%"=="c251cc.exe" (
    set LIST=c251cc.list
) else (
    set LIST=c51cc.list
)

REM 转成绝对路径 (相对路径以调用时的当前目录为基准), 并自动创建输出目录
for %%F in ("%OUT%") do set OUTABS=%%~fF
for %%F in ("%OUTABS%") do if not exist "%%~dpF" mkdir "%%~dpF"

REM list 内路径相对 compiler/
cd /d "%~dp0..\compiler"
tcc @%LIST% -o "%OUTABS%"
if %ERRORLEVEL% NEQ 0 (
    echo Build FAILED.
    exit /b 1
)
echo Build OK: %OUTABS%
