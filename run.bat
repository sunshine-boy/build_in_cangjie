@echo off
REM run.bat — build_in_cangjie Windows CMD 启动器
REM 用法: run.bat [命令] [参数...]
REM 示例: run.bat status example/hello-cangjie

cd /d "%~dp0"

if "%1"=="" (
    python cjc-run.py --help
) else (
    python cjc-run.py %*
)
