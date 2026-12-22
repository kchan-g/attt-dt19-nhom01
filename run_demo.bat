@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"
start "DT19 - Nhom 01 Demo" cmd /k "chcp 65001 >nul && set PYTHONIOENCODING=utf-8 && python main.py"
