@echo off
title CRIM COIN - CHECK THE CODE SEAL
cd /d "%~dp0"
call PY.bat crim.py release verify
pause