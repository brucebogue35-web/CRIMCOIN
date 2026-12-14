@echo off
cd /d "%~dp0"
title CRIM POOL
call PY.bat crim.py pool --public-host 118.82.186.227
pause
