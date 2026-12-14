@echo off
cd /d "%~dp0"
title CRIM NODE
call PY.bat crim.py node --public --public-url http://118.82.186.227:29420 --open
pause
