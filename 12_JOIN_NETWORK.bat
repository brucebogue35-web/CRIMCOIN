@echo off
rem For people joining CRIM COIN: runs a node that connects to the CRIM network.
cd /d "%~dp0"
title CRIM NODE
call PY.bat crim.py node --open
pause
