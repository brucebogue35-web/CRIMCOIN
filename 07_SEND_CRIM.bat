@echo off
cd /d "%~dp0"
set /p TO=Send to address: 
set /p AMT=Amount of CRIM: 
call PY.bat crim.py wallet send --to "%TO%" --amount "%AMT%"
pause
