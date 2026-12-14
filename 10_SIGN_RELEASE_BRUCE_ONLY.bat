@echo off
title CRIM COIN - SIGN THE CODE (BRUCE ONLY)
cd /d "%~dp0"
echo.
echo  This approves the CRIM COIN program files exactly as they are now.
echo  Only sign if YOU made or approved every change. It needs the DEVELOPER wallet
echo  (Sf8wfXeRfLgB6yEXnAEFP94QDDgi22WFuS) and its password.
echo.
echo  Checking what changed since the last signature:
call PY.bat crim.py release verify
echo.
choice /c YN /m "  Sign the code as it is now"
if errorlevel 2 (echo  Not signed. & pause & exit /b 1)
set /p DEVWALLET=Developer wallet file (Enter = choose in a window): 
call PY.bat crim.py release sign --file "%DEVWALLET%"
pause