@echo off
title CRIM COIN - INSTALL
cd /d "%~dp0"
echo.
echo  ==========================================================
echo     CRIM COIN setup
echo  ==========================================================
echo.
if not exist "crim.py" (
  echo  crim.py is missing. Right-click the ZIP, choose "Extract All...",
  echo  then run 00_INSTALL_CRIM.bat from the extracted CRIMCOIN folder.
  pause
  exit /b 1
)

echo  [1/4] Checking for Python 3.10 or newer...
call PY.bat -c "import sys" >nul 2>nul
if not errorlevel 1 goto have_python

echo        Python was not found.
where winget >nul 2>nul
if errorlevel 1 goto manual_python
choice /c YN /m "        Install Python 3.12 from Microsoft's app installer (winget) now"
if errorlevel 2 goto manual_python
winget install --exact --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
call PY.bat -c "import sys" >nul 2>nul
if not errorlevel 1 goto have_python

:manual_python
echo.
echo  Please install Python yourself:
echo    1. The download page opens now. Get Python 3.12 for Windows.
echo    2. In the installer, TICK "Add python.exe to PATH".
echo    3. When it has finished, run 00_INSTALL_CRIM.bat again.
start "" https://www.python.org/downloads/windows/
pause
exit /b 1

:have_python
for /f "delims=" %%V in ('call PY.bat -c "import platform; print(platform.python_version())"') do set PYV=%%V
echo        Found Python %PYV%.
call PY.bat -c "import tkinter" >nul 2>nul
if errorlevel 1 echo        Note: Python's "tcl/tk" part is missing, so the wallet window may not open. Reinstall Python with it ticked.

echo.
echo  [2/4] Checking the program files are the official signed release...
call PY.bat crim.py release verify
if errorlevel 1 (
  echo.
  echo  [STOP] These files do not match the official CRIM COIN release.
  echo  Download a fresh copy from https://github.com/brucebogue35-web/CRIMCOIN/releases
  pause
  exit /b 1
)

echo.
echo  [3/4] Adding CRIM shortcuts to your desktop...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$d=[Environment]::GetFolderPath('Desktop'); $s=New-Object -ComObject WScript.Shell; $here=(Get-Location).Path;" ^
  "foreach($p in @(@('CRIM Wallet','01_WALLET_MANAGER.bat'),@('CRIM Join Network','12_JOIN_NETWORK.bat'),@('CRIM Balance','06_BALANCE.bat'))){" ^
  "$l=$s.CreateShortcut((Join-Path $d ($p[0]+'.lnk'))); $l.TargetPath=(Join-Path $here $p[1]); $l.WorkingDirectory=$here; $l.Save()}"
if errorlevel 1 (echo        Could not add shortcuts. You can run the .bat files from this folder instead.) else (echo        Added: CRIM Wallet, CRIM Join Network, CRIM Balance.)

echo.
echo  [4/4] Your wallet
echo        Your wallet holds your CRIM address. Back up the wallet file and never share it.
choice /c YN /m "        Open the wallet manager now to create or load a wallet"
if errorlevel 2 goto done
start "CRIM WALLET" cmd /c 01_WALLET_MANAGER.bat

:done
echo.
echo  ==========================================================
echo   CRIM COIN is set up.
echo    - Mine: point your ASIC at the pool addresses in README.md,
echo      worker = your CRIM address.rig1, password = x
echo    - Run a node: double-click "CRIM Join Network" on your desktop
echo    - Explorer: http://118.82.186.227:29420/explorer
echo  ==========================================================
pause
