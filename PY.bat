@echo off
rem Runs Python for CRIM COIN the same way SHAME COIN does (plain "python").
cd /d "%~dp0"
if not exist "crim.py" goto nozip
where python >nul 2>nul
if errorlevel 1 goto nopy
python %*
exit /b %errorlevel%
:nopy
echo.
echo  Python was not found. Install Python 3.10 or newer from python.org
echo  and tick "Add python.exe to PATH" during the install.
exit /b 1
:nozip
echo.
echo  crim.py is missing from this folder.
echo  If you opened this from inside the ZIP, right-click the ZIP, choose
echo  "Extract All...", then run the .bat files from the extracted folder.
exit /b 1