@echo off
rem Runs Python for CRIM COIN. Uses "python" from PATH, then the "py" launcher, then a
rem per-user Python install that has not reached PATH yet (straight after 00_INSTALL_CRIM.bat).
cd /d "%~dp0"
if not exist "crim.py" goto nozip
where python >nul 2>nul
if errorlevel 1 goto trypy
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 goto trypy
python %*
exit /b %errorlevel%
:trypy
where py >nul 2>nul
if errorlevel 1 goto tryfolder
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 goto tryfolder
py -3 %*
exit /b %errorlevel%
:tryfolder
set "PYEXE="
for %%V in (313 312 311 310) do if not defined PYEXE if exist "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
if not defined PYEXE goto nopy
"%PYEXE%" %*
exit /b %errorlevel%
:nopy
echo.
echo  Python 3.10 or newer was not found. Run 00_INSTALL_CRIM.bat, or install Python
echo  from python.org and tick "Add python.exe to PATH" during the install.
exit /b 1
:nozip
echo.
echo  crim.py is missing from this folder.
echo  If you opened this from inside the ZIP, right-click the ZIP, choose
echo  "Extract All...", then run the .bat files from the extracted folder.
exit /b 1
