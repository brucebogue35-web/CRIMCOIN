@echo off
rem Makes the ZIP you give to other people. Sign the code first (10).
cd /d "%~dp0"
call PY.bat make_public_zip.py
pause
