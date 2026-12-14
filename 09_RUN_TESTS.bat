@echo off
title CRIM COIN tests
cd /d "%~dp0"
echo Running the CRIM COIN tests (about 10-30 seconds)...
echo.
> TEST_RESULTS.txt echo CRIM COIN test run %date% %time%
where python >> TEST_RESULTS.txt 2>&1
call PY.bat --version >> TEST_RESULTS.txt 2>&1
call PY.bat -m unittest discover -s tests -v >> TEST_RESULTS.txt 2>&1
if errorlevel 1 (set "RESULT=SOME TESTS FAILED - see the messages above.") else (set "RESULT=ALL TESTS PASSED.")
>> TEST_RESULTS.txt echo %RESULT%
type TEST_RESULTS.txt
echo.
echo  %RESULT%
echo  (These results are also saved in TEST_RESULTS.txt)
pause