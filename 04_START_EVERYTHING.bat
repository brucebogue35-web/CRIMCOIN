@echo off
rem CRIM COIN: starts the node, then the ASIC pool in THIS window. Anything already running is left alone.
cd /d "%~dp0"
title CRIM COIN - START EVERYTHING

curl -s -m 3 -o nul http://127.0.0.1:29420/info >nul 2>&1
if errorlevel 1 goto start_node
echo  CRIM node is already running - left alone.
goto node_up

:start_node
echo  Starting the CRIM node...
start "CRIM NODE" cmd /c 02_START_NODE.bat
echo  Waiting for the node to answer...
set TRIES=0

:wait_node
timeout /t 2 /nobreak >nul
curl -s -m 5 -o nul http://127.0.0.1:29420/info >nul 2>&1
if not errorlevel 1 goto node_up
set /a TRIES+=1
if %TRIES% lss 30 goto wait_node
echo.
echo  [PROBLEM] The node did not start, so the pool was not started.
echo  Look at the "CRIM NODE" window for the reason.
pause
exit /b 1

:node_up
curl -s -m 3 -o nul http://127.0.0.1:29421/stats >nul 2>&1
if errorlevel 1 goto start_pool
echo  CRIM pool is already running - left alone.
if not defined BOTH_LAUNCH pause
exit /b 0

:start_pool
rem When started by LAUNCH CRIM and SHAME, the pool gets its own window so that script can finish.
if defined BOTH_LAUNCH goto pool_window
echo.
echo  Starting the CRIM ASIC pool in this window.
echo  TYPE YOUR POOL WALLET PASSWORD BELOW and press Enter. Nothing shows as you type.
call 03_START_ASIC_POOL.bat
exit /b 0

:pool_window
echo  Starting the CRIM ASIC pool. Type the pool wallet password in the "CRIM POOL" window.
start "CRIM POOL" cmd /c 03_START_ASIC_POOL.bat
exit /b 0
