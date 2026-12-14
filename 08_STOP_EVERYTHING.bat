@echo off
rem Stops the CRIM node and CRIM pool. SHAME COIN and the wallet manager are left alone.
cd /d "%~dp0"
title CRIM COIN - STOP EVERYTHING
echo  Stopping CRIM COIN...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$find = { Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -match 'crim\.py\S?\s+(node|pool)(\s|$)' } }; $found = @(& $find); if ($found.Count -eq 0) { Write-Host ' No CRIM node or pool found running.'; exit 0 }; foreach ($p in $found) { $what = if ($p.CommandLine -match 'crim\.py\S?\s+pool') { 'pool' } else { 'node' }; $win = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $p.ParentProcessId); $id = if ($win.Name -eq 'cmd.exe') { $win.ProcessId } else { $p.ProcessId }; Write-Host (' Stopping CRIM ' + $what + '...'); taskkill /f /t /pid $id 2>&1 | Out-Null }; Start-Sleep -Seconds 2; if (@(& $find).Count -gt 0) { Write-Host ''; Write-Host ' [PROBLEM] CRIM is still running. Right-click this file and choose Run as administrator.'; exit 1 }; Write-Host ''; Write-Host ' CRIM COIN is stopped.'"
echo.
pause
