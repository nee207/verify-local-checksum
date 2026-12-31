@echo off
setlocal DisableDelayedExpansion
set "RC=0"
set "NOPAUSE="
set "STRICTARG="
:parseopts
if /i "%~1"=="/NoPause" goto opt_nopause
if /i "%~1"=="/Strict" goto opt_strict
goto opts_done
:opt_nopause
set "NOPAUSE=1"
shift
goto parseopts
:opt_strict
set "STRICTARG=-Strict"
shift
goto parseopts
:opts_done
if defined VERIFY_NO_PAUSE set "NOPAUSE=1"
if defined VERIFY_STRICT set "STRICTARG=-Strict"
if not exist "%~dp0Verify-Sha256.ps1" echo [Verify] Verify-Sha256.ps1 not found next to Verify.cmd
if not exist "%~dp0Verify-Sha256.ps1" set "RC=2"
if not exist "%~dp0Verify-Sha256.ps1" goto end
if "%~1"=="" powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG%
if "%~1"=="" call :merge %ERRORLEVEL%
if "%~1"=="" goto end
if not "%~2"=="" if "%~3"=="" goto pair
goto next
:pair
rem Exactly two arguments: let the script decide target+checksum pairing (order-free).
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% -PairFile1 "%~1" -PairFile2 "%~2"
call :merge %ERRORLEVEL%
goto end
:next
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% "%~1"
call :merge %ERRORLEVEL%
shift
if not "%~1"=="" goto next
:end
if not defined NOPAUSE pause
exit /b %RC%
:merge
rem Aggregate exit codes, priority: 1 mismatch > 2 error/missing > 3 computed only > 0 ok.
rem Any other code (e.g. powershell itself failed) is reported as 2.
if "%~1"=="0" goto :eof
if "%~1"=="1" set "RC=1"
if "%~1"=="1" goto :eof
if "%RC%"=="1" goto :eof
if "%~1"=="2" set "RC=2"
if "%~1"=="2" goto :eof
if "%RC%"=="2" goto :eof
if "%~1"=="3" set "RC=3"
if "%~1"=="3" goto :eof
set "RC=2"
goto :eof
