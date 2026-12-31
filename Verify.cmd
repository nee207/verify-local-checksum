@echo off
setlocal DisableDelayedExpansion
set "RC=0"
set "NOPAUSE="
set "STRICTARG="
set "COPYARG="
set "GENFLAG="
set "RECURSEARG="
set "FORCEARG="
:parseopts
if /i "%~1"=="/NoPause" goto opt_nopause
if /i "%~1"=="/Strict" goto opt_strict
if /i "%~1"=="/CopyHash" goto opt_copyhash
if /i "%~1"=="/Generate" goto opt_generate
if /i "%~1"=="/Recurse" goto opt_recurse
if /i "%~1"=="/Force" goto opt_force
goto opts_done
:opt_nopause
set "NOPAUSE=1"
shift
goto parseopts
:opt_strict
set "STRICTARG=-Strict"
shift
goto parseopts
:opt_copyhash
set "COPYARG=-CopyHash"
shift
goto parseopts
:opt_generate
set "GENFLAG=1"
shift
goto parseopts
:opt_recurse
set "RECURSEARG=-Recurse"
shift
goto parseopts
:opt_force
set "FORCEARG=-Force"
shift
goto parseopts
:opts_done
if defined VERIFY_NO_PAUSE set "NOPAUSE=1"
if defined VERIFY_STRICT set "STRICTARG=-Strict"
if defined VERIFY_COPY_HASH set "COPYARG=-CopyHash"
if not exist "%~dp0Verify-Sha256.ps1" echo [Verify] Verify-Sha256.ps1 not found next to Verify.cmd
if not exist "%~dp0Verify-Sha256.ps1" set "RC=2"
if not exist "%~dp0Verify-Sha256.ps1" goto end
if not defined GENFLAG if defined RECURSEARG goto invalid_generate_option
if not defined GENFLAG if defined FORCEARG goto invalid_generate_option
if defined GENFLAG goto generate
if "%~1"=="" powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% %COPYARG%
if "%~1"=="" call :merge %ERRORLEVEL%
if "%~1"=="" goto end
if not "%~3"=="" goto group
if not "%~2"=="" goto pair
goto next
:generate
rem Usage: Verify.cmd /Generate [/Recurse] [/Force] [/Strict] <dir> [output-file]
if "%~1"=="" echo [Verify] Usage: Verify.cmd /Generate ^<dir^> [output-file]
if "%~1"=="" set "RC=2"
if "%~1"=="" goto end
if not "%~3"=="" echo [Verify] Too many arguments for /Generate
if not "%~3"=="" set "RC=2"
if not "%~3"=="" goto end
set "OUTARG="
if not "%~2"=="" set OUTARG=-OutputFile "%~2"
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% %COPYARG% -GenerateChecksum -SearchDir "%~1" %OUTARG% %RECURSEARG% %FORCEARG%
call :merge %ERRORLEVEL%
goto end
:group
rem Three or more files: join with | (invalid in Windows file names) for group mode.
set "ARGS="
:collect
if "%~1"=="" goto group_run
if defined ARGS set "ARGS=%ARGS%|%~1"
if not defined ARGS set "ARGS=%~1"
shift
goto collect
:group_run
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% %COPYARG% -InputFiles "%ARGS%"
call :merge %ERRORLEVEL%
goto end
:pair
rem Exactly two arguments: let the script decide target+checksum pairing (order-free).
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% %COPYARG% -PairFile1 "%~1" -PairFile2 "%~2"
call :merge %ERRORLEVEL%
goto end
:next
powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Verify-Sha256.ps1" %STRICTARG% %COPYARG% "%~1"
call :merge %ERRORLEVEL%
shift
if not "%~1"=="" goto next
:end
if not defined NOPAUSE pause
exit /b %RC%
:invalid_generate_option
echo [Verify] /Recurse and /Force require /Generate
set "RC=2"
goto end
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
