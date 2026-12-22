@echo off
setlocal
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
set "AGY_GATE_ROOT=%ROOT%"
set "AGY_GATE_CONFIG_DIR=%ROOT%\config"
if not exist "%ROOT%\tools\agy-gate\.src_hash" (echo ERROR: missing .src_hash>&2 & exit /b 2)
set /p HASH=<"%ROOT%\tools\agy-gate\.src_hash"
set "HASH=%HASH: =%"
if "%HASH%"=="" (echo ERROR: empty .src_hash>&2 & exit /b 2)
set "ARCH=x64"
if /I "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "ARCH=arm64"
if /I "%PROCESSOR_ARCHITEW6432%"=="ARM64" set "ARCH=arm64"
set "CACHE=%USERPROFILE%\.gemini\cache\agy-gate"
set "EXE_NAME=agy-gate-win-%ARCH%-%HASH%.exe"
set "BIN=%CACHE%\win-%ARCH%\agy-gate-%HASH%.exe"
set "TDIR=%CACHE%\build-win-%ARCH%"
if exist "%BIN%" goto :run
if not exist "%CACHE%\win-%ARCH%" mkdir "%CACHE%\win-%ARCH%"
set "PREBUILT="
if defined AGY_GATE_PREBUILT_DIR if exist "%AGY_GATE_PREBUILT_DIR%\%EXE_NAME%" set "PREBUILT=%AGY_GATE_PREBUILT_DIR%\%EXE_NAME%"
if not defined PREBUILT if exist "%ROOT%\bin\prebuilt\%EXE_NAME%" set "PREBUILT=%ROOT%\bin\prebuilt\%EXE_NAME%"
set "STAMP=%TIME:~6,2%%TIME:~9,2%"
set "STAMP=%STAMP: =%"
set "TMPBIN=%BIN%.%RANDOM%_%STAMP%.tmp"
if defined PREBUILT (
  copy /y "%PREBUILT%" "%TMPBIN%" >nul || (if exist "%TMPBIN%" del /f /q "%TMPBIN%" >nul 2>&1 & exit /b 2)
  goto :install
)
where cargo >nul 2>nul
if errorlevel 1 (echo ERROR: [BLOCKED_MISSING_PREREQ] agy-gate binary missing and cargo/C toolchain unavailable>&2 & exit /b 2)
cargo build --release --locked --manifest-path "%ROOT%\tools\agy-gate\Cargo.toml" --target-dir "%TDIR%" || exit /b 2
copy /y "%TDIR%\release\agy-gate.exe" "%TMPBIN%" >nul || (if exist "%TMPBIN%" del /f /q "%TMPBIN%" >nul 2>&1 & exit /b 2)
:install
move /y "%TMPBIN%" "%BIN%" >nul 2>nul
if errorlevel 1 (
  if exist "%BIN%" (
    if exist "%TMPBIN%" del /f /q "%TMPBIN%" >nul 2>&1
    goto :run
  )
  if exist "%TMPBIN%" del /f /q "%TMPBIN%" >nul 2>&1
  exit /b 2
)
"%BIN%" self-sync --gc-only >nul 2>nul
:run
"%BIN%" %*
exit /b %ERRORLEVEL%
