@echo off
setlocal
set "ROOT=%~dp0.."
if not exist "%ROOT%\tools\agy-gate\.src_hash" (echo ERROR: missing .src_hash>&2 & exit /b 2)
set /p HASH=<"%ROOT%\tools\agy-gate\.src_hash"
set "HASH=%HASH: =%"
if "%HASH%"=="" (echo ERROR: empty .src_hash>&2 & exit /b 2)
set "CACHE=%USERPROFILE%\.gemini\cache\agy-gate"
set "BIN=%CACHE%\win-x64\agy-gate-%HASH%.exe"
set "TDIR=%CACHE%\build-win-x64"
if exist "%BIN%" goto :run
if not exist "%CACHE%\win-x64" mkdir "%CACHE%\win-x64"
cargo build --release --locked --manifest-path "%ROOT%\tools\agy-gate\Cargo.toml" --target-dir "%TDIR%" || exit /b 2
set "TMPBIN=%BIN%.%RANDOM%%RANDOM%.tmp"
copy /y "%TDIR%\release\agy-gate.exe" "%TMPBIN%" >nul && move /y "%TMPBIN%" "%BIN%" >nul || (if exist "%TMPBIN%" del /f /q "%TMPBIN%" >nul 2>&1 & exit /b 2)
"%BIN%" self-sync --gc-only >nul 2>nul
:run
"%BIN%" %*
exit /b %ERRORLEVEL%
