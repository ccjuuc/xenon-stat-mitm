@echo off
setlocal EnableExtensions
cd /d "%~dp0"

REM Build Windows onedir: dist\xl_stat_mitm\xl_stat_mitm.exe + _internal\

set "PYEXE=%XL_STAT_PYTHON%"
set "PYARGS="
if defined PYEXE goto CHECK_PYTHON
if exist "%~dp0.venv\Scripts\python.exe" set "PYEXE=%~dp0.venv\Scripts\python.exe"
if defined PYEXE goto CHECK_PYTHON

where py >nul 2>&1
if errorlevel 1 goto FIND_PATH
REM Keep Python commands containing parentheses outside IF/FOR blocks.
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>&1
if errorlevel 1 goto FIND_PATH
set "PYEXE=py"
set "PYARGS=-3"
goto CHECK_PYTHON

:FIND_PATH
call :TRY_WHERE python
if defined PYEXE goto CHECK_PYTHON
call :TRY_WHERE python3
if defined PYEXE goto CHECK_PYTHON
for %%V in (315 314 313 312) do call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
if defined PYEXE goto CHECK_PYTHON
for %%V in (315 314 313 312) do call :TRY_FILE "C:\Python%%V\python.exe"
if defined PYEXE goto CHECK_PYTHON
for %%V in (315 314 313 312) do call :TRY_FILE "%ProgramFiles%\Python%%V\python.exe"
if defined PYEXE goto CHECK_PYTHON

echo [ERROR] Python 3.12+ not found. Install it or set XL_STAT_PYTHON.
exit /b 1

:CHECK_PYTHON
echo Using: "%PYEXE%" %PYARGS%
"%PYEXE%" %PYARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" || (
  echo [ERROR] Need Python 3.12+. Check XL_STAT_PYTHON or recreate .venv.
  exit /b 1
)

echo [1/3] pip install deps + pyinstaller
"%PYEXE%" %PYARGS% -m pip install -r requirements.txt pyinstaller -q
if errorlevel 1 exit /b 1

echo [2/3] pyinstaller onedir
REM Build separately: never remove the deployed folder or its user configs/logs.
"%PYEXE%" %PYARGS% -m PyInstaller --noconfirm --clean --distpath build\package --workpath build\pyinstaller xl_stat_mitm.spec
if errorlevel 1 exit /b 1

echo [3/3] update program and preserve editable configs
REM Refuse deployment before touching dist when its executable is in use.
powershell.exe -NoProfile -NonInteractive -Command "$target = [System.IO.Path]::GetFullPath('dist\xl_stat_mitm\xl_stat_mitm.exe'); try { $running = Get-CimInstance Win32_Process -Filter 'Name=''xl_stat_mitm.exe''' -ErrorAction Stop | Where-Object { $_.ExecutablePath -eq $target }; if ($running) { Write-Host '[ERROR] xl_stat_mitm is running. Close it and retry. New package preserved in build\package.'; exit 1 } } catch { Write-Host '[ERROR] Cannot check running processes. New package preserved in build\package.'; exit 1 }"
if errorlevel 1 exit /b 1
REM Mirror only bundled runtime files so old mitmproxy/Python files cannot linger.
robocopy "build\package\xl_stat_mitm\_internal" "dist\xl_stat_mitm\_internal" /MIR /R:0 /W:0 /NFL /NDL /NJH /NJS
if errorlevel 8 (
  echo [ERROR] Could not update runtime. Close xl_stat_mitm and retry.
  exit /b 1
)
robocopy "build\package\xl_stat_mitm" "dist\xl_stat_mitm" /E /XD _internal /R:0 /W:0 /NFL /NDL /NJH /NJS
if errorlevel 8 (
  echo [ERROR] Could not update program. Close xl_stat_mitm and retry.
  exit /b 1
)
for %%F in (host_map.json env_map.json decode_rules.json response_rules.json browser_args.json XunleiBrowser_test_browser_args.json XunleiBrowser_online_browser_args.json) do (
  if not exist "dist\xl_stat_mitm\%%F" (
    copy /y "%%F" "dist\xl_stat_mitm\%%F" >nul
    if errorlevel 1 exit /b 1
  )
)

echo.
echo Share this folder (exe + _internal + configs):
echo   %~dp0dist\xl_stat_mitm\
echo.
dir "dist\xl_stat_mitm\xl_stat_mitm.exe"
dir "dist\xl_stat_mitm\host_map.json"
dir "dist\xl_stat_mitm\env_map.json"
dir "dist\xl_stat_mitm\decode_rules.json"
dir "dist\xl_stat_mitm\response_rules.json"
dir "dist\xl_stat_mitm\browser_args.json"
dir "dist\xl_stat_mitm\XunleiBrowser_test_browser_args.json"
dir "dist\xl_stat_mitm\XunleiBrowser_online_browser_args.json"
exit /b 0

:TRY_WHERE
for /f "delims=" %%F in ('where %~1 2^>nul') do call :TRY_FILE "%%~fF"
goto :EOF

:TRY_FILE
if defined PYEXE goto :EOF
set "CAND=%~1"
if not exist "%CAND%" goto :EOF
for %%Z in ("%CAND%") do if %%~zZ LEQ 4096 goto :EOF
"%CAND%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>&1
if errorlevel 1 goto :EOF
set "PYEXE=%CAND%"
goto :EOF
