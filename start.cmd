@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "PYEXE=%XL_STAT_PYTHON%"
set "PYARGS="
if defined PYEXE goto FOUND
if exist "%~dp0.venv\Scripts\python.exe" set "PYEXE=%~dp0.venv\Scripts\python.exe"
if defined PYEXE goto FOUND

where py >nul 2>&1
if errorlevel 1 goto FIND_PATH
REM Never put python -c with ) inside a parenthesized IF block.
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>&1
if errorlevel 1 goto FIND_PATH
set "PYEXE=py"
set "PYARGS=-3"
goto FOUND

:FIND_PATH
call :TRY_WHERE python
if defined PYEXE goto FOUND
call :TRY_WHERE python3
if defined PYEXE goto FOUND

for %%V in (315 314 313 312) do call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
if defined PYEXE goto FOUND
for %%V in (315 314 313 312) do call :TRY_FILE "C:\Python%%V\python.exe"
if defined PYEXE goto FOUND
for %%V in (315 314 313 312) do call :TRY_FILE "%ProgramFiles%\Python%%V\python.exe"
if defined PYEXE goto FOUND

echo [ERROR] Python 3.12+ not found.
echo.
echo PATH python.exe may be a Microsoft Store stub.
echo Install from https://www.python.org/downloads/ and enable Add to PATH.
echo Or: set XL_STAT_PYTHON=C:\path\to\python.exe
echo.
pause
exit /b 1

:FOUND
echo Using: "!PYEXE!" !PYARGS!
"!PYEXE!" !PYARGS! -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Need Python 3.12+. Check XL_STAT_PYTHON or recreate .venv.
  pause
  exit /b 1
)
"!PYEXE!" !PYARGS! "%~dp0xl_stat_mitm.py" start %*
set "ERR=!ERRORLEVEL!"
if not "!ERR!"=="0" pause
exit /b !ERR!

:TRY_WHERE
for /f "delims=" %%F in ('where %~1 2^>nul') do (
  call :TRY_FILE "%%~fF"
  if defined PYEXE goto :EOF
)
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
