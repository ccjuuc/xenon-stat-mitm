@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "PYEXE="

if defined XL_STAT_PYTHON if exist "%XL_STAT_PYTHON%" (
  set "PYEXE=%XL_STAT_PYTHON%"
  goto FOUND
)

where py >nul 2>&1
if errorlevel 1 goto FIND_PATH
REM Never put python -c with ) inside a parenthesized IF block.
py -3 -c "import sys; raise SystemExit(0 if sys.version_info.major*100+sys.version_info.minor>=310 else 1)" >nul 2>&1
if errorlevel 1 goto FIND_PATH
echo Using: py -3
py -3 "%~dp0xl_stat_mitm.py" start %*
set "ERR=!ERRORLEVEL!"
if not "!ERR!"=="0" pause
exit /b !ERR!

:FIND_PATH
call :TRY_WHERE python
if defined PYEXE goto FOUND
call :TRY_WHERE python3
if defined PYEXE goto FOUND

call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "C:\Python312\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "C:\Python311\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "%ProgramFiles%\Python312\python.exe"
if defined PYEXE goto FOUND
call :TRY_FILE "%ProgramFiles%\Python311\python.exe"
if defined PYEXE goto FOUND

call :TRY_FILE "H:\chromium_repo_tool\depot_tools\bootstrap-2@3_11_8_chromium_35_bin\python3\bin\python3.exe"
if defined PYEXE goto FOUND

echo [ERROR] Python 3.10+ not found.
echo.
echo PATH python.exe may be a Microsoft Store stub.
echo Install from https://www.python.org/downloads/ and enable Add to PATH.
echo Or: set XL_STAT_PYTHON=C:\path\to\python.exe
echo.
pause
exit /b 1

:FOUND
echo Using: !PYEXE!
"!PYEXE!" "%~dp0xl_stat_mitm.py" start %*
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
set "CAND=%~1"
if not exist "%CAND%" goto :EOF
for %%Z in ("%CAND%") do if %%~zZ LEQ 4096 goto :EOF
"%CAND%" -c "import sys; raise SystemExit(0 if sys.version_info.major*100+sys.version_info.minor>=310 else 1)" >nul 2>&1
if errorlevel 1 goto :EOF
set "PYEXE=%CAND%"
goto :EOF
