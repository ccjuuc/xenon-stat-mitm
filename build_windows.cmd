@echo off
setlocal EnableExtensions
cd /d "%~dp0"

REM Build Windows onedir: dist\xl_stat_mitm\xl_stat_mitm.exe + _internal\

set "PYEXE=%XL_STAT_PYTHON%"
if not defined PYEXE (
  if exist "H:\chromium_repo_tool\depot_tools\bootstrap-2@3_11_8_chromium_35_bin\python3\bin\python3.exe" (
    set "PYEXE=H:\chromium_repo_tool\depot_tools\bootstrap-2@3_11_8_chromium_35_bin\python3\bin\python3.exe"
  )
)
if not defined PYEXE set "PYEXE=python"

echo Using: %PYEXE%
"%PYEXE%" -c "import sys; assert sys.version_info >= (3,10)" || (
  echo [ERROR] Need Python 3.10+
  exit /b 1
)

echo [1/3] pip install deps + pyinstaller
"%PYEXE%" -m pip install -r requirements.txt pyinstaller -q
if errorlevel 1 exit /b 1

echo [2/3] pyinstaller onedir
if exist build rmdir /s /q build
if exist dist\xl_stat_mitm rmdir /s /q dist\xl_stat_mitm
if exist dist\xl_stat_mitm.exe del /f /q dist\xl_stat_mitm.exe
"%PYEXE%" -m PyInstaller --noconfirm --clean xl_stat_mitm.spec
if errorlevel 1 exit /b 1

echo [3/3] copy editable configs next to exe
copy /y "host_map.json" "dist\xl_stat_mitm\host_map.json" >nul
if errorlevel 1 (
  echo [WARN] failed to copy host_map.json next to exe
)
copy /y "env_map.json" "dist\xl_stat_mitm\env_map.json" >nul
if errorlevel 1 (
  echo [WARN] failed to copy env_map.json next to exe
)
copy /y "decode_rules.json" "dist\xl_stat_mitm\decode_rules.json" >nul
if errorlevel 1 (
  echo [WARN] failed to copy decode_rules.json next to exe
)

echo.
echo Share this folder (exe + _internal + configs):
echo   %~dp0dist\xl_stat_mitm\
echo.
dir "dist\xl_stat_mitm\xl_stat_mitm.exe"
dir "dist\xl_stat_mitm\host_map.json"
dir "dist\xl_stat_mitm\env_map.json"
dir "dist\xl_stat_mitm\decode_rules.json"
exit /b 0
