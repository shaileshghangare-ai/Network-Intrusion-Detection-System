@echo off
setlocal
cd /d "%~dp0"
echo Network Intrusion Detection System  /  0.2.0
echo 1. Safe offline demo
echo 2. Automated tests
echo 3. Live monitoring - optional, authorized adapters only
echo 4. Exit
choice /C 1234 /N /M "Choose 1, 2, 3 or 4: "
if errorlevel 4 exit /b
if errorlevel 3 goto live
if errorlevel 2 goto tests
py -3 -B app.py
goto done
:tests
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -B -m unittest -v
) else (
  py -3 -B -m unittest -v
)
goto done
:live
if not exist ".venv\Scripts\python.exe" (
 echo Read README.md for optional live setup.
 goto done
)
".venv\Scripts\python.exe" -B app.py --live
:done
pause
