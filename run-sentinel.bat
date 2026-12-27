@echo off
setlocal

set "ROOT=%~dp0"
set "BACKEND=%ROOT%backend"
set "FRONTEND=%ROOT%frontend"

where python >nul 2>&1
if errorlevel 1 (
  echo Python was not found. Install Python 3.11 or newer and try again.
  pause
  exit /b 1
)

where npm >nul 2>&1
if errorlevel 1 (
  echo Node.js/npm was not found. Install Node.js 18 or newer and try again.
  pause
  exit /b 1
)

if not exist "%BACKEND%\.venv\Scripts\python.exe" (
  echo Creating the backend virtual environment...
  pushd "%BACKEND%"
  python -m venv .venv
  if errorlevel 1 (
    echo Could not create the Python virtual environment.
    popd
    pause
    exit /b 1
  )
  "%BACKEND%\.venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
  if errorlevel 1 (
    echo Could not install backend dependencies.
    popd
    pause
    exit /b 1
  )
  popd
)

if not exist "%FRONTEND%\node_modules" (
  echo Installing frontend dependencies...
  pushd "%FRONTEND%"
  call npm.cmd ci
  if errorlevel 1 (
    echo Could not install frontend dependencies.
    popd
    pause
    exit /b 1
  )
  popd
)

echo Closing any old SENTINEL-SC processes on ports 8000 and 5173...
for /f "tokens=5" %%P in ('netstat -ano ^| findstr ":8000 .*LISTENING"') do taskkill /PID %%P /F >nul 2>&1
for /f "tokens=5" %%P in ('netstat -ano ^| findstr ":5173 .*LISTENING"') do taskkill /PID %%P /F >nul 2>&1

echo Starting SENTINEL-SC backend on http://127.0.0.1:8000...
start "SENTINEL-SC Backend" cmd /k "cd /d "%BACKEND%" && .venv\Scripts\python.exe -m uvicorn sentinel.app:app --host 127.0.0.1 --port 8000"

timeout /t 2 /nobreak >nul

echo Starting SENTINEL-SC frontend on http://127.0.0.1:5173...
start "SENTINEL-SC Frontend" cmd /k "cd /d "%FRONTEND%" && call npm.cmd run dev"

timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5173"

echo.
echo SENTINEL-SC is starting.
echo Frontend: http://127.0.0.1:5173
 echo Backend:  http://127.0.0.1:8000
 echo Close the two SENTINEL-SC terminal windows to stop the servers.
endlocal
