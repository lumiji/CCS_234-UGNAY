@echo off
setlocal
cd /d "%~dp0"
title UGNAY

set "UGNAY_PYTHON=python"
set "UGNAY_PYTHON_ARGS="
if exist ".venv\Scripts\python.exe" (
    set "UGNAY_PYTHON=%~dp0.venv\Scripts\python.exe"
) else (
    py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
    if not errorlevel 1 (
        set "UGNAY_PYTHON=py"
        set "UGNAY_PYTHON_ARGS=-3"
    )
)

"%UGNAY_PYTHON%" %UGNAY_PYTHON_ARGS% -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if errorlevel 1 (
    echo Python 3.11 or newer is required. Follow the installation steps in README.md.
    goto :failed
)

"%UGNAY_PYTHON%" %UGNAY_PYTHON_ARGS% -c "import reportlab" >nul 2>&1
if errorlevel 1 (
    echo Install the required dependencies by running this command in the project folder:
    echo "%UGNAY_PYTHON%" %UGNAY_PYTHON_ARGS% -m pip install -r requirements.txt
    goto :failed
)

echo Starting UGNAY. Open the address printed below in your browser.
echo Keep this window open while using UGNAY. Press Ctrl+C to stop.
echo.
"%UGNAY_PYTHON%" %UGNAY_PYTHON_ARGS% main.py %*
set "UGNAY_EXIT_CODE=%errorlevel%"
if "%UGNAY_EXIT_CODE%"=="0" exit /b 0

echo.
echo UGNAY stopped with an error. Review the message above.
pause
exit /b %UGNAY_EXIT_CODE%

:failed
echo.
pause
exit /b 1
