@echo off
REM Double-click to start WAN Combiner. Needs Python 3 from python.org.
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw "%~dp0wan_combiner.py" & exit /b)
where pythonw >nul 2>nul && (start "" pythonw "%~dp0wan_combiner.py" & exit /b)
where py >nul 2>nul && (py "%~dp0wan_combiner.py" & exit /b)
where python >nul 2>nul && (python "%~dp0wan_combiner.py" & exit /b)
echo Python was not found. Install it from https://www.python.org/downloads/
echo (tick "Add python.exe to PATH" during install), then run this again.
pause
