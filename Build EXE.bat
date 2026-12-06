@echo off
REM Builds "WAN Combiner.exe" (with its logo) into the dist folder.
cd /d "%~dp0"
set EXTRA=
if exist "%~dp0wan_combiner.ico" set EXTRA=--icon "%~dp0wan_combiner.ico" --add-data "%~dp0wan_combiner.ico;."
py -m pip install --upgrade pyinstaller || python -m pip install --upgrade pyinstaller
py -m PyInstaller --noconfirm --onefile --windowed --name "WAN Combiner" %EXTRA% wan_combiner.py || python -m PyInstaller --noconfirm --onefile --windowed --name "WAN Combiner" %EXTRA% wan_combiner.py
echo.
echo Done. Your app is here: dist\WAN Combiner.exe
pause
