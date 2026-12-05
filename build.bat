@echo off
setlocal
python -m PyInstaller --noconfirm --clean --onefile --name K1Sync --icon "icon.ico" --add-data "templates;templates" --add-data "static;static" app.py
if errorlevel 1 exit /b %errorlevel%
echo.
echo Build complete: dist\K1Sync.exe
echo Place the EXE in a writable folder. The download folder is created beside it.
endlocal
