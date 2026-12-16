@echo off
rem Builds dist\HSDA-Console.exe  (run from this folder; needs: pip install flask pyserial pyinstaller)
cd /d "%~dp0"
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name HSDA-Console ^
  --paths ..\firmware --add-data "console_ui.html;." console_app.py
if errorlevel 1 (echo BUILD FAILED & exit /b 1)
echo.
echo Built: %~dp0dist\HSDA-Console.exe
echo Put keys_A.json / keys_B.json next to the exe only if you want the "Software token" mode.
