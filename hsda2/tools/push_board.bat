@echo off
rem Copies the HSDA firmware, this board's config and keys to an ESP32 running MicroPython.
rem   usage:  push_board.bat COM9 A        (classic ESP32  = node A)
rem           push_board.bat COM10 B       (ESP32-S3       = node B)
rem Close Thonny / any serial monitor first. Needs:  pip install mpremote
if "%~2"=="" (echo usage: push_board.bat COMx A^|B & exit /b 1)
cd /d "%~dp0.."
echo [1/5] main.py        & mpremote connect %1 fs cp firmware\main.py :main.py          || goto :err
echo [2/5] hsda_lib.py    & mpremote connect %1 fs cp firmware\hsda_lib.py :hsda_lib.py  || goto :err
echo [3/5] config.json    & mpremote connect %1 fs cp firmware\config_%2.json :config.json || goto :err
echo [4/5] keys.json      & mpremote connect %1 fs cp keys\keys_%2.json :keys.json       || goto :err
echo [5/5] resetting board & mpremote connect %1 reset
echo Done. To watch the board:  mpremote connect %1 repl     (leave with Ctrl+X)
exit /b 0
:err
echo FAILED - see the message above. Is the port right and free? Is MicroPython installed?
exit /b 1
