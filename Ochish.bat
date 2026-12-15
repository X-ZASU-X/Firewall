@echo off
cd /d "%~dp0"
python windows_firewall_gui.py
if errorlevel 1 (
    echo.
    echo Ilova ochilmadi. Python 3 va Tkinter o'rnatilganini tekshiring.
    pause
)
