@echo off
cd /d "%~dp0"
echo Installation des dependances (la premiere fois seulement)...
py -m pip install -r requirements.txt --quiet
if errorlevel 1 python -m pip install -r requirements.txt --quiet
echo Lancement de Onion Browser...
py onion_browser.py
if errorlevel 1 python onion_browser.py
pause
