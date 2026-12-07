@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating Python virtual environment...
    python -m venv .venv
    call .venv\Scripts\activate.bat
    pip install --upgrade pip
    pip install -r requirements.txt
) else (
    call .venv\Scripts\activate.bat
)

if not exist ".env" (
    copy ".env.example" ".env" >nul
)

echo Initializing DataShield database and seeding synthetic demo records (idempotent)...
python scripts\seed_data.py

echo Starting DataShield Banking & Security Application at http://127.0.0.1:5000 ...
python run.py
endlocal
