@echo off
.venv\Scripts\python.exe -m uvicorn attack_console.main:app --reload --port 8081
pause
