@echo off
python -m pytest -q
if errorlevel 1 exit /b 1
python run_evaluation.py
