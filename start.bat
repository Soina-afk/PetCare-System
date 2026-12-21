@echo off
title PetCare Server
echo ============================================
echo   PetCare Boarding Management System
echo   Starting server on port 8000...
echo ============================================
start "" http://127.0.0.1:8000/login.html
python "%~dp0backend\app.py"
pause
