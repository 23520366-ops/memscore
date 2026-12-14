@echo off
chcp 65001 >nul
title Tai file mau demo
pushd "%~dp0"
if not exist "app\.venv\Scripts\python.exe" (
    echo Dang chuan bi moi truong Python lan dau, vui long cho...
    call run_demo.bat --dry-run
)
echo Dang tai 2 file .exe va 3 file .apk sach tu trang chinh thuc...
"app\.venv\Scripts\python.exe" scripts\download_samples.py
echo.
echo Xong. Cac file nam trong thu muc samples, keo tha vao trang demo de phan tich.
start "" "%~dp0samples"
pause
popd
