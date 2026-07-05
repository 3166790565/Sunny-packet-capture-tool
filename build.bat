@echo off
setlocal
cd /d "%~dp0"

python -m PyInstaller ^
  --noconfirm ^
  --clean ^
  --onefile ^
  --windowed ^
  --icon NONE ^
  --uac-admin ^
  --name SunnyCapture ^
  --add-binary "SunnyNet64.dll;." ^
  app.py

if errorlevel 1 (
  echo Build failed.
  exit /b 1
)

echo Build completed: dist\SunnyCapture.exe