@echo off
setlocal
title ExitLag OSS - directo contra relay
rem Relay de Oracle Madrid. Cambia esta linea si cambia la IP.
set "RELAY=51.170.63.198:51821"
cd /d "%~dp0"
if not exist "%~dp0exitlag-client.exe" (
  echo ERROR: falta exitlag-client.exe en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
if not exist "%~dp0relay-v1.psk" (
  echo ERROR: falta relay-v1.psk en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
rem Fecha con PowerShell: el formato de %%DATE%% cambia con el idioma de Windows.
set "STAMP="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-Date).ToString('yyyyMMdd-HHmmss',[Globalization.CultureInfo]::InvariantCulture)"`) do set "STAMP=%%i"
if not defined STAMP set "STAMP=sin-fecha-%RANDOM%"
"%~dp0exitlag-client.exe" bench --relay %RELAY% --psk-file relay-v1.psk --json "bench-r6s-%STAMP%.json" %*
if not "%errorlevel%"=="0" echo Ha terminado con error: lee el mensaje de arriba y README-PRUEBA.txt

:fin
echo.
pause
endlocal
