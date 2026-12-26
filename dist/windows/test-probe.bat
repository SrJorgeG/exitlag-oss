@echo off
setlocal
title ExitLag OSS - prueba del relay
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
echo Midiendo la ruta hasta el relay %RELAY% ...
echo.
"%~dp0exitlag-client.exe" probe --relay %RELAY% --psk-file relay-v1.psk --count 40
if not "%errorlevel%"=="0" echo Ha terminado con error: lee el mensaje de arriba y README-PRUEBA.txt

:fin
echo.
pause
endlocal
