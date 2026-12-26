@echo off
setlocal
title ExitLag OSS - Rainbow Six Siege (Ctrl+C para salir)
rem Relay de Oracle Madrid. Cambia esta linea si cambia la IP.
set "RELAY=51.170.63.198:51821"
cd /d "%~dp0"
rem Los permisos de administrador los comprueba exitlag-client.exe.
if not exist "%~dp0exitlag-client.exe" (
  echo ERROR: falta exitlag-client.exe en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
if not exist "%~dp0wintun.dll" (
  echo ERROR: falta wintun.dll en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
if not exist "%~dp0games.toml" (
  echo ERROR: falta games.toml en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
if not exist "%~dp0relay-v1.psk" (
  echo ERROR: falta relay-v1.psk en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
echo Para salir pulsa Ctrl+C UNA vez y espera a "Rutas borradas".
echo Si despues pregunta "Terminar el trabajo por lotes", responde N.
echo.
"%~dp0exitlag-client.exe" up --game r6s --relay %RELAY% --psk-file relay-v1.psk --config games.toml
if not "%errorlevel%"=="0" echo Ha terminado con error: lee el mensaje de arriba y README-PRUEBA.txt

:fin
echo.
pause
endlocal
