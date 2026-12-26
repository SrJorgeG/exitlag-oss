@echo off
setlocal
title ExitLag OSS - descubrir servidores de R6S
rem Relay de Oracle Madrid. Cambia esta linea si cambia la IP.
set "RELAY=51.170.63.198:51821"
cd /d "%~dp0"
rem No se usa "net session": falla si el servicio Servidor esta desactivado.
powershell -NoProfile -Command "if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 0}else{exit 1}"
if not "%errorlevel%"=="0" (
  echo ERROR: hacen falta permisos de administrador.
  echo Haz clic derecho en discover-r6s.bat y elige "Ejecutar como administrador".
  goto fin
)
if not exist "%~dp0exitlag-client.exe" (
  echo ERROR: falta exitlag-client.exe en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
if not exist "%~dp0games.toml" (
  echo ERROR: falta games.toml en esta carpeta. Lee README-PRUEBA.txt
  goto fin
)
where pktmon >nul 2>&1
if not "%errorlevel%"=="0" (
  echo ERROR: este Windows no incluye pktmon. Hace falta Windows 10 2004 o posterior.
  goto fin
)
echo Entra en una partida de Rainbow Six Siege y vuelve aqui con Alt+Tab.
pause
rem Puertos UDP locales del juego, para descartar otros programas.
powershell -NoProfile -Command "$p=(Get-Process RainbowSix* -ErrorAction SilentlyContinue).Id; if($p){Get-NetUDPEndpoint -OwningProcess $p -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique | Out-File -Encoding ascii discover-puertos.txt} else {'' | Out-File -Encoding ascii discover-puertos.txt}"
pktmon stop >nul 2>&1
pktmon filter remove >nul
pktmon filter add ExitLagUDP -t UDP >nul
pktmon start --capture --pkt-size 128 --file-name "%~dp0discover.etl"
if not "%errorlevel%"=="0" goto fin
echo Capturando 60 segundos. Sigue jugando...
timeout /t 60 /nobreak >nul
pktmon stop >nul
pktmon filter remove >nul
pktmon etl2txt "%~dp0discover.etl" --out "%~dp0discover.txt" >nul
echo.
"%~dp0exitlag-client.exe" discover --input discover.txt --local-ports discover-puertos.txt --game r6s --config games.toml
echo.
echo Los ficheros discover.* contienen IP de tu red: borralos cuando termines.

:fin
echo.
pause
endlocal
