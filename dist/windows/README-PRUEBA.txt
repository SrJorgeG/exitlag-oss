EXITLAG OSS - PRUEBA EN WINDOWS CON RAINBOW SIX SIEGE
=====================================================

QUÉ HACE
Envía por el relay de Oracle Madrid solo el UDP de los servidores europeos de
R6S. El resto (Ubisoft Connect, navegador, Discord...) sigue por tu conexión
normal.

Que vaya mejor o peor que tu ruta directa depende de tu operadora. Mídelo antes
con bench-r6s.bat: si el relay sale peor, no te compensa usarlo.


1. FICHEROS NECESARIOS (todos en la misma carpeta)

  exitlag-client.exe   el cliente
  wintun.dll           adaptador de red virtual (ver abajo)
  games.toml           servidores y puertos de cada juego
  relay-v1.psk         tu clave. Es secreta: no la compartas ni la subas a GitHub
  *.bat                accesos directos

  wintun.dll se descarga de https://www.wintun.net (versión 0.14.1). Copia
  bin\amd64\wintun.dll del ZIP. SHA-256:
    ZIP  07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
    DLL  e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce

  Descomprime todo antes de usarlo: no lo ejecutes desde dentro de un ZIP.


2. ANTES DE JUGAR (no hace falta ser administrador)

  test-probe.bat   comprueba que el relay contesta. Pérdida normal: 0 %.
  bench-r6s.bat    compara tu ruta directa con la del relay (unos 20 segundos).

  En la tabla, "diferencia" es relay menos directo: en negativo gana el relay. El
  destino que más se parece a R6S es "Azure West Europe". Los DNS solo sirven de
  referencia, porque contesta un servidor cercano distinto en cada ruta.

  Otras opciones:
    bench-r6s.bat --count 200
    bench-r6s.bat --target 1.1.1.1:53
  Un destino nuevo tiene que estar también en el games.toml del relay.

  Además de la tabla, cada ejecución guarda en esta carpeta un fichero
  bench-r6s-AAAAMMDD-HHMMSS.json con la fecha y hora de tu PC, por ejemplo
  bench-r6s-20261226-182031.json. Lleva el resumen y todas las muestras, para
  hacer gráficas. No contiene tu clave ni tu IP, pero sí la del relay. Para
  guardarlo en otro sitio, añade --json otro-nombre.json


3. JUGAR

  1. Cierra el juego y desactiva otras VPN (también WireGuard).
  2. Clic derecho en play-r6s.bat > "Ejecutar como administrador".
  3. Espera a "Túnel activo" y abre entonces el juego.
  4. Al terminar, cierra primero el juego. Después pulsa Ctrl+C una vez en la
     ventana y espera a "Rutas borradas".

  Abre y cierra el túnel siempre con el juego cerrado: hacerlo en plena partida
  cambia tu IP para el servidor y te puede echar.

  Cada 5 segundos aparece una línea como esta:

    RTT 9.1 ms (min 8.7) jitter 0.4 | pérdida 0.0 % bajada 0.0 % |
    TX 5210 paq 812 KB (60/s) | RX 5190 paq 1903 KB (60/s) | directo 340 paq

    RTT      ida y vuelta entre tu PC y el relay (no hasta el servidor del juego)
    pérdida  sondas al relay sin respuesta
    TX / RX  tráfico del juego por el relay. En partida deben subir los dos
    directo  paquetes hacia Azure que no son del juego y salen por tu conexión

  Usa el ping del marcador del juego para comparar con y sin túnel.


4. SI ALGO FALLA

  La ventana parece congelada
      Al hacer clic dentro de ella, Windows la pone en modo selección y la deja
      en pausa. Pulsa Esc. No hagas clic dentro mientras juegas.

  "Hacen falta permisos de administrador"
      Clic derecho > Ejecutar como administrador.

  "Falta wintun.dll" o "no se pudo cargar"
      Copia la versión amd64 junto a exitlag-client.exe.

  "El relay no contesta"
      Relay parado, relay-v1.psk equivocada, o router/antivirus que bloquea UDP
      51821. Prueba con el móvil como punto de acceso para descartar tu red.

  "Ya hay otro exitlag-client en marcha"
      Ciérralo con Ctrl+C o desde el Administrador de tareas.

  TX sigue a 0 en plena partida
      Los servidores no están en el perfil. Comprueba en
      Documentos\My Games\Rainbow Six - Siege\<id>\GameSettings.ini
      que DataCenterHint sea playfab/westeurope o playfab/northeurope. Si ya lo
      es, ejecuta discover-r6s.bat durante la partida y guarda el resultado.

  TX sube y RX sigue a 0
      El relay no permite esos destinos: tiene que arrancar con --games-config y
      el mismo games.toml.

  La sesión se renueva ("sesión renovada")
      El relay se reinició o hubo un corte largo. El túnel se recupera solo, pero
      la partida puede desconectarse.

  Se ha cerrado de golpe y algo no conecta
      Windows borra el adaptador y sus rutas al morir el programa. Si dudas,
      vuelve a abrir play-r6s.bat y ciérralo con Ctrl+C, o reinicia el PC.


5. LÍMITES CONOCIDOS

  - Solo IPv4 y solo servidores de Europa (Países Bajos e Irlanda).
  - Hacia Azure Europa funcionan TCP, UDP y ping. No funcionan tracert ni
    protocolos de VPN como GRE o ESP.
  - El cliente no toca el proceso del juego: usa Wintun, el mismo adaptador que
    WireGuard. Aun así, nadie puede garantizar qué hará BattlEye en el futuro.
