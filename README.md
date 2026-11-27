# SeguriFerch Web

Interfaz web para `vulnscan.py`: escribes la IP de un dispositivo, se ejecuta nmap
(puertos abiertos, servicios y scripts de vulnerabilidades) y se muestra un informe
con soluciones (usa `kb.json`). El informe se puede descargar como HTML o imprimir a PDF.

## Uso (Kali / Linux)
    sudo apt install nmap
    pip install -r requirements.txt        # o: sudo apt install python3-flask
    sudo python3 app.py                    # root para -sS; sin root usa -sT
    # al iniciar muestra las direcciones, por ejemplo http://127.0.0.1:5000 y http://192.168.1.20:5000

## Modo XML
Sube el XML de una práctica anterior (`-oX`) y se genera el informe sin volver a escanear (equivale a `--xml` de vulnscan.py).

## Perfiles
- Rápido: top 1000 puertos + versiones de servicios
- Estándar: Rápido + `--script=vuln`
- Completo: `-p- -sV --script=vuln -T5 --min-rate 50` (igual que vulnscan.py)

## Notas de seguridad
- Escanea SOLO equipos propios o con autorización expresa (la página exige confirmarlo).
- Por defecto no tiene login: quien abra la página puede lanzar escaneos desde tu equipo. Compártela solo con gente de confianza (opcional: `SEGURIFERCH_CLAVE` pide contraseña y `SEGURIFERCH_SOLO_PRIVADAS=1` limita a redes privadas).
- Solo acepta una IP o nombre de host (sin rangos); nmap se invoca sin shell.
- `vulnscan.py` y `kb.json` siguen funcionando por línea de comandos sin cambios.
- Los informes quedan en la carpeta `scans/`.
- vulnscan.py usa solo la librería estándar; la interfaz web agrega Flask.

## Compartirlo
- **Misma red (clase/laboratorio):** inicia con `sudo python3 app.py` y pasa a los demás la dirección que imprime,
  por ejemplo `http://192.168.1.20:5000` (tu IP la ves con `ip a`).
- **Por internet:** `cloudflared tunnel --url http://127.0.0.1:5000` da una URL https pública mientras tu equipo esté encendido.
- El campo del objetivo acepta una IP, un host o una URL (`http://servidor.local/login` → se escanea `servidor.local`).
