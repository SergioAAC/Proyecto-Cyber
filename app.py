#!/usr/bin/env python3
"""SeguriFerch Web - interfaz web para vulnscan.py (nmap + reporte con soluciones).
Uso:  sudo python3 app.py        (root para -sS; sin root usa -sT)
SOLO escanea equipos propios o con autorizacion expresa."""
import argparse, hmac, ipaddress, os, re, shutil, socket, subprocess, threading, time, uuid
from urllib.parse import urlsplit
from flask import Flask, Response, jsonify, render_template, request, send_file
import vulnscan as vs

BASE = os.path.dirname(os.path.abspath(__file__))
SCANS = os.path.join(BASE, "scans")
os.makedirs(SCANS, exist_ok=True)
app = Flask(__name__)
JOBS, LOCK, MAX_ACTIVOS = {}, threading.Lock(), 2
CLAVE = os.environ.get("SEGURIFERCH_CLAVE", "")                       # opcional: contrasena de acceso
SOLO_PRIVADAS = os.environ.get("SEGURIFERCH_SOLO_PRIVADAS") == "1"      # opcional: limitar a redes privadas
SOLO_TCP = os.environ.get("SEGURIFERCH_TCP_CONNECT") == "1"            # fuerza -sT (contenedores sin raw sockets)

PERFILES = {
    "rapido":   ["-sV", "--top-ports", "1000", "-T4"],
    "estandar": ["-sV", "--top-ports", "1000", "-T4", "--script=vuln"],
    "completo": ["-sV", "-p-", "-T5", "--min-rate", "50", "--script=vuln"],  # igual que vulnscan.py
}
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?")


def extraer_host(v):
    """Acepta IP, host o URL (http://host:puerto/ruta) y devuelve solo el host."""
    v = v.strip()
    if "://" in v or ("/" in v and not re.fullmatch(r"[\d.]+/\d+", v)):
        return urlsplit(v if "://" in v else "//" + v).hostname or v
    if re.fullmatch(r"[^:/\s]+:\d{1,5}", v):
        return v.rsplit(":", 1)[0]
    return v


def objetivo_valido(v):
    """Solo una IP o un nombre de host (sin rangos, sin opciones)."""
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(HOST_RE.fullmatch(v))


def resolver_destino(v):
    """Devuelve (ip, None) o (None, mensaje). Se escanea la IP ya resuelta, no el nombre."""
    try:
        ips = [ipaddress.ip_address(v)]
    except ValueError:
        try:
            ips = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in socket.getaddrinfo(v, None)]
        except OSError:
            return None, "No se pudo resolver el host."
    ips.sort(key=lambda i: i.version)
    if ips[0].version != 4:
        return None, "Por ahora solo se soportan direcciones IPv4."
    if SOLO_PRIVADAS and not all(i.is_private or i.is_loopback or i.is_link_local for i in ips):
        return None, "Esta instalacion solo permite equipos de red privada (laboratorio)."
    return str(ips[0]), None


@app.before_request
def proteger():
    if not CLAVE:
        return None
    a = request.authorization
    if a and hmac.compare_digest((a.password or "").encode(), CLAVE.encode()):
        return None
    return Response("Acceso restringido", 401, {"WWW-Authenticate": 'Basic realm="SeguriFerch"'})


def construir(hosts, kb):
    conteo = {k: 0 for k in vs.SEVERIDAD_ORDEN}
    out = []
    for h in hosts:
        hall = [("Host", f) for f in h["host_hallazgos"]]
        hall += [(f"{p['puerto']}/{p['proto']}", f) for p in h["puertos"] for f in p["hallazgos"]]
        hall.sort(key=lambda x: vs.SEVERIDAD_ORDEN[x[1]["severidad"]])
        items = []
        for donde, f in hall:
            titulo, sols = vs.recomendar(kb, f)
            conteo[f["severidad"]] += 1
            items.append({"donde": donde, "titulo": titulo, "soluciones": sols, "severidad": f["severidad"],
                          "script": f["script"], "cves": f["cves"], "salida": f["salida"], "nvd": f.get("nvd", [])})
        puertos = [{**{k: p[k] for k in ("puerto", "proto", "servicio", "producto", "version", "razon")},
                    "recomendacion": " ".join(kb["servicios"].get(p["servicio"], []))} for p in h["puertos"]]
        out.append({"ip": h["ip"], "nombre": h["nombre"], "so": h["so"], "puertos": puertos, "hallazgos": items})
    return {"hosts": out, "conteo": conteo, "generales": kb["generales"]}


def procesar_xml(job, xml_path, objetivo):
    hosts = vs.parsear_xml(xml_path)
    vs.enriquecer(hosts, job["nvd"])
    kb = vs.cargar_kb()
    vs.generar_html(hosts, kb, os.path.join(SCANS, job["id"] + ".html"), objetivo)
    job["resultado"] = construir(hosts, kb)


def ejecutar(job):
    xml_path = os.path.join(SCANS, job["id"] + ".xml")
    tipo = "-sS" if hasattr(os, "geteuid") and os.geteuid() == 0 and not SOLO_TCP else "-sT"
    cmd = ["nmap", "-v", "--reason", "-Pn", "-n", tipo, "--stats-every", "5s", "-oX", xml_path,
           *PERFILES[job["perfil"]], job.get("destino", job["objetivo"])]  # lista de argumentos: sin shell
    job["log"].append("$ " + " ".join(cmd))
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        job["proc"] = p
        for linea in p.stdout:
            linea = linea.rstrip()
            if linea:
                job["log"].append(linea)
                del job["log"][:-400]
                m = re.search(r"About ([\d.]+)% done", linea)
                if m:
                    job["progreso"] = float(m.group(1))
        p.wait()
        if job["estado"] == "cancelado":
            return
        if p.returncode != 0:
            raise RuntimeError(f"nmap termino con error (codigo {p.returncode}).")
        job["log"].append("[*] Analizando resultados...")
        procesar_xml(job, xml_path, job["objetivo"])
        job["progreso"], job["estado"] = 100, "completado"
    except Exception as e:
        if job["estado"] != "cancelado":
            job["estado"], job["error"] = "error", str(e)


def nuevo_job(objetivo, perfil, nvd):
    job = {"id": uuid.uuid4().hex, "objetivo": objetivo, "perfil": perfil, "nvd": nvd, "estado": "ejecutando",
           "progreso": 0, "log": [], "resultado": None, "error": None, "t": time.time()}
    with LOCK:
        for k in sorted(JOBS, key=lambda k: JOBS[k]["t"])[:-30]:
            JOBS.pop(k, None)
        JOBS[job["id"]] = job
    return job


def error(msg, code=400):
    return jsonify(error=msg), code


@app.get("/")
def index():
    return render_template("index.html", nmap=shutil.which("nmap") is not None,
                           root=hasattr(os, "geteuid") and os.geteuid() == 0)


@app.post("/api/scan")
def api_scan():
    d = request.get_json(silent=True) or {}
    objetivo, perfil = extraer_host(str(d.get("objetivo", ""))), d.get("perfil", "rapido")
    if not objetivo_valido(objetivo):
        return error("Ingresa una IP (ej. 192.168.1.50) o una URL/host (ej. http://servidor.local). No se permiten rangos.")
    destino, msg = resolver_destino(objetivo)
    if msg:
        return error(msg)
    if perfil not in PERFILES:
        return error("Perfil de escaneo no valido.")
    if d.get("autorizado") is not True:
        return error("Debes confirmar que tienes autorizacion sobre el objetivo.")
    if shutil.which("nmap") is None:
        return error("nmap no esta instalado en el servidor (sudo apt install nmap).", 500)
    if sum(j["estado"] == "ejecutando" for j in JOBS.values()) >= MAX_ACTIVOS:
        return error("Hay demasiados escaneos en curso. Espera a que termine alguno.", 429)
    job = nuevo_job(objetivo, perfil, bool(d.get("nvd")))
    job["destino"] = destino
    threading.Thread(target=ejecutar, args=(job,), daemon=True).start()
    return jsonify(id=job["id"])


@app.post("/api/demo")
def api_demo():
    job = nuevo_job("demo (192.168.1.50)", "demo", False)
    try:
        procesar_xml(job, os.path.join(BASE, "sample", "demo.xml"), job["objetivo"])
        job["estado"], job["progreso"] = "completado", 100
    except Exception as e:
        job["estado"], job["error"] = "error", str(e)
    return jsonify(id=job["id"])


@app.post("/api/xml")
def api_xml():
    f = request.files.get("xml")
    if not f:
        return error("Selecciona un archivo XML de nmap.")
    datos = f.read(5_000_001)
    if len(datos) > 5_000_000:
        return error("El XML es demasiado grande (maximo 5 MB).")
    job = nuevo_job("XML: " + os.path.basename(f.filename or "nmap.xml")[:60], "xml", request.form.get("nvd") == "1")
    ruta = os.path.join(SCANS, job["id"] + ".xml")
    with open(ruta, "wb") as out:
        out.write(datos)
    try:
        procesar_xml(job, ruta, job["objetivo"])
        job["estado"], job["progreso"] = "completado", 100
    except Exception:
        return error("El archivo no es un XML de nmap valido.")
    return jsonify(id=job["id"])


def get_job(jid):
    return JOBS.get(jid) if re.fullmatch(r"[0-9a-f]{32}", jid) else None


@app.get("/api/scan/<jid>")
def api_estado(jid):
    j = get_job(jid)
    if not j:
        return error("Escaneo no encontrado.", 404)
    datos = {k: j[k] for k in ("id", "objetivo", "perfil", "estado", "progreso", "resultado", "error")}
    datos["log"] = j["log"][-150:]
    return jsonify(datos)


@app.post("/api/scan/<jid>/cancelar")
def api_cancelar(jid):
    j = get_job(jid)
    if not j:
        return error("Escaneo no encontrado.", 404)
    if j["estado"] == "ejecutando":
        j["estado"] = "cancelado"
        if j.get("proc"):
            j["proc"].terminate()
    return jsonify(ok=True)


@app.get("/api/scan/<jid>/reporte")
def api_reporte(jid):
    j = get_job(jid)
    ruta = os.path.join(SCANS, jid + ".html")
    if not j or not os.path.exists(ruta):
        return error("Reporte no disponible.", 404)
    return send_file(ruta, as_attachment=True, download_name=f"reporte_{jid[:8]}.html")


def ip_local():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.connect(("10.255.255.255", 1))
            return c.getsockname()[0]
    except OSError:
        return "127.0.0.1"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0", help="0.0.0.0 = accesible desde otros equipos de la red.")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)))
    a = ap.parse_args()
    print(f"\n[+] Abre en tu navegador:  http://127.0.0.1:{a.port}   o desde otro equipo:  http://{ip_local()}:{a.port}\n")
    app.run(host=a.host, port=a.port, threaded=True)
