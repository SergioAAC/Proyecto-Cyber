#!/usr/bin/env python3
"""
vulnscan.py - Automatiza el escaneo de vulnerabilidades con nmap y genera
un reporte HTML con sugerencias de solucion.

Uso (requiere root por -sS):
    sudo python3 vulnscan.py 192.168.1.50
    sudo python3 vulnscan.py 192.168.1.50 --timing 3 --nvd
    python3 vulnscan.py --xml Win2008Aud1.xml        # solo analizar un XML existente

SOLO usar contra equipos propios o con autorizacion expresa.
"""
import argparse
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

KB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kb.json")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
STYLESHEET = "https://svn.nmap.org/nmap/docs/nmap.xsl"
SEVERIDAD_ORDEN = {"CRITICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3, "INFO": 4}


# ----------------------------------------------------------------- entrada
def validar_objetivo(valor):
    """Acepta IP, rango CIDR o nombre de host simple. Rechaza cualquier otra cosa."""
    try:
        ipaddress.ip_network(valor, strict=False)
        return valor
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?", valor):
        return valor
    raise argparse.ArgumentTypeError(f"Objetivo no valido: {valor}")


def confirmar_autorizacion(omitir):
    if omitir:
        return
    print("\n[!] Solo escanea equipos propios o con autorizacion expresa.")
    resp = input("    Confirmas que tienes autorizacion sobre el objetivo? (s/N): ")
    if resp.strip().lower() not in ("s", "si", "sí", "y", "yes"):
        print("Cancelado.")
        sys.exit(1)


# ----------------------------------------------------------------- escaneo
def ejecutar_nmap(objetivo, salida_xml, timing, min_rate, verbose):
    if shutil.which("nmap") is None:
        sys.exit("[X] nmap no esta instalado. En Kali: sudo apt install nmap")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("[X] El escaneo -sS requiere permisos de root. Usa sudo.")

    cmd = ["nmap"]
    if verbose:
        cmd.append("-v")
    cmd += [
        "-sS", "--reason", "-sV", "-p-", "-Pn", "-n",
        f"-T{timing}", "--min-rate", str(min_rate),
        "-oX", salida_xml, f"--stylesheet={STYLESHEET}",
        "--script=vuln", objetivo,
    ]
    print("[*] Ejecutando:", " ".join(cmd))
    try:
        subprocess.run(cmd, check=True)  # lista de argumentos: sin shell, sin inyeccion
    except subprocess.CalledProcessError as e:
        sys.exit(f"[X] nmap termino con error (codigo {e.returncode}).")
    except KeyboardInterrupt:
        sys.exit("\n[X] Escaneo interrumpido.")


# ----------------------------------------------------------------- parseo
def clasificar(texto):
    t = texto.upper()
    if "NOT VULNERABLE" in t or "NO VULNERABLE" in t:
        return None
    if "COULDN'T FIND" in t or "COULD NOT FIND" in t or "NO VULNERABILITIES" in t:
        return None
    if "LIKELY VULNERABLE" in t or "VULNERABLE" in t:
        return "ALTA"
    if "CVE-" in t:
        return "MEDIA"
    return "INFO"


def parsear_xml(ruta):
    arbol = ET.parse(ruta)
    raiz = arbol.getroot()
    hosts = []
    for h in raiz.findall("host"):
        addr = h.find("address")
        ip = addr.get("addr") if addr is not None else "?"
        nombre = ""
        hn = h.find("hostnames/hostname")
        if hn is not None:
            nombre = hn.get("name", "")
        so = ""
        osm = h.find("os/osmatch")
        if osm is not None:
            so = osm.get("name", "")

        puertos = []
        for p in h.findall("ports/port"):
            estado = p.find("state")
            if estado is None or estado.get("state") != "open":
                continue
            srv = p.find("service")
            info = {
                "puerto": p.get("portid"),
                "proto": p.get("protocol"),
                "razon": estado.get("reason", ""),
                "servicio": srv.get("name", "") if srv is not None else "",
                "producto": srv.get("product", "") if srv is not None else "",
                "version": srv.get("version", "") if srv is not None else "",
                "hallazgos": [],
            }
            for s in p.findall("script"):
                salida = s.get("output", "")
                sev = clasificar(salida)
                if sev is None:
                    continue
                info["hallazgos"].append({
                    "script": s.get("id", ""),
                    "salida": salida.strip(),
                    "severidad": sev,
                    "cves": sorted({c.upper() for c in CVE_RE.findall(salida)}),
                })
            puertos.append(info)

        # scripts a nivel de host (hostscript)
        host_hallazgos = []
        for s in h.findall("hostscript/script"):
            salida = s.get("output", "")
            sev = clasificar(salida)
            if sev is None:
                continue
            host_hallazgos.append({
                "script": s.get("id", ""),
                "salida": salida.strip(),
                "severidad": sev,
                "cves": sorted({c.upper() for c in CVE_RE.findall(salida)}),
            })
        hosts.append({"ip": ip, "nombre": nombre, "so": so,
                      "puertos": puertos, "host_hallazgos": host_hallazgos})
    return hosts


# ----------------------------------------------------------------- NVD
def consultar_nvd(cve):
    """Consulta opcional a la API publica de NVD. Devuelve (cvss, severidad, descripcion)."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + urllib.parse.quote(cve)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vulnscan-proyecto-escolar"})
        with urllib.request.urlopen(req, timeout=15) as r:
            datos = json.load(r)
        c = datos["vulnerabilities"][0]["cve"]
        desc = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        m = c.get("metrics", {})
        for clave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if clave in m:
                d = m[clave][0]["cvssData"]
                sev = m[clave][0].get("baseSeverity", d.get("baseSeverity", ""))
                return d.get("baseScore"), sev, desc
        return None, "", desc
    except Exception:
        return None, "", ""


def sev_desde_cvss(score):
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICA"
    if score >= 7.0:
        return "ALTA"
    if score >= 4.0:
        return "MEDIA"
    return "BAJA"


def enriquecer(hosts, usar_nvd):
    cache = {}
    for h in hosts:
        todos = h["host_hallazgos"] + [f for p in h["puertos"] for f in p["hallazgos"]]
        for f in todos:
            f["nvd"] = []
            if not usar_nvd:
                continue
            for cve in f["cves"]:
                if cve not in cache:
                    print(f"[*] Consultando NVD: {cve}")
                    cache[cve] = consultar_nvd(cve)
                score, _, desc = cache[cve]
                f["nvd"].append({"cve": cve, "cvss": score, "descripcion": desc})
                nueva = sev_desde_cvss(score)
                if nueva and SEVERIDAD_ORDEN[nueva] < SEVERIDAD_ORDEN[f["severidad"]]:
                    f["severidad"] = nueva


# ----------------------------------------------------------------- recomendaciones
def cargar_kb():
    try:
        with open(KB_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[!] No se pudo leer kb.json ({e}); se usaran solo recomendaciones generales.")
        return {"cves": {}, "scripts": {}, "servicios": {}, "generales": []}


def resolver_cve(kb, cve):
    e = kb["cves"].get(cve)
    if e and "alias" in e:
        e = kb["cves"].get(e["alias"])
    return e


def recomendar(kb, hallazgo):
    """Devuelve (titulo, lista de soluciones) para un hallazgo."""
    soluciones, titulo = [], hallazgo["script"]
    for cve in hallazgo["cves"]:
        e = resolver_cve(kb, cve)
        if e:
            titulo = e["titulo"]
            soluciones += e["solucion"]
    s = kb["scripts"].get(hallazgo["script"])
    if s:
        titulo = s["titulo"] if titulo == hallazgo["script"] else titulo
        soluciones += s["solucion"]
    vistos, unicas = set(), []
    for x in soluciones:
        if x not in vistos:
            vistos.add(x)
            unicas.append(x)
    if not unicas:
        unicas = ["Revisar la salida del script, buscar el CVE en NVD y aplicar el parche del fabricante."]
    return titulo, unicas


# ----------------------------------------------------------------- reporte
def esc(x):
    return html.escape(str(x))


def generar_html(hosts, kb, ruta, objetivo):
    conteo = {k: 0 for k in SEVERIDAD_ORDEN}
    bloques = []
    for h in hosts:
        filas_puertos, hallazgos = [], []
        for h_f in h["host_hallazgos"]:
            hallazgos.append(("host", h_f))
        for p in h["puertos"]:
            filas_puertos.append(
                f"<tr><td>{esc(p['puerto'])}/{esc(p['proto'])}</td><td>{esc(p['servicio'])}</td>"
                f"<td>{esc((p['producto'] + ' ' + p['version']).strip())}</td><td>{esc(p['razon'])}</td></tr>")
            for f in p["hallazgos"]:
                hallazgos.append((f"{p['puerto']}/{p['proto']}", f))
        hallazgos.sort(key=lambda x: SEVERIDAD_ORDEN[x[1]["severidad"]])

        tarjetas = []
        for donde, f in hallazgos:
            conteo[f["severidad"]] += 1
            titulo, sols = recomendar(kb, f)
            cves = ", ".join(f["cves"]) or "-"
            nvd = "".join(
                f"<li><b>{esc(n['cve'])}</b> CVSS {esc(n['cvss'])}: {esc(n['descripcion'][:300])}</li>"
                for n in f.get("nvd", []))
            tarjetas.append(
                f"<div class='card {f['severidad']}'>"
                f"<h3>{esc(titulo)} <span class='tag'>{f['severidad']}</span></h3>"
                f"<p><b>Ubicacion:</b> {esc(donde)} &nbsp; <b>Script:</b> {esc(f['script'])} &nbsp; <b>CVE:</b> {esc(cves)}</p>"
                f"{'<ul>' + nvd + '</ul>' if nvd else ''}"
                f"<details><summary>Salida de nmap</summary><pre>{esc(f['salida'])}</pre></details>"
                f"<p><b>Como solucionarlo:</b></p><ul>{''.join('<li>' + esc(s) + '</li>' for s in sols)}</ul></div>")

        # recomendaciones por servicio expuesto
        rec_serv = []
        for p in h["puertos"]:
            r = kb["servicios"].get(p["servicio"])
            if r:
                rec_serv.append(f"<li><b>{esc(p['servicio'])} ({esc(p['puerto'])}):</b> {esc(' '.join(r))}</li>")

        bloques.append(
            f"<section><h2>{esc(h['ip'])} {esc(h['nombre'])}</h2>"
            f"<p><b>SO detectado:</b> {esc(h['so'] or 'No determinado')}</p>"
            f"<h3>Puertos abiertos ({len(h['puertos'])})</h3>"
            f"<table><tr><th>Puerto</th><th>Servicio</th><th>Version</th><th>Razon</th></tr>{''.join(filas_puertos)}</table>"
            f"<h3>Vulnerabilidades ({len(hallazgos)})</h3>{''.join(tarjetas) or '<p>No se detectaron vulnerabilidades con --script=vuln.</p>'}"
            f"<h3>Recomendaciones por servicio expuesto</h3><ul>{''.join(rec_serv) or '<li>Sin recomendaciones especificas.</li>'}</ul></section>")

    resumen = " ".join(f"<span class='pill {k}'>{k}: {v}</span>" for k, v in conteo.items() if v)
    generales = "".join(f"<li>{esc(g)}</li>" for g in kb["generales"])
    doc = f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>Reporte de vulnerabilidades</title><style>
body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#222}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.35rem .6rem;text-align:left}}
th{{background:#f0f0f0}}.card{{border-left:6px solid #999;background:#fafafa;padding:.5rem 1rem;margin:1rem 0}}
.CRITICA{{border-color:#b00020}}.ALTA{{border-color:#e65100}}.MEDIA{{border-color:#f9a825}}.BAJA{{border-color:#2e7d32}}.INFO{{border-color:#1565c0}}
.tag,.pill{{font-size:.75rem;padding:.1rem .5rem;border-radius:1rem;background:#eee}}
pre{{background:#111;color:#eee;padding:.7rem;overflow:auto;font-size:.8rem}}</style></head><body>
<h1>Reporte de vulnerabilidades</h1>
<p><b>Objetivo:</b> {esc(objetivo)} &nbsp; <b>Fecha:</b> {datetime.now():%Y-%m-%d %H:%M}</p>
<p>{resumen or 'Sin hallazgos.'}</p>{''.join(bloques)}
<h2>Recomendaciones generales</h2><ul>{generales}</ul>
<p><small>Generado por vulnscan.py. Verifica cada hallazgo manualmente antes de actuar.</small></p>
</body></html>"""
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(doc)


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Escaneo nmap automatizado + reporte con soluciones")
    ap.add_argument("objetivo", nargs="?", type=validar_objetivo, help="IP, CIDR o host")
    ap.add_argument("--xml", help="Analizar un XML de nmap existente en vez de escanear")
    ap.add_argument("-o", "--salida", default=None, help="Nombre base de los archivos de salida")
    ap.add_argument("--timing", type=int, choices=range(0, 6), default=5, help="Plantilla -T (default 5)")
    ap.add_argument("--min-rate", type=int, default=50, help="--min-rate de nmap (default 50)")
    ap.add_argument("--nvd", action="store_true", help="Enriquecer CVE con la API de NVD")
    ap.add_argument("--quiet", action="store_true", help="Sin -v en nmap")
    ap.add_argument("-y", "--yes", action="store_true", help="Omitir confirmacion de autorizacion")
    a = ap.parse_args()

    if not a.xml and not a.objetivo:
        ap.error("Indica un objetivo o usa --xml")

    base = a.salida or ("reporte_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    if a.xml:
        xml_path, objetivo = a.xml, a.xml
    else:
        confirmar_autorizacion(a.yes)
        xml_path, objetivo = base + ".xml", a.objetivo
        ejecutar_nmap(objetivo, xml_path, a.timing, a.min_rate, not a.quiet)

    print("[*] Analizando resultados...")
    try:
        hosts = parsear_xml(xml_path)
    except (ET.ParseError, OSError) as e:
        sys.exit(f"[X] No se pudo leer el XML: {e}")

    enriquecer(hosts, a.nvd)
    kb = cargar_kb()
    salida_html = base + ".html"
    generar_html(hosts, kb, salida_html, objetivo)
    print(f"[+] Reporte generado: {salida_html}")


if __name__ == "__main__":
    main()
