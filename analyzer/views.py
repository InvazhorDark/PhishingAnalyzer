# analyzer/views.py
from django.core.files.storage import FileSystemStorage  # type: ignore
from django.urls import reverse # type: ignore
from django.shortcuts import render, redirect, get_object_or_404 # type: ignore
from django.views.decorators.cache import never_cache  # type: ignore
from django.http import JsonResponse, HttpResponse, StreamingHttpResponse  # <- StreamingHttpResponse # type: ignore

from django.conf import settings    # type: ignore
from django.utils.encoding import force_str # type: ignore

from bs4 import BeautifulSoup  # type: ignore

# Email
from django.core.mail import EmailMessage  # type: ignore
from django.contrib import messages # type: ignore

# Threading / utils
import threading, time, logging, re, os, json
from django.core.cache import cache # type: ignore

from .models import EmailAnalysis
from .utils import eml_parser, vt_client, abuseip_client, url_tools
from .utils.exclusions import load_active_exclusions, check_ip_excluded, check_domain_excluded
from analyzer.utils.langchain_llm import analizar_correo_con_llama

from .utils.pdf_utils import generate_pdf_report # Generar reportes PDF
import tempfile

logger = logging.getLogger(__name__)

# Importar para la autenticación
from django.contrib.auth.decorators import login_required  # type: ignore

# ---------------------------------------------------------------------------
# Funciones de progreso para la vista
# ---------------------------------------------------------------------------
def set_progress(session_key, value):
    cache.set(f"progress_{session_key}", value, timeout=300)

def get_progress(session_key):
    return cache.get(f"progress_{session_key}", "Esperando inicio...")

def clean_html_to_text(html):
    return BeautifulSoup(html, "html.parser").get_text(separator="\n")

def reiniciar_ollama_si_es_necesario():
    try:
        # Reinicia el modelo en docker
        os.system("docker restart ollama")
        # Pregunta si el modelo esta corriendo
        if not os.system("docker ps | grep ollama/ollama"):
            print("El modelo Ollama está corriendo correctamente.")
            time.sleep(5)  # espera para que se recupere
    except Exception as e:
        print(f"⚠️ No se pudo reiniciar Ollama: {e}")

@never_cache
def status_view(request):
    session_key = request.session.session_key
    if not session_key:
        return JsonResponse({"status": "idle"})
    msg = cache.get(f"progress_{session_key}", "Esperando inicio...")
    if (
        request.session.get('analysis_done_once') is True
        and not request.session.get('analysis_in_progress')
        and msg and "completado" in msg.lower()
    ):
        last_id = request.session.get('last_analysis_id')
        if last_id:
            return JsonResponse({"status": msg, "id": last_id, "url": reverse('result_by_id', args=[last_id])})
    if request.session.get('analysis_in_progress', False):
        return JsonResponse({"status": msg or "Procesando..."})
    return JsonResponse({"status": msg or "idle"})

# ---------------------------------------------------------------------------
# Streaming del <think> (cache como bus)
# ---------------------------------------------------------------------------

def _stream_key_text(analysis_id:int) -> str:
    return f"ia_thought_stream_{analysis_id}"

def _stream_key_done(analysis_id:int) -> str:
    return f"ia_stream_done_{analysis_id}"

def _stream_key_started(analysis_id:int) -> str:
    return f"ia_stream_started_{analysis_id}"

def _push_stream_chunk(analysis_id:int, chunk:str):
    """Acumula el 'pensamiento' en cache y marca como iniciado."""
    if not isinstance(chunk, str) or not chunk:
        return
    key = _stream_key_text(analysis_id)
    current = cache.get(key, "")
    cache.set(key, current + chunk, timeout=60*30)
    cache.set(_stream_key_started(analysis_id), True, timeout=60*30)

def _mark_stream_done(analysis_id:int, done:bool=True):
    cache.set(_stream_key_done(analysis_id), bool(done), timeout=60*30)

@login_required
@never_cache
def ia_thought_snapshot(request, analysis_id:int):
    """Fallback por polling: devuelve 'pensamiento' acumulado + estado."""
    # Validar ownership
    get_object_or_404(EmailAnalysis, id=analysis_id, user=request.user)
    text = cache.get(_stream_key_text(analysis_id), "")
    done = cache.get(_stream_key_done(analysis_id), False)
    started = cache.get(_stream_key_started(analysis_id), False)
    return JsonResponse({"text": text, "done": done, "started": started})

def _sse_generator(analysis_id:int):
    """Genera eventos SSE con los trozos que vayan llegando a cache."""
    last_len = 0
    try:
        while True:
            text = cache.get(_stream_key_text(analysis_id), "")
            done = cache.get(_stream_key_done(analysis_id), False)
            if len(text) > last_len:
                chunk = text[last_len:]
                last_len = len(text)
                yield f"data: {json.dumps({'chunk': chunk, 'done': False})}\n\n"
            if done:
                yield f"data: {json.dumps({'done': True})}\n\n"
                break
            time.sleep(0.25)
    except Exception:
        # cliente desconectado: simplemente terminar
        return

@login_required
def ia_sse(request, analysis_id:int):
    """SSE en vivo del <think>."""
    get_object_or_404(EmailAnalysis, id=analysis_id, user=request.user)
    resp = StreamingHttpResponse(_sse_generator(analysis_id), content_type='text/event-stream')  # type: ignore
    resp['Cache-Control'] = 'no-cache'
    resp['X-Accel-Buffering'] = 'no'       # Evita buffering en Nginx
    resp['Connection'] = 'keep-alive'
    # Evitar 'Connection: keep-alive' en wsgi devserver (hop-by-hop no permitido)
    try:
        del resp['Connection']
    except KeyError:
        pass
    return resp

# ---------------------------------------------------------------------------
# Utilidades de saneamiento
# ---------------------------------------------------------------------------
# Política: incluir IPs de dominios EXCLUIDOS en la sección IPs detectadas?
INCLUDE_IPS_FROM_EXCLUDED_DOMAINS = False  # Cambia a True si quieres verlas igual.

# ¿agregar automáticamente dominios DKIM/DMARC (además de SPF/mailfrom)?
INCLUDE_DKIM_DMARC_DOMAINS = True  # Pon True si quieres analizarlos también.

# Dominio "mínimo" (foo.bar) seguido de componentes opcionales
DOMAIN_RE = re.compile(r'([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')

def _add_domain_record(url_str, domain, domain_map, exclusions, ip_seen, ips_from_domains_to_process, session_key, label_override=None, vt_override=None):
    clean_dom = _final_clean_domain(domain)
    if not clean_dom:
        vt_norm = vt_override or {
            "error": "Sin dominio parseable",
            "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0,
            "categories": {},
        }
        domain_key = f"__nodomain__:{url_str}"
        if domain_key in domain_map:
            domain_map[domain_key]["urls"].append(url_str)
        else:
            domain_map[domain_key] = {
                "urls": [url_str],
                "url": label_override or url_str,
                "domain": None,
                "ip": None,
                "ips": [],
                "excluded": False,
                "reason": "",
                "vt": vt_norm,
                "vt_categories": {},
            }
        return

    domain_key = clean_dom
    if domain_key in domain_map:
        domain_map[domain_key]["urls"].append(url_str)
        return

    excluded, ex_obj = check_domain_excluded(clean_dom, exclusions)
    ips_resolved = url_tools.resolve_all_ips(clean_dom) if clean_dom else []

    if not excluded:
        set_progress(session_key, "Consultando VirusTotal para Dominios...")
        vt_raw = vt_client.vt_check_domain(clean_dom)
        vt_norm = _vt_domain_to_template(vt_raw)
    else:
        vt_norm = {
            "error": "Excluido", "malicious": 0, "suspicious": 0,
            "harmless": 0, "undetected": 0, "categories": {}
        }

    domain_map[domain_key] = {
        "urls": [url_str],
        "url": label_override or url_str,
        "domain": clean_dom,
        "ip": ips_resolved[0] if ips_resolved else None,
        "ips": ips_resolved,
        "excluded": excluded,
        "reason": (ex_obj.description if ex_obj else "") if excluded else "",
        "vt": vt_norm,
        "vt_categories": vt_norm.get("categories", {}),
    }

    for ip in ips_resolved:
        if ip in ip_seen:
            continue
        if excluded and not INCLUDE_IPS_FROM_EXCLUDED_DOMAINS:
            ip_seen.add(ip)
            continue
        ip_exc, ip_ex_obj = check_ip_excluded(ip, exclusions)
        ips_from_domains_to_process.append(
            (ip, clean_dom, ip_exc, ip_ex_obj.description if ip_exc and ip_ex_obj else "")
        )
        ip_seen.add(ip)


def _sanitize_domain_candidate(value: str | None) -> str:
    """
    Extrae un FQDN plausible de una cadena que puede venir con prefijos o ruido.
    Devuelve el dominio en minúsculas o '' si no se encuentra.
    """
    if not value:
        return ""
    v = str(value).strip()
    # quita paréntesis y comillas externas
    v = v.strip("()[]<>{}\"'")

    # Si hay un email, prioriza el dominio tras '@'
    if "@" in v:
        m = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', v)
        if m:
            return m.group(1).lower()

    # elimina prefijos comunes (en minúsculas)
    lower = v.lower()
    for prefix in ("smtp.mailfrom:", "header.from:", "spf:", "dkim:", "dmarc:"):
        if lower.startswith(prefix):
            v = v[len(prefix):].strip()
            break

    # busca primer dominio foo.bar
    m = DOMAIN_RE.search(v)
    if m:
        return m.group(1).lower()

    return ""


# Regex estricta para validación final antes de llamar a VT/DNS
STRICT_FQDN_RE = re.compile(r'^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$')


def _final_clean_domain(domain: str | None) -> str:
    """
    Limpieza *estricta* antes de usar el dominio externamente:
      - quita espacios y puntuación alrededor
      - si viene como "label: domain" toma la parte derecha
      - toma el último token separado por espacios
      - valida con regex estricta; si falla -> '' (inválido)
    """
    if not domain:
        return ""
    d = str(domain).strip()

    # si contiene ':' y la parte derecha parece dominio, quédate con ella
    if ':' in d:
        parts = [p.strip() for p in d.split(':', 1)]
        if len(parts) == 2 and DOMAIN_RE.search(parts[1]):
            d = parts[1]

    # quita paréntesis/puntuación comunes
    d = d.strip("()[]<>{}\"',;")

    # si hay espacios, toma el último token que parezca dominio
    if ' ' in d:
        # busca en toda la cadena
        m = DOMAIN_RE.search(d)
        if m:
            d = m.group(1)

    d = d.lower()

    # validación estricta
    if not STRICT_FQDN_RE.match(d):
        return ""
    return d


def _build_auth_domain_list(data: dict) -> list[tuple[str, str]]:
    """
    Construye lista de tuplas (label, domain_clean) a partir de la info de autenticación.
    """
    auth = data.get("auth") or {}
    out = []

    # SMTP MAILFROM
    cand = (
        data.get("mailfrom_domain")
        or data.get("mailfrom")
        or auth.get("smtp_mailfrom_domain")
        or auth.get("smtp_mailfrom")
    )
    dom = _sanitize_domain_candidate(cand)
    if dom:
        out.append(("smtp.mailfrom", dom))

    if INCLUDE_DKIM_DMARC_DOMAINS:
        # DKIM
        cand = data.get("dkim_domain") or auth.get("dkim_domain") or auth.get("dkim_raw")
        dom = _sanitize_domain_candidate(cand)
        if dom:
            out.append(("dkim", dom))

        # DMARC / header.from
        cand = (
            data.get("dmarc_domain")
            or auth.get("header_from_domain")
            or auth.get("dmarc_domain")
            or auth.get("header_from")
        )
        dom = _sanitize_domain_candidate(cand)
        if dom:
            out.append(("dmarc", dom))

    return out


# --- Limpieza (quita CJK, <think>, fences, invisibles) ---
_CJK_RE = re.compile(r'[\u4e00-\u9fff]+')
def _clean(text: str | None) -> str:
    if not text:
        return ""
    s = str(text)
    s = re.sub(r'</?think>', '', s, flags=re.I)
    s = re.sub(r'```(?:json|ollama)?', '', s, flags=re.I)
    s = s.replace('\u200b', '').replace('\u3000', ' ')
    s = _CJK_RE.sub('', s)
    return s.strip()

# ---------------------------------------------------------------------------
# Helpers para normalizar la respuesta de VirusTotal a un formato consistente
# ---------------------------------------------------------------------------

def _vt_ip_to_template(vt_raw):
    """
    Normaliza la respuesta de vt_check_ip() a lo que el template espera.
    Soporta tanto la nueva versión enriquecida como la versión minimalista previa.
    """
    if not isinstance(vt_raw, dict):
        return {"error": "Respuesta inesperada de VT (ip)"}

    # Si trae error explícito, dilo y termina
    if "error" in vt_raw and "data" not in vt_raw:
        return {"error": vt_raw.get("error")}

    # En la versión enriquecida propuesta ya vienen estos campos planos
    malicious = vt_raw.get("malicious", 0)
    suspicious = vt_raw.get("suspicious", 0)
    harmless = vt_raw.get("harmless", 0)
    undetected = vt_raw.get("undetected", 0)
    timeout = vt_raw.get("timeout", 0)

    # Enriquecidos (pueden faltar si está usando el viejo cliente)
    as_owner = vt_raw.get("as_owner")
    asn = vt_raw.get("asn")
    network = vt_raw.get("network")
    flaggers = vt_raw.get("flaggers") or {}
    crowdsourced = vt_raw.get("crowdsourced") or []

    # Si estamos todavía con la versión antigua (atributos anidados) intenta extraer
    if not (as_owner or asn or network) and "data" in vt_raw:
        try:
            attr = vt_raw["data"]["attributes"]
            stats = attr.get("last_analysis_stats", {})
            malicious = stats.get("malicious", malicious)
            suspicious = stats.get("suspicious", suspicious)
            harmless = stats.get("harmless", harmless)
            undetected = stats.get("undetected", undetected)
            timeout = stats.get("timeout", timeout)
            as_owner = attr.get("as_owner")
            asn = attr.get("asn")
            network = attr.get("network")
            # motores
            lar = attr.get("last_analysis_results", {})
            flaggers = {
                v: (info.get("result") or info.get("category"))
                for v, info in lar.items()
                if (info.get("category") or "").lower() in ("malicious", "suspicious")
            }
            # crowdsourced contexto
            crowd_raw = attr.get("crowdsourced_context") or []
            crowdsourced = []
            for ctx in crowd_raw[:5]:
                crowdsourced.append({
                    "title": ctx.get("title"),
                    "severity": ctx.get("severity"),
                    "source": ctx.get("source"),
                    "details": (ctx.get("details") or "")[:300],
                })
        except Exception:
            pass  # mejor degradar con lo que tengamos

    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "as_owner": as_owner,
        "asn": asn,
        "network": network,
        "flaggers": flaggers,
        "crowdsourced": crowdsourced,
    }


def _vt_domain_to_template(vt_raw):
    if vt_raw is None:
        return {"error": "Sin datos (excluido)", "malicious": 0, "suspicious": 0,
                "harmless": 0, "undetected": 0, "categories": {}, "flaggers": {}}

    if not isinstance(vt_raw, dict):
        return {"error": "Respuesta inesperada de VT (domain)", "malicious": 0,
                "suspicious": 0, "harmless": 0, "undetected": 0, "categories": {}, "flaggers": {}}

    # Versión enriquecida
    if all(k in vt_raw for k in ("malicious", "suspicious", "harmless")):
        flaggers = {}
        if "last_analysis_results" in vt_raw:
            for engine, result in vt_raw["last_analysis_results"].items():
                cat = (result.get("category") or "").lower()
                if cat in ("malicious", "phishing", "suspicious", "spam"):
                    flaggers[engine] = result.get("result", cat)
        return {
            "error": vt_raw.get("error"),
            "malicious": vt_raw.get("malicious", 0),
            "suspicious": vt_raw.get("suspicious", 0),
            "harmless": vt_raw.get("harmless", 0),
            "undetected": vt_raw.get("undetected", 0),
            "categories": vt_raw.get("categories", {}),
            "flaggers": flaggers
        }

    # Modo crudo desde VT API (json completo)
    try:
        attr = vt_raw["data"]["attributes"]
        stats = attr.get("last_analysis_stats", {})
        results = attr.get("last_analysis_results", {})
        categories = attr.get("categories", {})

        flaggers = {}
        for engine, result in results.items():
            cat = (result.get("category") or "").lower()
            if cat in ("malicious", "phishing", "suspicious", "spam"):
                flaggers[engine] = result.get("result", cat)

        return {
            "error": None,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "categories": categories,
            "flaggers": flaggers
        }
    except Exception:
        return {
            "error": "Error parseando VT dominio",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "categories": {},
            "flaggers": {}
        }

# --- NUEVO helper: normaliza la salida del LLM a un dict consistente ---
def _normalize_ai_result(raw):
    out = {}

    # si ya es dict, copia
    if isinstance(raw, dict):
        out.update(raw)
    else:
        # si vino texto plano
        out["texto_libre"] = str(raw or "")

    # claves esperadas con defaults
    out.setdefault("texto_libre", "")
    out.setdefault("model", "desconocido")
    out.setdefault("thought", "")
    out.setdefault("justificacion", out.get("texto_libre", ""))
    out.setdefault("motivos", [])
    out.setdefault("es_phishing", None)
    out.setdefault("riesgo", None)

    # coerciones
    # riesgo -> int (0..100) si vino como string/float
    try:
        if out["riesgo"] is not None:
            out["riesgo"] = int(round(float(out["riesgo"])))
            if out["riesgo"] < 0: out["riesgo"] = 0
            if out["riesgo"] > 100: out["riesgo"] = 100
    except Exception:
        out["riesgo"] = None

    # es_phishing -> bool si vino como string
    if isinstance(out["es_phishing"], str):
        s = out["es_phishing"].strip().lower()
        if s in ("true", "sí", "si", "yes", "1"): out["es_phishing"] = True
        elif s in ("false", "no", "0"): out["es_phishing"] = False
        else: out["es_phishing"] = None

    # motivos -> lista
    if isinstance(out.get("motivos"), str):
        # split por saltos/bullets básicos
        parts = [p.strip("-• ").strip() for p in out["motivos"].splitlines() if p.strip()]
        out["motivos"] = parts[:10]

    return out

# ---------------------------------------------------------------------------
# Hilo: Ejecutar análisis IA en 2do plano con streaming al cache
# ---------------------------------------------------------------------------
def ejecutar_analisis_ia(record_id, data, session_key):
    try:
        analysis_id = record_id
        # inicializa stream
        cache.set(_stream_key_text(analysis_id), "", timeout=60*30)
        cache.set(_stream_key_done(analysis_id), False, timeout=60*30)
        cache.set(_stream_key_started(analysis_id), False, timeout=60*30)

        set_progress(session_key, "⏳ Ejecutando IA en segundo plano...")
        time.sleep(5)
        start = time.time()

        # Callback que LangChain/Ollama invocará por cada trozo del <think>
        def on_think_chunk(txt: str):
            _push_stream_chunk(analysis_id, txt)

        # Ejecuta IA (intenta con callback; si la firma no lo admite, cae al modo normal)
        try:
            exclusions = load_active_exclusions()
            excluded_ips = list(exclusions["ip_exact"].keys()) + [
                str(net) for net, _ in exclusions["cidr_networks"]
            ]
            excluded_domains = list(exclusions["domain_exact"].keys()) + [
                "*." + suffix for suffix, _ in exclusions["domain_wildcards"]
            ]

            excluded_all = excluded_ips + excluded_domains
            excluded_str = ", ".join(excluded_all)

            result = analizar_correo_con_llama(
                subject=data.get("subject", ""),
                sender=data.get("from", ""),
                recipient=data.get("to", ""),
                spam_headers=data.get("spam_headers", ""),
                body=data.get("text_body") or data.get("html_body", ""),
                urls=data.get("urls", []),
                auth=data.get("auth"),
                ips=data.get("ip_addresses", []),
                domains=data.get("domains", []),
                ip_reports=data.get("ip_reports"),
                domain_reports=data.get("domain_reports"),
                on_think_chunk=on_think_chunk,    # <--- streaming si está soportado # type: ignore
                excluded=excluded_str  # Aquí pasas información de exclusiones
            )
        except TypeError:
            # La función no acepta callback → ejecuta sin streaming
            result = analizar_correo_con_llama(
                subject=data.get("subject", ""),
                sender=data.get("from", ""),
                recipient=data.get("to", ""),
                spam_headers=data.get("spam_headers", ""),
                body=data.get("html_body") or data.get("text_body", ""),
                urls=data.get("urls", []),
                auth=data.get("auth"),
                ips=data.get("ip_addresses", []),
                domains=data.get("domains", []),
                ip_reports=data.get("ip_reports"),
                domain_reports=data.get("domain_reports"),
                excluded=excluded_str  # ✅ aquí estaba faltando
            )

        ai_result_raw = result if isinstance(result, dict) else {"texto_libre": str(result or "")}
        ai_result = _normalize_ai_result(ai_result_raw)

        # Tiempo empleado
        ai_result["timeAnalyst"] = f"{time.time() - start:.2f} s"

        # Si el módulo IA no streameó pero sí trajo 'thought' completo, empújalo de golpe
        if ai_result.get("thought"):
            _push_stream_chunk(analysis_id, ai_result["thought"])

        # --- Limpieza final de campos mostrados en UI ---
        ai_result["model"] = ai_result.get("model", "desconocido")
        ai_result.setdefault("justificacion", "")
        ai_result.setdefault("motivos", [])

        # Limpia y normaliza texto de pensamiento, justificación y motivos
        ai_result["thought"] = _clean(
            ai_result.get("thought") or cache.get(_stream_key_text(analysis_id), "")
        )
        ai_result["justificacion"] = _clean(
            ai_result.get("justificacion") or ai_result.get("texto_libre") or ""
        )
        if isinstance(ai_result.get("motivos"), list):
            ai_result["motivos"] = [
                _clean(str(m)) for m in ai_result["motivos"] if str(m).strip()
            ]
        else:
            ai_result["motivos"] = []

        # Persistir en BD
        record = EmailAnalysis.objects.get(id=record_id)
        ctx = record.context or {}
        ctx["ai_analysis"] = ai_result
        ctx["ai_thought"] = ai_result.get("thought", "")
        ctx["ai_ready"] = True  # bandera para el template
        record.context = ctx
        record.risk = ai_result.get("riesgo") or None  # int o None
        record.is_phishing = ai_result.get("es_phishing")  # bool o None
        record.model_used = ai_result.get("model") or record.model_used
        record.duration = ai_result.get("timeAnalyst") or record.duration
        record.save()

        # cerrar stream
        _mark_stream_done(analysis_id, True)
        reiniciar_ollama_si_es_necesario()
        set_progress(session_key, f"Análisis completado (ID {record.id})") #type: ignore

        # ----------------------------------------
        # Enviar correo automático al analista
        # ----------------------------------------
        try:
            subject = force_str(f"📬 Informe PASIA - Análisis ID {record.id}")  # type: ignore
            body_html = f"""
            <html>
            <body style="font-family: Arial, sans-serif; background-color: #f5f5f5; padding: 20px; color: #333;">
                <div style="background-color: #ffffff; padding: 25px; border-radius: 8px; max-width: 600px; margin: auto; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
                <h2 style="color: #004d99;">📥 Análisis finalizado</h2>
                <p>Se ha generado un nuevo análisis de correo ID <strong>{record.id}</strong>:</p>

                <ul style="list-style: none; padding-left: 0;">
                    <li><strong>Asunto:</strong> {record.subject}</li>
                    <li><strong>Remitente:</strong> {record.sender}</li>
                    <li><strong>Evaluación IA:</strong>
                    <span style="color: {'red' if record.is_phishing else 'green'};">
                        {'Phishing detectado' if record.is_phishing else 'No se detectó phishing'} ({record.risk or 'N/A'}%)
                    </span>
                    </li>
                </ul>

                <p>Adjuntamos el informe PDF generado por el sistema.</p>
                <p>Este análisis se realizó con el modelo <strong>{record.model_used}</strong> en {record.duration or 'N/A'} segundos.</p>

                <p style="margin-top: 30px;">Equipo PASIA<br>
                <small>Plataforma de Análisis de Seguridad Institucional Avanzada</small></p>
                </div>
            </body>
            </html>
            """

            # PDF temporal
            pdf_buffer = generate_pdf_report(record)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp_file:
                tmp_file.write(pdf_buffer.read())
                tmp_path = tmp_file.name

            to_email_notification = os.getenv("EMAIL_NOTIFICATION_TO", "tu_correo@gmail.com")
            email = EmailMessage(
                subject=subject,
                body=body_html,
                from_email=settings.EMAIL_HOST_USER,
                to=to_email_notification
            )
            email.content_subtype = 'html'
            email.encoding = 'utf-8'
            email.attach_file(tmp_path)
            email.send()
            print(f"[DEBUG] ✅ Correo automático enviado a tu_correo@gmail.com")

            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        except Exception as e:
            print(f"[ERROR] ❌ No se pudo enviar el correo automático: {e}")

    except Exception as e:
        logger.exception("❌ Error en background IA")
        _mark_stream_done(record_id, True)
        set_progress(session_key, f"❌ Error IA: {str(e)}")

# ---------------------------------------------------------------------------
# Vista principal
# ---------------------------------------------------------------------------

@login_required
def upload_eml(request):
    # GET: limpiar estado y mostrar formulario
    if request.method == "GET":
        if request.session.session_key:
            set_progress(request.session.session_key, "Esperando archivo...")
        request.session["analysis_in_progress"] = False
        request.session["analysis_done_once"] = False
        request.session["last_analysis_id"] = None
        request.session.modified = True
        context = {"active_page": "upload"}
        return render(request, "analyzer/upload.html", context)

    # POST: comienza un nuevo análisis
    if not request.session.session_key:
        request.session.create()
    session_key = request.session.session_key

    request.session["analysis_in_progress"] = True
    request.session["analysis_done_once"] = False
    request.session["last_analysis_id"] = None
    request.session.modified = True

    set_progress(session_key, "Subiendo documento...")

    eml_file = request.FILES.get("eml_file")
    if not eml_file:
        set_progress(session_key, "⚠️ No se adjuntó archivo EML.")
        return render(request, "analyzer/upload.html", {"error": "Selecciona un archivo .eml"})

    # Guardar archivo en /media
    fs = FileSystemStorage(location="media/")
    filename = fs.save(eml_file.name, eml_file)
    filepath = fs.path(filename)

    try:
        # -------------------------------------------------------------
        # 1) Parseo EML
        # -------------------------------------------------------------
        set_progress(session_key, "Parseando EML...")
        data = eml_parser.extract_data_from_eml(filepath)
        spam_headers = data.get("spam_headers", "")
        body_text = data.get("text_body", "")
        body_html = data.get("html_body", "")

        logger.info(f"📧 Cuerpo texto extraído: {body_text[:100]}...")
        logger.info(f"📧 Cuerpo html completo: {body_html}")
        logger.info(f"📧 Headers antispam: {spam_headers}")

        # -------------------------------------------------------------
        # 2) Expansión de URLs (incluye unwrapping)
        # -------------------------------------------------------------
        set_progress(session_key, "Expandiendo URLs...")
        raw_urls = data.get("urls", [])[:]
        expanded_urls = list(raw_urls)
        seen_dest = set()
        for u in raw_urls:
            dest = url_tools.unwrap_url(u)
            if dest and dest not in seen_dest:
                expanded_urls.append(dest)
                seen_dest.add(dest)

        # -------------------------------------------------------------
        # 3) Añadir dominios de autenticación (SPF / DKIM / DMARC)
        # -------------------------------------------------------------
        auth = data.get("auth") or {}
        set_progress(session_key, "Procesando dominios de autenticación...")
        extra_domains = _build_auth_domain_list(data)
        for label, dom in extra_domains:
            expanded_urls.append(f"({label}: {dom})")

        # -------------------------------------------------------------
        # 4) Cargar exclusiones
        # -------------------------------------------------------------
        exclusions = load_active_exclusions()

        # -------------------------------------------------------------
        # 5) Reputación de IPs encontradas en cabeceras
        # -------------------------------------------------------------
        set_progress(session_key, "Consultando reputación de IPs...")
        ip_reports, ip_seen = [], set()
        for ip in data.get("ips", []):
            if ip in ip_seen:
                continue  # ⚠️ ya procesada
            ip_seen.add(ip)
            excluded, ex_obj = check_ip_excluded(ip, exclusions)
            if excluded:
                ip_reports.append({
                    "ip": ip, "source": "header", "excluded": True,
                    "reason": ex_obj.description if ex_obj else "Excluido por política",
                    "vt": None, "abuse": None
                })
            else:
                set_progress(session_key, f"VirusTotal IP {ip}...")
                vt = _vt_ip_to_template(vt_client.vt_check_ip(ip))
                set_progress(session_key, f"AbuseIPDB {ip}...")
                abuse = abuseip_client.check_ip_abuse(ip)
                ip_reports.append({
                    "ip": ip, "source": "header", "excluded": False,
                    "reason": "", "vt": vt, "abuse": abuse
                })

        # -------------------------------------------------------------
        # 6) Reputación de dominios (y recolección de IPs resueltas)
        # -------------------------------------------------------------
        set_progress(session_key, "Consultando reputación de dominios...")
        domain_map, ips_from_domains = {}, []
        for url_str in expanded_urls:
            # las "pseudo-url" de auth se procesan aparte con label_override
            if url_str.startswith("("):
                continue
            dom = url_tools.extract_domain(url_str)
            _add_domain_record(
                url_str, dom, domain_map, exclusions,
                ip_seen, ips_from_domains, session_key
            )

        # pseudo-urls de autenticación
        for label, dom in extra_domains:
            pseudo_url = f"({label}: {dom})"
            _add_domain_record(
                pseudo_url, dom, domain_map, exclusions,
                ip_seen, ips_from_domains, session_key,
                label_override=pseudo_url
            )

        domain_reports = sorted(
            domain_map.values(),
            key=lambda r: (r["excluded"], r["domain"] or "")
        )

        # -------------------------------------------------------------
        # 7) IPs resueltas desde dominios
        # -------------------------------------------------------------
        set_progress(session_key, "Completando reputación de IPs resueltas...")
        for ip, domain, ip_exc, reason in ips_from_domains:
            if ip in ip_seen:
                continue  # ⚠️ ya procesada previamente (en paso 5 o en otro dominio)
            ip_seen.add(ip)
            if ip_exc:
                ip_reports.append({
                    "ip": ip, "source": f"domain: {domain}", "excluded": True,
                    "reason": reason or "Excluido por política", "vt": None, "abuse": None
                })
            else:
                set_progress(session_key, f"VirusTotal IP {ip} (desde dominio)...")
                vt = _vt_ip_to_template(vt_client.vt_check_ip(ip))
                set_progress(session_key, f"AbuseIPDB IP {ip} (desde dominio)...")
                abuse = abuseip_client.check_ip_abuse(ip)
                ip_reports.append({
                    "ip": ip, "source": f"domain: {domain}", "excluded": False,
                    "reason": "", "vt": vt, "abuse": abuse
                })

        # -------------------------------------------------------------
        # 8) Preparar contexto inicial (sin IA todavía)
        #     - dejamos todo el análisis listo para la vista
        # -------------------------------------------------------------
        context = {
            "filename": filename,
            "subject": data.get("subject", ""),
            "from": data.get("from", ""),
            "to": data.get("to", ""),
            "spam_headers": data.get("spam_headers", ""),
            "ai_analysis": {},          # se completará en background
            "ai_thought": None,         # streaming del pensamiento (si se usa)
            "urls": expanded_urls,
            "raw_urls": raw_urls,
            "ips": ip_reports,
            "domains": domain_reports,
            "auth": auth,
            "text_body": data.get("text_body"),
            "html_body": data.get("html_body"),
            # abrir pensamiento solo cuando venimos del flujo de análisis
            "open_ai_thought": True,
        }

        # Nombre del modelo para satisfacer la columna NOT NULL desde el principio
        try:
            from analyzer.utils.langchain_llm import MODEL as LLM_MODEL_NAME
        except Exception:
            # fallback razonable si no existe constante
            LLM_MODEL_NAME = os.getenv("OLLAMA_MODEL", "deepseek-r1:14b")

        # -------------------------------------------------------------
        # 9) Crear registro en BD con el pre-análisis (sin IA)
        # -------------------------------------------------------------
        record = EmailAnalysis.objects.create(
            user=request.user,
            subject=context["subject"],
            sender=context["from"],
            risk=None,
            is_phishing=None,
            model_used=LLM_MODEL_NAME,   # <-- evita IntegrityError NOT NULL
            duration="",
            eml_path=filename,
            context=context
        )

        # actualizar sesión para status/polling
        request.session["last_analysis_id"] = record.id  # type: ignore
        request.session.modified = True

        # -------------------------------------------------------------
        # 10) Lanzar IA en 2º plano (AQUÍ VA AL BACKGROUND)
        #      Le pasamos TODO el material ya calculado
        # -------------------------------------------------------------
        ia_payload = {
            "subject": context["subject"],
            "sender": context["from"],
            "recipient": context["to"],
            "spam_headers": context["spam_headers"],
            "body": clean_html_to_text(data.get("html_body") or "") if not data.get("text_body") else data.get("text_body"),
            "urls": expanded_urls,
            "auth": auth,
            "ips": data.get("ips", []),
            "domains": [d.get("domain") for d in domain_reports if d.get("domain")],
            "ip_reports": ip_reports,
            "domain_reports": domain_reports,
        }

        # Hilo en background que actualizará el registro (ai_analysis, ai_thought, riesgo, etc.)
        t = threading.Thread(
            target=ejecutar_analisis_ia,
            args=(record.id, ia_payload, session_key),  # type: ignore
            daemon=True
        )
        t.start()

        set_progress(session_key, "⏳ Ejecutando IA en segundo plano...")
        time.sleep(5)  # dar tiempo a que el hilo inicie y ponga started=True
        # Redirige inmediatamente a la vista de resultados; el template hará polling
        return redirect("result_by_id", pk=record.id)  # type: ignore

    except Exception as e:
        logger.exception("Error durante el análisis del EML")
        set_progress(session_key, f"❌ Error: {str(e)}")
        request.session["analysis_in_progress"] = False
        request.session["analysis_done_once"] = True
        request.session["last_analysis_id"] = None
        request.session.modified = True
        return render(request, "analyzer/upload.html", {"error": str(e)})


@login_required
def result_view(request, pk):
    record = get_object_or_404(EmailAnalysis, pk=pk, user=request.user)
    context = record.context or {}
    context["analysis_id"] = record.id  # type: ignore
    context.setdefault("ai_ready", False)
    context.setdefault("ai_analysis", {})
    # 🆕 Añade esto:
    context["active_page"] = "result"

    return render(request, 'analyzer/result.html', context)

@login_required
def check_ia_status(request, analysis_id):
    try:
        analysis = EmailAnalysis.objects.get(id=analysis_id, user=request.user)
        ctx = analysis.context or {}
        done = bool(ctx.get("ai_ready"))
        # devolvemos además un “resumen” opcional por si quieres debug desde el front
        return JsonResponse({
            "done": done,
            "has_ai": bool(ctx.get("ai_analysis")),
        })
    except EmailAnalysis.DoesNotExist:
        return JsonResponse({'done': False, 'error': 'not-found'})


@login_required
def analysis_list(request):
    qs = EmailAnalysis.objects.filter(user=request.user).order_by('-created_at')[:200]
    return render(request, 'analyzer/analysis_list.html', {
        "items": qs,
        "active_page": "analysis_list"
        })

@login_required
def notify_event(request, pk):
    analysis = get_object_or_404(EmailAnalysis, id=pk)

    if request.method == "POST":
        to_email = request.POST.get("email")
        if not to_email:
            messages.error(request, "Debe ingresar un correo de destino.")
            return redirect(request.path)

        try:
            subject = force_str(f"Notificación de análisis Phishing ID {analysis.id}") # type: ignore
            body_html = f"""
            <html>
            <body style="font-family: Arial, sans-serif; background-color: #f5f5f5; padding: 20px; color: #333;">
                <div style="background-color: #ffffff; padding: 25px; border-radius: 8px; max-width: 600px; margin: auto; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
                <h2 style="color: #004d99;">📬 Notificación de Análisis Realizado</h2>
                <p>Estimado/a,</p>
                <p>Se ha realizado el análisis del correo con ID <strong>{analysis.id}</strong>. A continuación se resumen los resultados:</p>

                <ul style="list-style: none; padding-left: 0;">
                    <li><strong>Asunto:</strong> {analysis.subject}</li>
                    <li><strong>Remitente:</strong> {analysis.sender}</li>
                    <li><strong>Evaluación IA:</strong>
                    <span style="color: {'red' if analysis.is_phishing else 'green'};">
                        {'Phishing detectado' if analysis.is_phishing else 'No se detectó phishing'} ({analysis.risk or 'N/A'}%)
                    </span>
                    </li>
                </ul>

                <p>Adjuntamos el informe PDF con mayor detalle técnico del análisis realizado para realizar bloqueos de los <b>IOC</b>.</p>

                <p>Si tiene dudas o requiere un análisis extendido, no dude en contactarnos.</p>

                <p style="margin-top: 30px;">Atentamente,<br>
                <strong>Equipo Ciberseguridad - Carabineros de Chile</strong><br>
                <small>Plataforma de Análisis de Seguridad Institucional Avanzada</small>
                </p>

                <hr style="margin-top: 30px;">
                <p style="font-size: 11px; color: #777;">Este correo fue generado automáticamente. No responda a este mensaje.</p>
                </div>
            </body>
            </html>
            """.strip()


            # PDF temporal
            pdf_buffer = generate_pdf_report(analysis)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp_file:
                tmp_file.write(pdf_buffer.read())
                tmp_path = tmp_file.name

            # Crear email
            email = EmailMessage(
                subject=subject,
                body=body_html,
                from_email=settings.EMAIL_HOST_USER,
                to=[to_email]
            )
            email.encoding = 'utf-8'
            email.content_subtype = 'html'
            email.attach_file(tmp_path)
            # print(f"[DEBUG] subject bytes: {subject.encode('utf-8')}")
            # print(f"[DEBUG] body bytes: {body_html.encode('utf-8')}")
            result = email.send(fail_silently=False)

            if result:
                print(f"[DEBUG] ✅ Correo enviado exitosamente a {to_email}.")
                messages.success(request, f"Correo enviado correctamente a {to_email}.")
            else:
                print(f"[DEBUG] ⚠️ Envío de correo a {to_email} retornó {result}.")
                messages.warning(request, f"No se pudo confirmar el envío del correo.")

        except Exception as e:
            print(f"[ERROR] ❌ Fallo al enviar correo: {repr(e)}")
            messages.error(request, f"Error al enviar el correo: {str(e)}")

        finally:
            if 'tmp_path' in locals() and os.path.exists(tmp_path):
                os.remove(tmp_path)

        # return redirect("analysis_list")
        return render(request, "analyzer/notify_event.html", {"analysis": analysis})

    return render(request, "analyzer/notify_event.html", {"analysis": analysis})

@login_required
def generate_report(request, pk):
    analysis = get_object_or_404(EmailAnalysis, id=pk)
    pdf_buffer = generate_pdf_report(analysis)
    response = HttpResponse(pdf_buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'inline; filename="informe_{analysis.id}.pdf"' # type: ignore
    return response

@login_required
def exclusions_view(request): return HttpResponse("Exclusiones (en construcción)")

@login_required
def reports_view(request): return HttpResponse("Informes generados (en construcción)")

@login_required
def notify_view(request): return HttpResponse("Notificar (en construcción)")

@login_required
def config_view(request): return HttpResponse("Configuración (en construcción)")
