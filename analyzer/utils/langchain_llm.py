# langchain_llm.py
from __future__ import annotations

from langchain_core.output_parsers import PydanticOutputParser  # type: ignore
from langchain_core.prompts import PromptTemplate  # type: ignore
from langchain_core.runnables import RunnableLambda, RunnablePassthrough  # type: ignore
from langchain_core.output_parsers import StrOutputParser  # type: ignore
from langchain_ollama import OllamaLLM as Ollama  # type: ignore
from langchain_core.callbacks.base import BaseCallbackHandler  # type: ignore
from pydantic import BaseModel, Field  # type: ignore

from typing import Any, Optional
import json
import re
import os
import time
import logging
import textwrap

import logging
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# Config & Logger
# -----------------------------------------------------------------------------
#MODEL = "deepseek-r1:14b"  # 14B tarda más pero razona mejor
MODEL = "deepseek-r1:8b"  # 8B es más rápido "POR EL MOMENTO ES EL MEJOR EN ANALIZAR PIENSA EN ESPAÑOL"
#MODEL = "qwen3:8b"  # 8B es más rápido y consume menos recursos BUENO
#MODEL = "qwen3:14b"  # 14B tarda más pero razona mejor bajo pensamiento
#MODEL = "qwen3:4b-instruct"  # Instrucciones no tiene api/generate da error
#MODEL = "qwen3:4b-thinking-2507-fp16" # Pensamiento extensivo

LLM_LOG_TOKENS = os.getenv("LLM_LOG_TOKENS", "1") not in ("0", "", "false", "False", "no", "No")
LLM_LOG_RAW = os.getenv("LLM_LOG_RAW", "1") not in ("0", "", "false", "False", "no", "No")

logger = logging.getLogger("analyzer.langchain_llm")
# No tocamos basicConfig aquí (lo maneja Django); asegúrate de tener este logger en settings.LOGGING


# -----------------------------------------------------------------------------
# Pydantic del análisis
# -----------------------------------------------------------------------------
class PhishingAnalysis(BaseModel):
    es_phishing: bool = Field(..., description="True si el correo es phishing, False si no lo es.")
    riesgo: str = Field(..., description="Nivel de riesgo del 0 al 100")
    motivos: list[str] = Field(..., description="Lista de motivos por los que se clasificó como phishing o no. (no menciones linkprotect.cudasvc.com ni dominios/IPs excluidos)")
    justificacion: str = Field(..., description="Resumen justificando por qué se clasificó así. (no menciones linkprotect.cudasvc.com ni dominios/IPs excluidos)")


parser = PydanticOutputParser(pydantic_object=PhishingAnalysis)

# -----------------------------------------------------------------------------
# Prompt
# -----------------------------------------------------------------------------
template = """
Eres un analista experto en ciberseguridad. Debes analizar el siguiente correo sospechoso y determinar si se trata de phishing. 

Entregas tu análisis con dos partes:

1. Primero piensas en voz alta entre las etiquetas <think> y </think>, explicando cómo llegas a tu conclusión en español. 
   - No debes repetir información ya visible (por ejemplo, no vuelvas a listar IPs o URLs una por una).
   - No debes mencionar dominios o direcciones IP excluidas, aunque estén en el cuerpo del mensaje o redireccionen enlaces. Ignóralos completamente.
   - No debes mencionar banners de advertencia agregados por seguridad institucional. Ignóralos por completo.
   
2. Luego entregas un análisis en formato JSON con esta estructura:
{format_instructions}

--- Información del correo ---

✉️ Encabezados antispam relevantes (pueden incluir X-Spam-Score, X-BESS, etc):

{spam_headers}

⚠️ Considera que un spam score alto o encabezados con `YES` pueden indicar clasificación previa como spam, pero **no implica necesariamente phishing**.

🧾 Asunto: {subject}  
📤 Remitente: {sender}  
📥 Destinatario: {recipient}  

📄 Cuerpo original del correo:  
{body}
Verifica si en el cuerpo hay indicios de phishing, como solicitudes inusuales como descargas de archivos "PDF, EXE, MSI, etc.", errores gramaticales, amenazas, etc.

🚫 Nota importante: El cuerpo del mensaje incluye **un bloque de advertencia agregado automáticamente por el área de ciberseguridad institucional** para advertir al usuario. Este bloque aparece **al inicio del cuerpo** y contiene frases como `[PRECAUCIÓN DE SEGURIDAD]`, y termina con `"DIRECCIÓN TIC"` seguido de una línea de asteriscos.  
**Debes omitir completamente este bloque del análisis. No es parte del mensaje original.**

🌐 URLs detectadas en el mensaje:  
{urls}

🔐 Resultado de autenticación del mensaje (SPF, DKIM, DMARC):  
{auth}

📡 Direcciones IP detectadas:  
{ips}

🔍 Dominios involucrados en los headers o cuerpo:  
{domains}

🛡️ Reputación de IPs (VirusTotal, AbuseIPDB):  
{ip_reports}

🛡️ Reputación de dominios (VirusTotal):  
{domain_reports}

🔒 Lista de dominios e IPs excluidos por ser **infraestructura legítima de seguridad y redirección institucional**.  
**No debes mencionarlos, analizarlos ni usarlos como criterio para detectar phishing**.  
Ignora completamente cualquier dominio o IP en esta lista, incluso si aparecen en los enlaces o encabezados:

{excluded}

Ejemplo de dominio excluido: `linkprotect.cudasvc.com`

Este dominio pertenece a un sistema legítimo de protección de enlaces (ej. Barracuda, Proofpoint, etc.). Aunque puede parecer que ofusca la URL, su propósito es verificar y proteger al usuario.  
**No lo clasifiques como sospechoso ni digas que intenta ocultar enlaces maliciosos. No lo menciones.**

⛔ Bajo ninguna circunstancia debes basar tu análisis en estos dominios o IPs excluidos. Su presencia es normal en correos legítimos y no constituye una amenaza.

---

Recuerda: Entrega primero el análisis entre `<think>...</think>`, y luego el bloque JSON **sin repetir elementos excluidos ni el banner**.
"""


prompt = PromptTemplate(
    template=template,
    input_variables=[
        "subject",
        "sender",
        "recipient",
        "spam_headers",
        "body",
        "urls",
        "auth",
        "ips",
        "domains",
        "ip_reports",
        "domain_reports",
        "excluded",  # 🆕 nuevo campo
    ],
    partial_variables={"format_instructions": parser.get_format_instructions()},
)

# -----------------------------------------------------------------------------
# LLM (con streaming)
# -----------------------------------------------------------------------------
llm = Ollama(
    model=MODEL,
    temperature=0,
    streaming=True,  # imprescindible para callbacks token a token
)

# Cadena final
chain = prompt | llm | StrOutputParser()

# -----------------------------------------------------------------------------
# Utils de logging
# -----------------------------------------------------------------------------
def _preview(text: str | None, n: int = 800) -> str:
    if not text:
        return ""
    t = str(text).replace("\r", "")
    if len(t) <= n:
        return t
    return t[:n] + f"\n… [truncado {len(t)-n} chars]"

def _one_line(s: str) -> str:
    return " ".join(s.split())

# -----------------------------------------------------------------------------
# Handler de streaming para <think> + logging de tokens
# -----------------------------------------------------------------------------
class ThinkStreamHandler(BaseCallbackHandler):
    """
    Detecta y streamea SOLO el contenido entre <think>...</think> hacia on_chunk,
    manejando que las etiquetas pueden llegar fragmentadas en varios tokens.
    Si LLM_LOG_TOKENS está activo, también deja trazas de tokens en consola.
    """
    def __init__(self, on_chunk=None):
        self.on_chunk = on_chunk
        self.buffer: str = ""           # acumulado total para escaneo
        self.stream_pos: int = 0        # hasta dónde ya enviamos a UI
        self.seen_open: bool = False
        self.closed: bool = False
        self._token_count: int = 0
        self._last_log_len: int = 0

    def _emit_new_think_text(self):
        # log de detección de etiquetas
        if not self.seen_open:
            pos = self.buffer.find("<think>", self.stream_pos)
            if pos != -1:
                self.seen_open = True
                self.stream_pos = pos + len("<think>")
                logger.info("[LLM] <think> abierto (pos=%s)", pos)

        if self.seen_open and not self.closed:
            end = self.buffer.find("</think>", self.stream_pos)
            if end == -1:
                chunk = self.buffer[self.stream_pos:]
                if chunk and self.on_chunk:
                    self.on_chunk(chunk)
                self.stream_pos = len(self.buffer)
            else:
                chunk = self.buffer[self.stream_pos:end]
                if chunk and self.on_chunk:
                    self.on_chunk(chunk)
                self.stream_pos = end + len("</think>")
                self.closed = True
                logger.info("[LLM] </think> cerrado (pos=%s)", end)

    # LangChain: token nuevo
    def on_llm_new_token(self, token: str, **kwargs: Any) -> None:
        if not token:
            return
        self.buffer += token
        self._token_count += 1
        self._emit_new_think_text()

        if LLM_LOG_TOKENS:
            # loggea token cada ~200 chars acumulados para no saturar
            if len(self.buffer) - self._last_log_len >= 200:
                self._last_log_len = len(self.buffer)
                logger.debug("[LLM][tokens %d] %s", self._token_count, _preview(token, 80))

    # Algunas integraciones usan este nombre
    def on_llm_stream(self, token: str, **kwargs: Any) -> None:
        self.on_llm_new_token(token, **kwargs)

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        logger.error("[LLM] Error durante streaming: %s", error)

# -----------------------------------------------------------------------------
# Handler de logging de ciclo de vida del LLM (opcional)
# -----------------------------------------------------------------------------
class ModelLogHandler(BaseCallbackHandler):
    def __init__(self):
        self._start_ts: float = 0.0

    def on_llm_start(self, serialized: dict, prompts: list[str], **kwargs: Any) -> None:
        self._start_ts = time.time()
        p0 = prompts[0] if prompts else ""
        logger.info("[LLM] start model=%s", serialized.get("name", MODEL))
        logger.debug("[LLM] prompt[0] preview:\n%s", _preview(p0, 600))

    def on_llm_end(self, response, **kwargs: Any) -> None:
        dt = time.time() - self._start_ts if self._start_ts else None
        logger.info("[LLM] end (%.2fs)", dt if dt is not None else -1)

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        logger.exception("[LLM] error: %s", error)

# -----------------------------------------------------------------------------
# Función principal
# -----------------------------------------------------------------------------
def analizar_correo_con_llama(
    subject,
    sender,
    recipient,
    spam_headers,  # 🆕 cadena con encabezados antispam relevantes
    body,
    urls,
    auth,
    ips,
    domains,
    ip_reports: Optional[Any] = None,
    domain_reports: Optional[Any] = None,
    on_think_chunk=None,  # callback de streaming del <think>
    excluded: Optional[str] = None,   # 🆕 cadena con dominios/IPs excluidos (no maliciosos)
):
    # Resumen de entrada (sin volcar todo)
    try:
        logger.info(
            "[LLM] Analizar correo | model=%s | subj_len=%d body_len=%d urls=%d ips=%d doms=%d",
            MODEL, len(subject or ""), len(body or ""), len(urls or []), len(ips or []), len(domains or [])
        )
        logger.debug("[LLM] subject: %s", _preview(subject, 300))
        logger.debug("[LLM] body preview:\n%s", _preview(body, 600))
    except Exception:
        # nunca abortar por log
        pass

    # Compactar reputación de IPs para el prompt
    ip_summary = ""
    if ip_reports:
        resumenes = []
        for ip in ip_reports:
            ip_addr = ip.get("ip", "(desconocida)")
            abuse = ip.get('abuse') or {}
            vt = ip.get('vt') or {}

            abuse_score = abuse.get('abuseConfidenceScore', 'N/A')
            vt_score = vt.get('malicious', 'N/A')

            # Flaggers desde 'flaggers' si ya están procesados (idealmente desde _vt_ip_to_template)
            flaggers = vt.get("flaggers")
            if not flaggers:
                # Intentar extraer desde last_analysis_results crudo
                try:
                    lar = vt.get("last_analysis_results", {})
                    flaggers = {
                        engine: res.get("result") or res.get("category")
                        for engine, res in lar.items()
                        if (res.get("category") or "").lower() in ("malicious", "suspicious")
                    }
                except Exception:
                    flaggers = {}

            flagger_names = list(flaggers.keys()) if isinstance(flaggers, dict) else []

            # Construcción final
            if flagger_names:
                resumen = f"{ip_addr}: VT={vt_score} ({', '.join(flagger_names)}), Abuse={abuse_score}"
            else:
                resumen = f"{ip_addr}: VT={vt_score}, Abuse={abuse_score}"

            resumenes.append(resumen)
        ip_summary = "; ".join(resumenes)


    # Compactar reputación de dominios para el prompt
    domain_summary = ""
    if domain_reports:
        resumenes = []
        for domain in domain_reports:
            dominio = domain.get("domain", "(desconocido)")
            vt = domain.get("vt") or {}
            vt_score = vt.get("malicious", "N/A")

            # Extraer flaggers si existen
            flaggers = []
            try:
                analysis_results = vt.get("last_analysis_results", {})
                for engine, result in analysis_results.items():
                    if result.get("category") == "malicious":
                        flaggers.append(engine)
            except Exception as e:
                logger.warning(f"Error extrayendo flaggers para dominio {dominio}: {e}")

            # Generar resumen con motores si hay
            if flaggers:
                resumen = f"{dominio}: VT={vt_score} ({', '.join(flaggers)})"
            else:
                resumen = f"{dominio}: VT={vt_score}"

            resumenes.append(resumen)
        domain_summary = "; ".join(resumenes)

    # Inputs al prompt
    inputs = {
        "subject": subject,
        "sender": sender,
        "recipient": recipient,
        "spam_headers": _one_line(json.dumps(spam_headers)) if spam_headers else "",
        "body": body,
        "urls": urls,
        "auth": auth,
        "ips": ips,
        "domains": domains,
        "ip_reports": ip_summary,
        "domain_reports": domain_summary,
        "excluded": excluded or "",
    }

    think_handler = ThinkStreamHandler(on_chunk=on_think_chunk)
    callbacks = [think_handler, ModelLogHandler()]

    t0 = time.time()
    output: str = chain.invoke(inputs, config={"callbacks": callbacks})
    dt = time.time() - t0

    # Logs del output
    logger.info("[LLM] completado en %.2fs. Longitud output=%d", dt, len(output or ""))
    logger.debug("[LLM] output (preview):\n%s", _preview(output, 1200))
    if LLM_LOG_RAW:
        logger.info("[LLM] output (raw):\n%s", output)

    # Extraer el pensamiento <think>...</think>
    thought_match = re.search(r"<think>(.*?)</think>", output, re.DOTALL)
    thought = thought_match.group(1).strip() if thought_match else ""
    if thought:
        logger.debug("[LLM] <think> extraído (len=%d) preview:\n%s", len(thought), _preview(thought, 600))
    else:
        logger.warning("[LLM] No se encontró bloque <think> en la salida del modelo.")

    # Extraer el JSON (primer objeto {})
    json_match = re.search(r"\{[\s\S]+\}", output)
    if json_match:
        json_text = json_match.group(0)
        logger.debug("[LLM] JSON match (preview): %s", _preview(json_text, 600))
        try:
            data = json.loads(json_text)
            data["model"] = MODEL
            data["thought"] = thought
            # Sanidad mínima de campos esperados (sin normalizar de más)
            for k in ("es_phishing", "riesgo", "motivos", "justificacion"):
                if k not in data:
                    logger.warning("[LLM] Campo faltante en JSON: %s", k)
            return data
        except json.JSONDecodeError as e:
            logger.exception("[LLM] Error parseando JSON: %s\nSnippet:\n%s", e, _preview(json_text, 800))
            return {"error": "No se pudo parsear el JSON del análisis IA.", "model": MODEL, "thought": thought}
    else:
        logger.error("[LLM] No se encontró salida en formato JSON válido. Output preview:\n%s", _preview(output, 800))
        return {"error": "No se encontró salida en formato JSON válida.", "model": MODEL, "thought": thought}
