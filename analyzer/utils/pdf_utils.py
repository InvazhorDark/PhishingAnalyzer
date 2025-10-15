# pdf_utils.py
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle  # type: ignore
from reportlab.lib.styles import getSampleStyleSheet  # type: ignore
from reportlab.lib.pagesizes import A4  # type: ignore
from reportlab.lib.units import cm, inch  # type: ignore
import os
from django.contrib.staticfiles import finders # type: ignore

from io import BytesIO

import re

# Define tamaño 8.5 x 13 pulgadas (Long Bond)
custom_size = (8.5 * inch, 13 * inch)

def neutralize_links(text) -> str:
    """Convierte URLs, correos, IPs y dominios en formato no clickeable preservando estructura."""
    if not isinstance(text, str):
        try:
            text = str(text)
        except Exception:
            return "(valor no válido)"

    # Correos: usuario@dominio.com → usuario@dominio[.]com
    text = re.sub(
        r'([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',
        lambda m: f"{m.group(1)}[@]{m.group(2).replace('.', '[.]')}",
        text
    )

    # URLs: http(s):// → http[:]// y neutralizar los puntos
    text = re.sub(
        r'(https?)://([a-zA-Z0-9./?=&_\-#:]+)',
        lambda m: f"{m.group(1)}[:][/]/" + m.group(2).replace('.', '[.]'),
        text
    )

    # IPs puras: 123.123.123.123 → 123[.]123[.]123[.]123
    text = re.sub(
        r'\b(\d{1,3})(\.\d{1,3}){3}\b',
        lambda m: m.group(0).replace('.', '[.]'),
        text
    )

    # Dominios sueltos: dominio.com → dominio[.]com
    # Evita repetir si ya tiene [.] por regex negativa
    text = re.sub(
        r'(?<![\[\]/@])\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b(?![\]:])',
        lambda m: m.group(0).replace('.', '[.]'),
        text
    )

    return text


def load_icon(icon_name, width=0.7*cm, height=0.7*cm):
    try:
        path = os.path.join("analyzer", "static", "analyzer", "icons", f"{icon_name}.png")
        return Image(path, width=width, height=height)
    except Exception:
        return Paragraph("-", getSampleStyleSheet()['Normal'])

def icon_section(icon, title_html, styles, col1=1*cm, col2=17*cm):
    title_para = Paragraph(title_html, styles['Heading3'])
    table = Table([[icon, title_para]], colWidths=[col1, col2])
    table.setStyle(TableStyle([
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('LEFTPADDING', (0,0), (-1,-1), 0),
        ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ]))
    return table

def generate_pdf_report(analysis):
    buffer = BytesIO()
   #doc = SimpleDocTemplate(buffer, pagesize=A4)
    doc = SimpleDocTemplate(
        buffer, 
        pagesize=custom_size,
        leftMargin=50,
        rightMargin=50,
        topMargin=60,
        bottomMargin=60
                            )
    styles = getSampleStyleSheet()
    elements = []

    ctx = analysis.context or {}
    
    icon_pdf = load_icon("informe")
    icon_alert = load_icon("alert")
    icon_search = load_icon("search")
    icon_chain = load_icon("chain")
    icon_ia = load_icon("ia")

    # Título alineado con ícono en tabla
    title_text = Paragraph("<b>Informe de Análisis de Correo Electrónico</b>", styles['Title'])
    title_table = Table([[icon_pdf, title_text]], colWidths=[1*cm, 13*cm])
    title_table.setStyle(TableStyle([
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('LEFTPADDING', (0,0), (-1,-1), 0),
        ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ]))

    elements.append(title_table)
    elements.append(Spacer(1, 16))

    elements.append(icon_section(icon_alert, "Información general resumida:", styles))
    # Información general
    info = f"""
    <b>Fecha:</b> {analysis.created_at}<br/>
    <b>Asunto:</b> {neutralize_links(ctx.get("subject", "(sin asunto)"))}<br/>
    <b>Desde:</b> {neutralize_links(ctx.get("from", "(no disponible)"))}<br/>
    <b>Hacia:</b> {neutralize_links(ctx.get("to", "(no disponible)"))}<br/>
    <b>Resultado IA:</b> {"Phishing" if analysis.is_phishing else "No phishing"}<br/>
    <b>Riesgo:</b> {analysis.risk or "N/A"}%<br/>
    <b>Modelo:</b> {analysis.model_used or "(no disponible)"}
    """
    elements.append(Paragraph(info, styles['Normal']))
    elements.append(Spacer(1, 16))

    # IPs
    elements.append(icon_section(icon_search, "Información sobre IPs y Dominios:", styles))
    for ipr in ctx.get("ips", []):
        vt = ipr.get("vt", {}) or {}
        abuse = ipr.get("abuse", {}) or {}

        ip_text = f"""
        <b>IP:</b> {neutralize_links(str(ipr.get("ip")))}<br/>
        <b>Excluida:</b> {'Sí' if ipr.get('excluded') else 'No'}<br/>
        <b>VT - Malicious:</b> {neutralize_links(str(vt.get('malicious', 'N/A')))}<br/>
        <b>AbuseIPDB Score:</b> {neutralize_links(str(abuse.get('abuseConfidenceScore', 'N/A')))}
        <br/><br/>
        """
        elements.append(Paragraph(ip_text, styles['Normal']))

        # Flaggers
        flaggers = vt.get("flaggers", {})
        if flaggers:
            elements.append(icon_section(icon_search, "Motores que clasifican como malicioso:", styles))
            for engine, reason in flaggers.items():
                elements.append(Paragraph(f"• {engine}: {reason}", styles['Normal']))

        # Crowdsourced reports
        crowdsourced = vt.get("crowdsourced", [])
        if crowdsourced:
            elements.append(icon_section(icon_alert, "Reportes de comunidad:", styles))
            for rep in crowdsourced:
                title = rep.get("title", "Sin título")
                source = rep.get("source", "desconocido")
                severity = rep.get("severity", "N/A")
                details = rep.get("details", "")
                report_line = f"• {title} ({severity}) - {source}<br/>{details}"
                elements.append(Paragraph(report_line, styles['Normal']))

        elements.append(Spacer(1, 8))

    # Dominios
    for dom in ctx.get("domains", []):
        vt_info = dom.get("vt", {}) or {}

        dom_text = f"""
        <b>Dominio:</b> {neutralize_links(str(dom.get("domain")))}<br/>
        <b>Excluido:</b> {'Sí - Descartar' if dom.get('excluded') else 'No'}<br/>
        <b>VT - Malicious:</b> {neutralize_links(str(vt_info.get('malicious', 'N/A')))}
        <br/>
        """
        elements.append(Paragraph(dom_text, styles['Normal']))

        # Motores de detección
        flaggers = vt_info.get("flaggers", {})
        if flaggers:
            elements.append(icon_section(icon_search, "Motores que clasifican como malicioso:", styles))
            for engine, reason in flaggers.items():
                elements.append(Paragraph(f"• {engine}: {reason}", styles['Normal']))

        # Reportes comunitarios
        crowdsourced = vt_info.get("crowdsourced", [])
        if crowdsourced:
            elements.append(icon_section(icon_alert, "Reportes de comunidad:", styles))
            for rep in crowdsourced:
                title = rep.get("title", "Sin título")
                source = rep.get("source", "desconocido")
                severity = rep.get("severity", "N/A")
                details = rep.get("details", "")
                report_line = f"• {title} ({severity}) - {source}<br/>{details}"
                elements.append(Paragraph(report_line, styles['Normal']))

        elements.append(Spacer(1, 8))

    # Hashes
    for h in ctx.get("hashes", []):
        elements.append(Paragraph(f"Hash: {h}", styles['Normal']))
        elements.append(Spacer(1, 6))

    # URLs
    urls = ctx.get("urls", [])
    if urls:
        elements.append(icon_section(icon_chain, "URLs detectadas:", styles))
        for url in urls:
            elements.append(Paragraph(neutralize_links(url), styles['Normal']))
            elements.append(Spacer(1, 4))

    # Análisis IA
    ai = ctx.get("ai_analysis", {})
    if ai:
        elements.append(Spacer(1, 12))
        elements.append(icon_section(icon_ia, "Análisis realizado por IA:", styles))
        elements.append(Paragraph(f"<b>¿Es phishing?:</b> {'Sí' if ai.get('es_phishing') else 'Desconocido'}", styles['Normal']))
        elements.append(Paragraph(f"<b>Nivel de riesgo:</b> {ai.get('riesgo', 'N/A')}%", styles['Normal']))
        motivos = ai.get("motivos", [])
        if motivos:
            elements.append(Paragraph("<b>Motivos:</b>", styles['Normal']))
            for m in motivos:
                elements.append(Paragraph(f"&nbsp;&nbsp;• {neutralize_links(m)}", styles['Normal']))
        just = ai.get("justificacion", "")
        if just:
            elements.append(Spacer(1, 6))
            elements.append(Paragraph("<b>Justificación:</b>", styles['Normal']))
            elements.append(Paragraph(neutralize_links(just), styles['Normal']))

        elements.append(Paragraph(f"<br/><br/><br/><b>Ciberseguridad TIC - Carabineros - 2025</b>", styles['Normal']))
    doc.build(elements)
    buffer.seek(0)
    return buffer
