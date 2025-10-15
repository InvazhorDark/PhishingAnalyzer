from django.db import models # type: ignore

from django.contrib.auth.models import User # type: ignore

# Create your models here.
class IndicatorType(models.TextChoices):
    DOMAIN = "domain", "Domain"
    IP = "ip", "IP"
    CIDR = "cidr", "CIDR Range"  # para uso futuro

class Exclusion(models.Model):
    value = models.CharField(max_length=255, unique=True, help_text="Dominio, IP o patrón (*.ejemplo.com)")
    indicator_type = models.CharField(max_length=10, choices=IndicatorType.choices)
    description = models.CharField(max_length=512, blank=True, default="")
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["indicator_type", "value"]

    def __str__(self):
        return f"{self.value} ({self.indicator_type})"
    

class EmailAnalysis(models.Model):
    user         = models.ForeignKey(User, on_delete=models.CASCADE, related_name="email_analyses")
    created_at   = models.DateTimeField(auto_now_add=True)

    # Campos “clave” para listar rápido
    subject      = models.CharField(max_length=512, blank=True, default="")
    sender       = models.CharField(max_length=512, blank=True, default="")
    risk = models.CharField(max_length=10, blank=True, null=True)          # ai_analysis.riesgo
    is_phishing  = models.BooleanField(null=True, blank=True)          # ai_analysis.es_phishing
    model_used   = models.CharField(max_length=100, null=True, blank=True)
    duration     = models.CharField(max_length=32, null=True, blank=True)  # "12.34 s"

    # Ruta del archivo EML (opcional si ya lo guardas)
    eml_path     = models.CharField(max_length=1024, blank=True, default="")

    # Guardamos TODO el contexto renderizable (cabeceras, urls, ips, dominios, auth, ai_analysis…)
    context      = models.JSONField(default=dict)  # en PostgreSQL será jsonb

    def __str__(self):
        return f"[{self.created_at:%Y-%m-%d %H:%M}] {self.subject or '(sin asunto)'}"