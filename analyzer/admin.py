from django.contrib import admin # type: ignore

# Register your models here.

from .models import Exclusion

from .models import EmailAnalysis

@admin.register(Exclusion)
class ExclusionAdmin(admin.ModelAdmin):
    list_display = ("value", "indicator_type", "active", "description", "updated_at")
    list_filter = ("indicator_type", "active")
    search_fields = ("value", "description")

@admin.register(EmailAnalysis)
class EmailAnalysisAdmin(admin.ModelAdmin):
    list_display  = ("id","created_at","user","subject","sender","risk","is_phishing","model_used")
    list_filter   = ("is_phishing","model_used","created_at")
    search_fields = ("subject","sender","context")