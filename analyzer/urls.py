from django.urls import path # type: ignore
from . import views

urlpatterns = [
    path('', views.upload_eml, name='upload_eml'),
    path("status/", views.status_view, name="status"),
    path('result/<int:pk>/', views.result_view, name='result_by_id'),  # por ID
    path('analisis/<int:pk>/informe/', views.generate_report, name='generate_report'),
    path('analisis/<int:pk>/notificar/', views.notify_event, name='notify_event'),
    # 
    path('check-ia/<int:analysis_id>/', views.check_ia_status, name='check_ia_status'), # Verifica estado de análisis IA

    # NUEVO: streaming del pensamiento
    path('ia-sse/<int:analysis_id>/', views.ia_sse, name='ia_sse'),
    path('ia-thought/<int:analysis_id>/', views.ia_thought_snapshot, name='ia_thought_snapshot'),

    # (opcionales: stubs para el menú, así no dan 404)
    path('analisis/', views.analysis_list, name='analysis_list'),
    path('exclusiones/', views.exclusions_view, name='exclusions'),
    path('informes/', views.reports_view, name='reports'),
    path('notificar/', views.notify_view, name='notify'),
    path('config/', views.config_view, name='config'),
    path('analisis/<int:pk>/notificar/', views.notify_event, name='notify_event'),

]