from django.urls import path
from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("alerts/", views.alerts_list, name="alerts_list"),
    path("alerts/export.csv", views.alerts_export_csv, name="alerts_export_csv"),
    path("graph/", views.graph_view, name="graph"),
    path("models/", views.models_view, name="models"),
    path("sparql/", views.sparql_view, name="sparql"),
    path("ontology/", views.ontology_view, name="ontology"),
    path("simulate/", views.simulate_flow, name="simulate"),
    path("explain/<str:flow_id>/", views.explain_view, name="explain"),
    path("api/sparql/", views.api_sparql, name="api_sparql"),
]
