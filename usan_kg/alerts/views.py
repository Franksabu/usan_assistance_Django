import csv
import json
from pathlib import Path
from django.db.models import Count, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from .models import FlowRecord, QueryLog
from .services.rdf_service import SEMANTIC_DIR, load_kg, run_sparql, validate_shacl

BASE_DIR = Path(__file__).resolve().parents[3]
METRICS_PATH = BASE_DIR / "artifacts" / "metrics.json"

PRESET_SPARQL = [
    ("Top 10 flux (score GNN)", "PREFIX ex: <http://example.org/usan#>\nSELECT ?flow ?src ?dst ?score WHERE { ?flow a ex:Flow ; ex:srcIp ?src ; ex:dstIp ?dst ; ex:gnnScore ?score . } ORDER BY DESC(?score) LIMIT 10"),
    ("Comptage par protocole", "PREFIX ex: <http://example.org/usan#>\nSELECT ?proto (COUNT(?flow) AS ?nb) WHERE { ?flow a ex:Flow ; ex:protocol ?proto . } GROUP BY ?proto"),
    ("Prédictions positives", "PREFIX ex: <http://example.org/usan#>\nSELECT ?flow ?src ?score WHERE { ?flow a ex:Flow ; ex:srcIp ?src ; ex:gnnPred true ; ex:gnnScore ?score . } LIMIT 20"),
]

def load_metrics():
    if METRICS_PATH.exists() and METRICS_PATH.stat().st_size > 0:
        try:
            return json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}

def _base_ctx(active, extra=None):
    ctx = {"active_tab": active}
    if extra:
        ctx.update(extra)
    return ctx

def dashboard(request):
    qs = FlowRecord.objects.all()
    total = qs.count()
    attacks_true = qs.filter(true_label=True).count()
    attacks_gnn = qs.filter(gnn_pred=True).count()
    top_src = qs.values("src_ip").annotate(nb=Count("id")).order_by("-nb")[:10]
    top_dst = qs.values("dst_ip").annotate(nb=Count("id")).order_by("-nb")[:10]
    shacl_ok, _ = validate_shacl()
    dataset_meta = {
        "name": "CSE-CIC-IDS2018 (sous-ensemble local / démo)",
        "source": "CIC / AWS CSE-CIC-IDS2018 (à remplacer par votre extrait vérifié)",
        "license": "Usage académique / vérifier les conditions d'accès CIC",
        "limits": "Échantillon réduit pour CPU ; séparation train/val/test à documenter",
    }
    return render(request, "alerts/dashboard.html", _base_ctx("dashboard", {
        "total": total,
        "attacks_true": attacks_true,
        "attacks_gnn": attacks_gnn,
        "normal_count": max(total - attacks_true, 0),
        "top_src": top_src,
        "top_dst": top_dst,
        "shacl_ok": shacl_ok,
        "dataset_meta": dataset_meta,
    }))

def alerts_list(request):
    q = request.GET.get("q", "").strip()
    proto = request.GET.get("proto", "").strip()
    status = request.GET.get("status", "").strip()
    qs = FlowRecord.objects.all().order_by("-gnn_score")
    if q:
        qs = qs.filter(Q(flow_id__icontains=q) | Q(src_ip__icontains=q) | Q(dst_ip__icontains=q))
    if proto:
        qs = qs.filter(protocol=proto)
    if status == "attack":
        qs = qs.filter(gnn_pred=True)
    elif status == "normal":
        qs = qs.filter(gnn_pred=False)
    protos = FlowRecord.objects.values_list("protocol", flat=True).distinct()
    return render(request, "alerts/alerts.html", _base_ctx("alerts", {
        "flows": qs[:100],
        "q": q,
        "proto": proto,
        "status": status,
        "protos": protos,
    }))

def alerts_export_csv(request):
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = 'attachment; filename="usan_alerts.csv"'
    w = csv.writer(resp)
    w.writerow(["flow_id", "src_ip", "dst_ip", "protocol", "true_label", "baseline_pred", "gnn_pred", "gnn_score"])
    for f in FlowRecord.objects.all().order_by("-gnn_score"):
        w.writerow([f.flow_id, f.src_ip, f.dst_ip, f.protocol, f.true_label, f.baseline_pred, f.gnn_pred, f.gnn_score])
    return resp

def graph_view(request):
    target = request.GET.get("node", "").strip()
    qs = FlowRecord.objects.all()
    if target:
        qs = qs.filter(Q(flow_id__icontains=target) | Q(src_ip__icontains=target) | Q(dst_ip__icontains=target))
    flows = qs[:35]
    nodes, edges, seen = [], [], set()
    for f in flows:
        for ip, role in ((f.src_ip, "src"), (f.dst_ip, "dst")):
            key = f"{role}:{ip}"
            if key not in seen:
                seen.add(key)
                nodes.append({"id": ip, "label": ip, "group": role})
        edges.append({"from": f.src_ip, "to": f.dst_ip, "label": f"{f.protocol} ({f.gnn_score:.2f})"})
    return render(request, "alerts/graph.html", _base_ctx("graph", {
        "target": target,
        "graph_json": json.dumps({"nodes": nodes, "edges": edges}),
    }))

def models_view(request):
    metrics = load_metrics()
    qs = FlowRecord.objects.all()
    tp = qs.filter(true_label=True, gnn_pred=True).count()
    tn = qs.filter(true_label=False, gnn_pred=False).count()
    fp = qs.filter(true_label=False, gnn_pred=True).count()
    fn = qs.filter(true_label=True, gnn_pred=False).count()
    return render(request, "alerts/models.html", _base_ctx("models", {
        "metrics": metrics,
        "baseline": metrics.get("baseline_rf", {}),
        "gnn": metrics.get("tiny_gnn", {}),
        "cm": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }))

def sparql_view(request):
    default_q = PRESET_SPARQL[0][1]
    return render(request, "alerts/sparql.html", _base_ctx("sparql", {
        "presets": PRESET_SPARQL,
        "default_q": default_q,
    }))

def ontology_view(request):
    shacl_ok, report_text = validate_shacl()
    kg = load_kg()
    ttl_path = SEMANTIC_DIR / "usan_kg.ttl"
    ttl_preview = ttl_path.read_text(encoding="utf-8")[:4000] if ttl_path.exists() else ""
    return render(request, "alerts/ontology.html", _base_ctx("ontology", {
        "shacl_ok": shacl_ok,
        "report_text": report_text,
        "triples_count": len(kg),
        "ttl_preview": ttl_preview,
    }))

def simulate_flow(request):
    created = None
    if request.method == "POST":
        src_ip = request.POST.get("src_ip", "192.168.1.50").strip()
        dst_ip = request.POST.get("dst_ip", "10.0.0.9").strip()
        proto = request.POST.get("protocol", "UDP").strip()
        pkt_rate = float(request.POST.get("pkt_rate", "260") or 0)
        score = round(min(max(pkt_rate / 400.0, 0.01), 0.99), 4)
        pred = score >= 0.5
        flow_id = f"SIM_{FlowRecord.objects.count() + 1:04d}"
        created = FlowRecord.objects.create(
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=proto,
            attack_category="SimulatedAttack" if pred else "SimulatedNormal",
            true_label=False,
            gnn_score=score,
            gnn_pred=pred,
            baseline_pred=pred,
        )
    return render(request, "alerts/simulate.html", _base_ctx("simulate", {"created": created}))

def explain_view(request, flow_id):
    flow = get_object_or_404(FlowRecord, flow_id=flow_id)
    return render(request, "alerts/explain.html", _base_ctx("alerts", {"flow": flow}))

def api_sparql(request):
    query = request.GET.get("q", "SELECT ?s ?p ?o WHERE { ?s ?p ?o } LIMIT 10")
    rows = run_sparql(query)
    QueryLog.objects.create(query_text=query, rows_returned=len(rows))
    return JsonResponse({"count": len(rows), "rows": rows})
