import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from rdflib import Graph, Literal, Namespace, RDF
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
RAW_CSV = BASE_DIR / "data" / "raw_sample" / "cic_ids2018_sample.csv"

def get_dataset(n=600):
    if RAW_CSV.exists():
        df = pd.read_csv(RAW_CSV)
    else:
        rng = np.random.default_rng(42)
        ips = [f"192.168.1.{i}" for i in range(1, 21)] + [f"10.0.0.{i}" for i in range(1, 11)]
        src_ip = rng.choice(ips[:20], size=n)
        dst_ip = rng.choice(ips[20:], size=n)
        proto = rng.choice(["TCP", "UDP", "HTTP"], size=n)
        dur = rng.exponential(1.5, size=n)
        pkt_rate = rng.normal(120, 45, size=n).clip(1, 500)
        byte_rate = pkt_rate * rng.uniform(40, 1200, size=n)
        label = ((pkt_rate > 230) | ((proto == "UDP") & (dur < 0.15))).astype(int)
        df = pd.DataFrame({
            "flow_id": [f"FLOW_{i:04d}" for i in range(n)],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "duration": dur,
            "pkt_rate": pkt_rate,
            "byte_rate": byte_rate,
            "label": label,
        })
    return df

class TinyGNN(nn.Module):
    def __init__(self, in_dim):
        super().__init__()
        self.lin1 = nn.Linear(in_dim, 16)
        self.lin2 = nn.Linear(16, 1)

    def forward(self, x, adj):
        h = torch.relu(self.lin1(adj @ x))
        return torch.sigmoid(self.lin2(h)).squeeze(-1)

def main():
    df = get_dataset()
    train_df, temp_df = train_test_split(df, test_size=0.3, random_state=42, stratify=df["label"])
    val_df, test_df = train_test_split(temp_df, test_size=0.5, random_state=42, stratify=temp_df["label"])

    # Contrôle strict de non-recouvrement
    assert len(set(train_df["flow_id"]) & set(test_df["flow_id"])) == 0

    features = ["duration", "pkt_rate", "byte_rate"]
    rf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
    rf.fit(train_df[features], train_df["label"])
    joblib.dump(rf, BASE_DIR / "artifacts" / "baseline_rf.joblib")
    rf_pred = rf.predict(test_df[features])

    # Graphe d'adjacence simple basé sur les IP partagées dans le split test
    X = torch.tensor(test_df[features].values, dtype=torch.float32)
    X = (X - X.mean(dim=0)) / (X.std(dim=0) + 1e-6)
    ips = test_df["src_ip"].to_numpy(dtype=str)
    adj = ((ips[:, None] == ips[None, :]).astype(np.float32))
    adj = adj / (adj.sum(axis=1, keepdims=True) + 1e-6)
    adj_t = torch.tensor(adj, dtype=torch.float32)

    y_tr = torch.tensor(train_df[features].values, dtype=torch.float32)
    y_tr = (y_tr - y_tr.mean(dim=0)) / (y_tr.std(dim=0) + 1e-6)
    y_target = torch.tensor(train_df["label"].values, dtype=torch.float32)
    eye_tr = torch.eye(len(train_df), dtype=torch.float32)

    gnn = TinyGNN(len(features))
    opt = torch.optim.Adam(gnn.parameters(), lr=0.02)
    loss_fn = nn.BCELoss()
    for _ in range(80):
        opt.zero_grad()
        out = gnn(y_tr, eye_tr)
        loss = loss_fn(out, y_target)
        loss.backward()
        opt.step()

    torch.save(gnn.state_dict(), BASE_DIR / "artifacts" / "gnn_model.pt")
    with torch.no_grad():
        gnn_scores = gnn(X, adj_t).numpy()
    gnn_pred = (gnn_scores >= 0.5).astype(int)

    metrics = {
        "baseline_rf": {
            "accuracy": round(float(accuracy_score(test_df["label"], rf_pred)), 4),
            "f1": round(float(f1_score(test_df["label"], rf_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(test_df["label"], rf_pred, zero_division=0)), 4),
        },
        "tiny_gnn": {
            "accuracy": round(float(accuracy_score(test_df["label"], gnn_pred)), 4),
            "f1": round(float(f1_score(test_df["label"], gnn_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(test_df["label"], gnn_pred, zero_division=0)), 4),
        },
    }
    (BASE_DIR / "artifacts" / "metrics.json").write_text(json.dumps(metrics, indent=2))

    # Enrichissement RDF
    EX = Namespace("http://example.org/usan#")
    g = Graph()
    g.bind("ex", EX)
    for row, score, pred in zip(test_df.itertuples(), gnn_scores, gnn_pred):
        uri = EX[row.flow_id]
        g.add((uri, RDF.type, EX.Flow))
        g.add((uri, EX.srcIp, Literal(row.src_ip)))
        g.add((uri, EX.dstIp, Literal(row.dst_ip)))
        g.add((uri, EX.protocol, Literal(row.protocol)))
        g.add((uri, EX.gnnScore, Literal(float(round(float(score), 4)))))
        g.add((uri, EX.gnnPred, Literal(bool(pred))))
    g.serialize(destination=str(BASE_DIR / "data" / "semantic" / "usan_kg.ttl"), format="turtle")

    # Peuplement Django ORM
    import os, django
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "usan_kg.settings")
    django.setup()
    from usan_kg.alerts.models import FlowRecord

    for row, b_pred, score, g_pred in zip(test_df.itertuples(), rf_pred, gnn_scores, gnn_pred):
        FlowRecord.objects.update_or_create(
            flow_id=row.flow_id,
            defaults={
                "src_ip": row.src_ip,
                "dst_ip": row.dst_ip,
                "protocol": row.protocol,
                "attack_category": "Attack" if row.label else "Benign",
                "true_label": bool(row.label),
                "gnn_score": float(round(float(score), 4)),
                "gnn_pred": bool(g_pred),
                "baseline_pred": bool(b_pred),
            },
        )
    print("OK — métriques :", metrics)

if __name__ == "__main__":
    main()
