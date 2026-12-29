from django.db import models

class FlowRecord(models.Model):
    flow_id = models.CharField(max_length=64, unique=True)
    src_ip = models.GenericIPAddressField()
    dst_ip = models.GenericIPAddressField()
    protocol = models.CharField(max_length=32)
    attack_category = models.CharField(max_length=64, default="Benign")
    true_label = models.BooleanField(default=False)
    gnn_score = models.FloatField(default=0.0)
    gnn_pred = models.BooleanField(default=False)
    baseline_pred = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.flow_id} ({self.src_ip} -> {self.dst_ip})"

class AlertExplanation(models.Model):
    flow = models.OneToOneField(FlowRecord, on_delete=models.CASCADE, related_name="explanation")
    inferred_role = models.CharField(max_length=128)
    sparql_summary = models.TextField(blank=True)
    shacl_valid = models.BooleanField(default=True)

class QueryLog(models.Model):
    query_text = models.TextField()
    rows_returned = models.IntegerField(default=0)
    executed_at = models.DateTimeField(auto_now_add=True)
