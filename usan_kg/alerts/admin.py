from django.contrib import admin
from .models import AlertExplanation, FlowRecord, QueryLog

@admin.register(FlowRecord)
class FlowRecordAdmin(admin.ModelAdmin):
    list_display = ("flow_id", "src_ip", "dst_ip", "protocol", "true_label", "baseline_pred", "gnn_pred", "gnn_score")
    search_fields = ("flow_id", "src_ip", "dst_ip")
    list_filter = ("protocol", "true_label", "gnn_pred")

admin.site.register(AlertExplanation)
admin.site.register(QueryLog)
