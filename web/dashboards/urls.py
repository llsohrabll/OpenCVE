from django.urls import path

from dashboards.views import (
    CreateDashboardView,
    DashboardView,
    DeleteDashboardView,
    LoadDashboardView,
    LoadWidgetConfigView,
    LoadWidgetDataView,
    RenderWidgetDataView,
    SaveDashboardView,
    UpdateDashboardView,
)

from dashboards.public_overview import overview
from dashboards.reporting.views import analytics
from dashboards.governance.audit import audit_page
from dashboards.governance.recovery import recovery_page

urlpatterns = [
    path("analytics/", analytics, name="reporting"),
    path("settings/audit/", audit_page, name="audit_center"),
    path("settings/recovery/", recovery_page, name="recovery_center"),
    path("overview/", overview, name="public_overview"),
    path("", DashboardView.as_view(), name="home"),
    path("ajax/load_dashboard", LoadDashboardView.as_view(), name="load_dashboard"),
    path("ajax/save_dashboard", SaveDashboardView.as_view(), name="save_dashboard"),
    path(
        "ajax/create_dashboard",
        CreateDashboardView.as_view(),
        name="create_dashboard",
    ),
    path(
        "ajax/update_dashboard",
        UpdateDashboardView.as_view(),
        name="update_dashboard",
    ),
    path(
        "ajax/delete_dashboard",
        DeleteDashboardView.as_view(),
        name="delete_dashboard",
    ),
    path(
        "ajax/load_widget_config/<widget_type>",
        LoadWidgetConfigView.as_view(),
        name="load_widget_config",
    ),
    path(
        "ajax/load_widget_data/<widget_id>",
        LoadWidgetDataView.as_view(),
        name="load_widget_data",
    ),
    path(
        "ajax/render_widget_data/<widget_type>",
        RenderWidgetDataView.as_view(),
        name="render_widget_data",
    ),
]


from dashboards.company_analytics import company_page

urlpatterns += [
    path("company/", company_page, {"mode": "overview"}, name="company_overview"),
    path("company/compare/", company_page, {"mode": "compare"}, name="company_compare"),
    path("company/kev/", company_page, {"mode": "kev"}, name="company_kev"),
]

from dashboards import selection_views, workspace
from dashboards.ai import views as ai_views
from dashboards.notify import views as notify_views
from dashboards.remediation.library import patches

urlpatterns += [
    path("admin/notifications/", notify_views.center, name="notification_admin"),
    path("org/<org_name>/notifications/", notify_views.notifications, name="organization_notifications"),
    path("notifications/stop/<str:token>/", notify_views.stop, name="notification_stop"),
    path("admin/ai-manager/", ai_views.manager, name="ai_manager"),
    path("selection/", selection_views.selection, name="selection"),
    path("selection/<uuid:pk>/", selection_views.selection_rule, name="selection_rule"),
    path("attention/", workspace.attention, name="attention"),
    path("attention/<uuid:pk>/", workspace.review, name="asset_review"),
    path("patches/", patches, name="patches"),
    path("inventory/", workspace.assets, name="assets"),
    path("inventory/<uuid:batch_id>/", workspace.assets, name="asset_batch"),
    path("admin/classification/", workspace.classification, name="classification"),
]
