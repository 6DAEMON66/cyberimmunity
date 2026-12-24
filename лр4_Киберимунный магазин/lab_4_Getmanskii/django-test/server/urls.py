from django.contrib import admin
from django.urls import path
from rest_framework.authtoken.views import obtain_auth_token
from .views import (
    HomePageView,
    AdminPanelView,
    TestAPIView,
    OrderCreateView,
    AdminOrdersView,
    AdminOrderDetailView,
    AdminJournalView,
    AdminBackupView,
)

urlpatterns = [
    path("", HomePageView.as_view(), name="home"),
    path("admin-panel/", AdminPanelView.as_view(), name="admin-panel"),
    path("admin/", admin.site.urls),
    path("test", TestAPIView.as_view(), name="test"),
    path("api/order", OrderCreateView.as_view(), name="order-create"),
    path("api/token", obtain_auth_token, name="api-token"),
    path("api/admin/orders", AdminOrdersView.as_view(), name="admin-orders"),
    path("api/admin/orders/<int:order_id>", AdminOrderDetailView.as_view(), name="admin-order-detail"),
    path("api/admin/logs", AdminJournalView.as_view(), name="admin-logs"),
    path("api/admin/backup", AdminBackupView.as_view(), name="admin-backup"),
]
