from django.views.generic import TemplateView
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.authentication import TokenAuthentication
from rest_framework.permissions import AllowAny, IsAdminUser

from .validators import OrderSerializer
from . import csu, integrity, journal, assembler


class HomePageView(TemplateView):
    template_name = "order_form.html"


class AdminPanelView(TemplateView):
    template_name = "admin_panel.html"


class TestAPIView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"code": "ok", "message": "hello world"})


class OrderCreateView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = OrderSerializer(data=request.data)
        if not serializer.is_valid():
            # Не записываем в журнал присланные персональные данные — только имена ошибочных полей.
            csu.write_event("ORDER_VALIDATION_REJECTED", {"fields": sorted(serializer.errors.keys())})
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        try:
            result = csu.create_order(serializer.validated_data)
            return Response(result, status=status.HTTP_201_CREATED)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class AdminOrdersView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAdminUser]

    def get(self, request):
        try:
            if "checksum" not in request.query_params:
                digest = csu.get_orders_checksum()
                return Response(assembler.checksum_response(digest))
            orders, verified_digest = csu.get_orders_for_checksum(request.query_params.get("checksum", ""))
            return Response(assembler.orders_response(orders, verified_digest))
        except csu.ChecksumMismatch as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)


    def post(self, request):
        serializer = OrderSerializer(data=request.data)
        if not serializer.is_valid():
            csu.write_event("ADMIN_ORDER_CREATE_REJECTED", {"fields": sorted(serializer.errors.keys())})
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        try:
            result = csu.create_order(serializer.validated_data, source="admin")
            return Response(result, status=status.HTTP_201_CREATED)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class AdminOrderDetailView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAdminUser]

    def _update(self, request, order_id: int, partial: bool):
        serializer = OrderSerializer(data=request.data, partial=partial)
        if not serializer.is_valid():
            csu.write_event("ADMIN_ORDER_UPDATE_REJECTED", {"order_id": order_id, "fields": sorted(serializer.errors.keys())})
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        try:
            result = csu.update_order(order_id, serializer.validated_data)
            return Response(result)
        except csu.OrderNotFound as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    def put(self, request, order_id: int):
        return self._update(request, order_id, partial=False)

    def patch(self, request, order_id: int):
        return self._update(request, order_id, partial=True)

    def delete(self, request, order_id: int):
        try:
            csu.delete_order(order_id)
            return Response(status=status.HTTP_204_NO_CONTENT)
        except csu.OrderNotFound as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class AdminJournalView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAdminUser]

    def get(self, request):
        try:
            return Response(assembler.journal_response(csu.get_journal()))
        except journal.JournalError as exc:
            csu.write_event("JOURNAL_READ_FAILED", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)


class AdminBackupView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAdminUser]

    def post(self, request):
        try:
            return Response(csu.create_backup(), status=status.HTTP_201_CREATED)
        except integrity.IntegrityNotInitialized as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except integrity.IntegrityViolation as exc:
            csu.write_event("INTEGRITY_VIOLATION", {})
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
