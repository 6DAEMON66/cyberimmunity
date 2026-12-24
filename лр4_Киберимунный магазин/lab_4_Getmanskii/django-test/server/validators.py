"""Валидатор проверяет структуру входных данных, а не анализирует SQL."""
from rest_framework import serializers


class OrderSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100, trim_whitespace=True)
    phone = serializers.RegexField(
        regex=r"^\+?\d{10,15}$",
        error_messages={"invalid": "Телефон должен содержать от 10 до 15 цифр, допускается + в начале."},
    )
    address = serializers.CharField(max_length=200, trim_whitespace=True)
    items = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        min_length=1,
        max_length=50,
    )
