from django.contrib import admin

# Модель Order намеренно не регистрируется в Django Admin.
# Все операции с заказами должны проходить через ЦСУ, а не напрямую через ORM.
