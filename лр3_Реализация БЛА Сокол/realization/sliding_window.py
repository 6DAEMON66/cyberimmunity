from collections import deque
import numpy as np


def find_outliers(data) -> list:
    """Поиск выбросов методом межквартильного размаха (IQR)."""
    if len(data) < 4:
        return []

    q1 = np.percentile(data, 25)
    q3 = np.percentile(data, 75)
    iqr = q3 - q1

    # Исправлена ошибка диапазона 20..100 из исходного шаблона
    if len(data) < 20:
        k = 2.0
    elif len(data) <= 100:
        k = 1.5
    else:
        k = 1.3

    # Защита от нулевого IQR при константном сигнале (например, стоянка перед взлётом)
    margin = max(k * iqr, 1e-6)
    lower = q1 - margin
    upper = q3 + margin
    return [x for x in data if x < lower or x > upper]


class SlidingWindowAnalyzer:
    """Анализатор временного ряда телеметрии на основе скользящего окна."""

    def __init__(self, window_size: int = 15):
        self.window_size = window_size
        self.windows: dict[str, deque] = {}

    def check_value(self, metric_name: str, value: float) -> tuple[bool, str]:
        if metric_name not in self.windows:
            self.windows[metric_name] = deque(maxlen=self.window_size)

        window = self.windows[metric_name]
        window.append(float(value))

        if len(window) < 5:
            return False, "Накопление окна"

        outliers = find_outliers(list(window))
        # Проверяем, является ли текущее (последнее) значение выбросом
        if outliers and float(value) in outliers:
            return True, f"Выброс по параметру '{metric_name}': значение {value} вышло за границы IQR (окно={len(window)})"

        return False, "OK"
