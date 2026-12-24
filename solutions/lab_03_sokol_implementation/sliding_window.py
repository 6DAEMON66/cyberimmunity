"""Поиск аномалий в телеметрии методом IQR со скользящим окном."""

from collections import deque
import math

import numpy as np


def _coefficient(sample_size: int) -> float:
    """Коэффициент IQR с определённым значением для любого размера выборки."""
    if sample_size < 20:
        return 2.0
    if sample_size <= 100:
        return 1.5
    return 1.3


def _bounds(data) -> tuple[float, float]:
    values = np.asarray(list(data), dtype=float)
    values = values[np.isfinite(values)]
    if len(values) < 4:
        raise ValueError("Для расчёта границ IQR требуется не менее четырёх значений")

    q1 = float(np.percentile(values, 25))
    q3 = float(np.percentile(values, 75))
    iqr = q3 - q1
    margin = max(_coefficient(len(values)) * iqr, 1e-6)
    return q1 - margin, q3 + margin


def find_outliers(data) -> list:
    """Вернуть значения, выходящие за границы IQR."""
    values = [float(value) for value in data if math.isfinite(float(value))]
    if len(values) < 4:
        return []

    lower, upper = _bounds(values)
    return [value for value in values if value < lower or value > upper]


class SlidingWindowAnalyzer:
    """Сравнивает новое измерение с предыдущими значениями показателя.

    Выброс не добавляется в историю, чтобы единичное аномальное значение
    не смещало границы последующих проверок.
    """

    def __init__(self, window_size: int = 15, min_samples: int = 8):
        if window_size < 4:
            raise ValueError("window_size должен быть не меньше 4")
        if min_samples < 4 or min_samples > window_size:
            raise ValueError("min_samples должен быть от 4 до window_size")

        self.window_size = window_size
        self.min_samples = min_samples
        self.windows: dict[str, deque] = {}

    def check_value(self, metric_name: str, value: float) -> tuple[bool, str]:
        value = float(value)
        if not math.isfinite(value):
            return True, f"Некорректное значение параметра '{metric_name}': {value}"

        if metric_name not in self.windows:
            self.windows[metric_name] = deque(maxlen=self.window_size)

        window = self.windows[metric_name]
        history = list(window)

        if len(history) < self.min_samples:
            window.append(value)
            return False, f"Накопление окна: {len(window)}/{self.min_samples}"

        lower, upper = _bounds(history)
        if value < lower or value > upper:
            return True, (
                f"Выброс по параметру '{metric_name}': значение {value} "
                f"вышло за границы IQR [{lower:.6g}; {upper:.6g}] "
                f"(предыдущих измерений={len(history)})"
            )

        window.append(value)
        return False, "OK"
