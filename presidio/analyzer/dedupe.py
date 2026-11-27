"""Нормализация результата анализа: границы ячеек таблиц + объединение спанов.

1. `clamp_to_cells` — спан, пересёкший границу ячейки markdown-таблицы, **режется
   на фрагменты по ячейкам**, а не отбрасывается и не обрезается до первой ячейки.
   Усечение до первой ячейки выбрасывало остальные: `|4111|1111|1111|1111|`
   маскировало только `4111`, а 12 цифр карты уходили модели открытыми.

2. `dedupe_overlaps` — пересекающиеся спаны объединяются в ОБЪЕДИНЕНИЕ
   [min(start), max(end)]. При частичном перекрытии отбрасывание короткого спана
   оставляло его неперекрытую часть открытой (`г. Тула, стр. 770 708 3893` →
   видно `3893`). Тип итогового спана берётся у исходного спана, внёсшего больше
   символов в объединение (при равенстве — с большим score).
"""

from __future__ import annotations

from typing import Any, Iterable, List

from noise_guard import filter_noise_spans


def _clone(source: Any, start: int, end: int) -> Any:
    return type(source)(
        entity_type=source.entity_type,
        start=start,
        end=end,
        score=getattr(source, "score", 0.0),
    )


def clamp_to_cells(results: Iterable[Any], text: str) -> List[Any]:
    """Разбить спаны по границам ячеек таблицы (разделитель `|`)."""
    results = list(results)
    if not text or "|" not in text:
        return results

    clamped: List[Any] = []
    for item in results:
        position = item.start
        while position < item.end:
            cell_end = text.find("|", position)
            if cell_end == -1 or cell_end > item.end:
                cell_end = item.end
            if cell_end > position:
                if position == item.start and cell_end == item.end:
                    clamped.append(item)
                else:
                    clamped.append(_clone(item, position, cell_end))
            # переходим к следующей ячейке (через разделитель)
            position = cell_end + 1
        # позиция на `|` в начале спана: цикл выше сдвигается дальше и найдёт ячейку
    return clamped


def dedupe_overlaps(results: Iterable[Any], text: str = "") -> List[Any]:
    """Объединить пересекающиеся спаны; тип — у спана с наибольшим вкладом."""
    items = sorted(results, key=lambda r: (r.start, r.end))
    clusters: List[List[Any]] = []
    for item in items:
        if clusters and item.start < max(i.end for i in clusters[-1]):
            clusters[-1].append(item)
        else:
            clusters.append([item])

    merged: List[Any] = []
    for cluster in clusters:
        start = min(i.start for i in cluster)
        end = max(i.end for i in cluster)
        if len(cluster) == 1 and cluster[0].start == start and cluster[0].end == end:
            merged.append(cluster[0])
            continue
        # вклад = сколько символов спан принёс в объединение
        best = max(
            cluster,
            key=lambda i: (
                min(i.end, end) - max(i.start, start),
                float(getattr(i, "score", 0.0)),
            ),
        )
        merged.append(_clone(best, start, end))
    # Стоп-фильтр случайных строк (base64-обрывки, ключи, сегменты JWT):
    # PERSON/LOCATION на таких спанах — иллюзия защиты, а не польза.
    # Применяем после слияния — гейт видит финальный спан целиком.
    if text:
        merged = filter_noise_spans(merged, text)
    return merged
