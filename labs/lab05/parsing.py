"""Отримання первинних записів з HTML."""

from bs4 import BeautifulSoup

RAW_COLUMNS = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    """Повернути поля карток у порядку їх появи в HTML."""
    soup = BeautifulSoup(html, "html.parser")
    cards = soup.select("main#measurements article.measurement")
    if not cards:
        raise ValueError("немає контейнера або карток")

    records = []
    for index, card in enumerate(cards, start=1):
        time = card.select_one("time")
        record = {
            "source_file": source_file,
            "card_index": index,
            "record_id": card.get("data-id", "").strip(),
            "observed_at": time.get("datetime", "").strip() if time else "",
        }
        for field in ("group", "x", "y"):
            element = card.select_one(f".{field}")
            record[field] = (
                element.get_text(" ", strip=True) if element else ""
            )
        records.append(record)
    return records
