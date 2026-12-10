"""Командний інтерфейс аналізу локальних HTML-сторінок."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05 import analysis
from labs.lab05.parsing import RAW_COLUMNS, parse_page
from shared.student import VARIANT_NUMBER

THRESHOLDS = {13: 400}


def _read_records(input_dir: Path) -> pd.DataFrame:
    records = []
    for name in ("page_1.html", "page_2.html"):
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except UnicodeError as error:
            raise ValueError(f"{path}: очікується файл у UTF-8") from error
        try:
            records.extend(parse_page(html, name))
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from error
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def _write_results(
    output_dir: Path, tables: dict[str, pd.DataFrame], summary: str
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError(f"{output_dir}: каталог результатів непорожній")

    try:
        for name, table in tables.items():
            with (output_dir / name).open(
                "x", encoding="utf-8", newline=""
            ) as f:
                table.to_csv(f, index=False, date_format="%Y-%m-%d")
        with (output_dir / "summary.json").open("x", encoding="utf-8") as f:
            f.write(summary + "\n")
    except OSError as error:
        raise ValueError(f"Комплект результатів неповний: {error}") from error


def main(argv: list[str] | None = None) -> int:
    """Виконати повний аналіз і повернути код завершення."""
    parser = argparse.ArgumentParser(description="Аналіз культурних подій")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)

    threshold = THRESHOLDS.get(VARIANT_NUMBER)
    if threshold is None:
        parser.error("ця робота налаштована для варіанта 13")

    try:
        raw = _read_records(args.input_dir)
        clean, rejected, quality = analysis.clean_records(raw)
        if clean.empty:
            raise ValueError("Після очищення немає придатних рядків")

        group_summary = analysis.summarize_groups(clean, threshold)
        summary = {
            "variant": VARIANT_NUMBER,
            "threshold": threshold,
            "quality": quality,
            "numpy_summary": analysis.numpy_summary(clean),
            "correlation": {
                "overall": analysis.correlate(clean),
                "by_group": {
                    group: analysis.correlate(rows)
                    for group, rows in clean.groupby("group", sort=True)
                },
            },
        }
        summary_text = json.dumps(
            summary, ensure_ascii=False, indent=2, allow_nan=False
        )
    except (OSError, ValueError) as error:
        print(f"Помилка обробки ({args.input_dir}): {error}", file=sys.stderr)
        return 1

    tables = {
        "clean.csv": clean,
        "rejected.csv": rejected,
        "group_summary.csv": group_summary,
    }
    try:
        _write_results(args.output_dir, tables, summary_text)
    except (OSError, ValueError) as error:
        print(f"Помилка запису ({args.output_dir}): {error}", file=sys.stderr)
        return 1

    print(
        f"Збережено 4 файли в {args.output_dir}. "
        f"Карток: {quality['raw_count']}. "
        f"Чистих рядків: {quality['clean_count']}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
