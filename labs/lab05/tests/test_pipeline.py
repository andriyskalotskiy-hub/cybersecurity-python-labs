"""Перевірки парсингу, очищення, статистик і командного запуску."""

import csv
import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis
from labs.lab05.main import main
from labs.lab05.parsing import RAW_COLUMNS, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_13"


def _card(record_id, group="group-1", x="10", y="20", day="2026-10-19"):
    return f"""<article class="measurement" data-id="{record_id}">
      <time datetime="{day}">Дата: {day}</time>
      <span class="group">{group}</span><span class="x">{x}</span>
      <span class="y">{y}</span>
    </article>"""


def _page(*cards):
    return f'<main id="measurements">{"".join(cards)}</main>'


def _raw(*cards):
    return pd.DataFrame(
        parse_page(_page(*cards), "page_1.html"), columns=RAW_COLUMNS
    )


def _execute(input_dir, output_dir):
    return main(
        ["--input-dir", str(input_dir), "--output-dir", str(output_dir)]
    )


def test_parse_page_ignores_cards_outside_container():
    """Розібрати лише картки з потрібного контейнера."""
    html = _card("ignored") + _page(_card("valid", x=" 0 ", y=" 12,50 "))
    assert parse_page(html, "page_2.html") == [
        {
            "source_file": "page_2.html",
            "card_index": 1,
            "record_id": "valid",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "0",
            "y": "12,50",
        }
    ]


def test_clean_missing_and_invalid_values():
    """Зберегти дозволені пропуски та пояснити відхилення."""
    raw = _raw(
        _card("valid", x="0", y="12,50"),
        _card("missing", y="—"),
        _card("bad-price", y="помилка"),
        _card("negative", x="-1"),
        _card("bad-date", day="2026-02-30"),
        _card("infinite", y="inf"),
        _card("nan", y="NaN"),
        _card("zero", y="0"),
    )
    clean, rejected, quality = analysis.clean_records(raw)
    assert clean["record_id"].tolist() == ["valid", "missing", "zero"]
    assert clean["x"].iloc[0] == 0
    assert clean["y"].iloc[0] == 12.5
    assert pd.isna(clean["y"].iloc[1])
    assert clean["y"].iloc[2] == 0.0
    assert rejected["record_id"].tolist() == [
        "bad-price",
        "negative",
        "bad-date",
        "infinite",
        "nan",
    ]
    assert rejected["reason"].str.strip().ne("").all()
    assert rejected["y"].iloc[0] == "помилка"
    assert quality == {
        "raw_count": 8,
        "rejected_count": 5,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    }


def test_duplicate_keeps_first_valid_card():
    """Перевірити відхилення першої картки та порядок придатних."""
    raw = _raw(_card("a", y="помилка"), _card("a", y="15"), _card("a", y="40"))
    clean, rejected, quality = analysis.clean_records(raw)
    assert clean[["card_index", "y"]].to_numpy().tolist() == [[2, 15.0]]
    assert rejected["card_index"].tolist() == [1]
    assert quality["duplicate_count"] == 1


def test_analysis_matches_control_example():
    """Перевірити поріг, розкид та статус за двох відомих пар."""
    clean, _, _ = analysis.clean_records(
        _raw(
            _card("a", x="1", y="10"),
            _card("b", x="2", y=""),
            _card("c", x="3", y="30"),
        )
    )
    assert analysis.summarize_groups(clean, 30).to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20.0),
            "median_y": pytest.approx(20.0),
            "above_count": 1,
        }
    ]
    assert analysis.numpy_summary(clean) == {
        "mean_y": pytest.approx(20.0),
        "std_y": pytest.approx(10.0),
    }
    assert analysis.correlate(clean) == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_correlation_uses_complete_pairs():
    """Зберегти відповідність x і y за пропуску всередині даних."""
    clean = pd.DataFrame({"x": [1, 10, 2, 3], "y": [3, None, 2, 1]})
    assert analysis.correlate(clean) == {
        "pairs": 3,
        "r": pytest.approx(-1.0),
        "status": "ok",
    }


def test_full_run_on_variant_13(tmp_path):
    """Звірити файли, контрольні кількості й статистики варіанта 13."""
    output = tmp_path / "results"
    assert _execute(DATA_DIR, output) == 0
    assert {path.name for path in output.iterdir()} == {
        "clean.csv",
        "rejected.csv",
        "group_summary.csv",
        "summary.json",
    }
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert (summary["variant"], summary["threshold"]) == (13, 400)
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(330)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(184.66185)
    assert summary["correlation"]["overall"] == {
        "pairs": 32,
        "r": pytest.approx(0.7710338689216123),
        "status": "ok",
    }
    assert summary["correlation"]["by_group"]["group-4"] == {
        "pairs": 8,
        "r": None,
        "status": "constant_input",
    }
    with (output / "group_summary.csv").open(
        encoding="utf-8", newline=""
    ) as f:
        groups = list(csv.DictReader(f))
    assert [row["rows"] for row in groups] == ["9", "9", "8", "8"]
    assert [row["known_y"] for row in groups] == ["8", "8", "8", "8"]
    assert [row["above_count"] for row in groups] == ["3", "3", "3", "4"]
    with (output / "clean.csv").open(encoding="utf-8", newline="") as f:
        clean = list(csv.DictReader(f))
    assert (clean[0]["x"], clean[0]["observed_at"]) == ("0.0", "2026-10-19")
    assert clean[0]["source_file"] == "page_1.html"
    assert sum(row["y"] == "" for row in clean) == 2


def test_nonempty_output_is_preserved(tmp_path, capsys):
    """Відмовитися від запису, якщо каталог уже містить файл."""
    saved = tmp_path / "clean.csv"
    saved.write_text("previous", encoding="utf-8")
    assert _execute(DATA_DIR, tmp_path) != 0
    assert saved.read_text(encoding="utf-8") == "previous"
    assert list(tmp_path.iterdir()) == [saved]
    assert "непорожній" in capsys.readouterr().err


def test_all_y_missing_still_produces_results(tmp_path):
    """Записати null для статистик і заголовок порожнього CSV."""
    for i in (1, 2):
        (tmp_path / f"page_{i}.html").write_text(
            _page(_card(f"id-{i}", y="")), encoding="utf-8"
        )
    output = tmp_path / "results"
    assert _execute(tmp_path, output) == 0
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }
    with (output / "group_summary.csv").open(
        encoding="utf-8", newline=""
    ) as f:
        row = next(csv.DictReader(f))
    assert (row["mean_y"], row["median_y"], row["above_count"]) == (
        "",
        "",
        "0",
    )
    assert (output / "rejected.csv").read_text(
        encoding="utf-8"
    ).splitlines() == [",".join((*RAW_COLUMNS, "reason"))]


@pytest.mark.parametrize(
    ("page_2", "error"),
    [
        (None, "page_2.html"),
        (bytes([255]), "UTF-8"),
        (b"<main></main>", "немає контейнера або карток"),
        (_page(_card("bad", x="-2")).encode(), "немає придатних рядків"),
    ],
)
def test_invalid_input_creates_no_output(tmp_path, capsys, page_2, error):
    """Повернути помилку до запису за непридатних вхідних даних."""
    (tmp_path / "page_1.html").write_text(
        _page(_card("bad", x="-1")), encoding="utf-8"
    )
    if page_2 is not None:
        (tmp_path / "page_2.html").write_bytes(page_2)
    output = tmp_path / "results"
    assert _execute(tmp_path, output) != 0
    assert not output.exists()
    assert error in capsys.readouterr().err
