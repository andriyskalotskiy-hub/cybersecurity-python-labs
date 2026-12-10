"""Очищення первинних записів і обчислення статистик."""

from datetime import date

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

from labs.lab05.parsing import RAW_COLUMNS

GROUPS = ("group-1", "group-2", "group-3", "group-4")


def _parse_date(value: str) -> date | None:
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.isoformat() == value else None


def clean_records(
    raw: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Повернути чисту таблицю, відхилені записи та показники якості."""
    record_ids = raw["record_id"].str.strip()
    dates = raw["observed_at"].str.strip().map(_parse_date)
    groups = raw["group"].str.strip()
    x_text = raw["x"].str.strip().str.replace(",", ".", regex=False)
    y_text = raw["y"].str.strip().str.replace(",", ".", regex=False)
    missing_y = y_text.isin(["", "—"])
    x = pd.to_numeric(x_text, errors="coerce").astype(float)
    y = pd.to_numeric(y_text.mask(missing_y), errors="coerce").astype(float)

    reason = pd.Series("", index=raw.index, dtype="object")
    checks = (
        (record_ids.eq(""), "Порожній ідентифікатор"),
        (dates.isna(), "Некоректна дата (потрібна реальна РРРР-ММ-ДД)"),
        (~groups.isin(GROUPS), "Некоректна група"),
        (~np.isfinite(x) | x.lt(0), "Некоректна тривалість (x)"),
        ((~np.isfinite(y) | y.lt(0)) & ~missing_y, "Некоректна ціна (y)"),
    )
    for invalid, message in checks:
        reason.loc[reason.eq("") & invalid] = message

    valid = reason.eq("")
    rejected = raw.loc[~valid, list(RAW_COLUMNS)].assign(reason=reason[~valid])
    clean = raw.loc[valid, list(RAW_COLUMNS)].assign(
        record_id=record_ids[valid],
        observed_at=dates[valid].astype("datetime64[s]"),
        group=groups[valid],
        x=x[valid],
        y=y[valid],
    )
    before_duplicates = len(clean)
    clean = clean.drop_duplicates(subset="record_id", keep="first")
    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": before_duplicates - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if len(raw) != len(rejected) + quality["duplicate_count"] + len(clean):
        raise ValueError("Кількості рядків після очищення не збігаються")
    return clean, rejected, quality


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Згрупувати записи та підрахувати ціни від порога включно."""
    summary = (
        clean.assign(above=clean["y"].ge(threshold))
        .groupby("group", sort=True, as_index=False)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
    )
    summary.insert(3, "missing_y", summary["rows"] - summary["known_y"])
    return summary


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Обчислити середнє та стандартне відхилення відомих цін."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if not values.size:
        return {"mean_y": None, "std_y": None}
    if not np.isfinite(values).all():
        raise ValueError("Ціни мають бути скінченними числами")

    with np.errstate(over="ignore", invalid="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))
    if not (np.isfinite(mean) and np.isfinite(std)):
        raise ValueError("Не вдалося обчислити скінченні статистики NumPy")
    return {"mean_y": mean, "std_y": std}


def correlate(clean: pd.DataFrame) -> dict[str, int | float | str | None]:
    """Обчислити коефіцієнт Пірсона лише для повних пар."""
    pairs = clean.loc[clean["x"].notna() & clean["y"].notna(), ["x", "y"]]
    count = len(pairs)
    if count < 3:
        return {"pairs": count, "r": None, "status": "insufficient_data"}
    if pairs["x"].nunique() == 1 or pairs["y"].nunique() == 1:
        return {"pairs": count, "r": None, "status": "constant_input"}

    r = float(pearsonr(pairs["x"].to_numpy(), pairs["y"].to_numpy()).statistic)
    if not np.isfinite(r):
        raise ValueError("Не вдалося обчислити скінченний коефіцієнт Пірсона")
    return {"pairs": count, "r": r, "status": "ok"}
