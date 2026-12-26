"""Convert the official LOTLDetector development workbook to evaluator JSON."""
import json
from collections import Counter
from pathlib import Path

import pandas as pd


ROOT_PATH = Path(__file__).resolve().parents[1]
INPUT_PATH = ROOT_PATH / "data" / "linux_dev.xlsx"
OUTPUT_PATH = ROOT_PATH / "tests" / "fixtures" / "lotl_test_set.json"
LABEL_MAP: dict[int, str] = {0: "benign", 1: "malicious", 2: "malicious"}


def convert_dataset(input_path: Path, output_path: Path) -> Counter[str]:
    """Convert workbook commands and labels into the evaluator's JSON format."""
    dataframe = pd.read_excel(input_path)
    required_columns = {"Commandline", "Label"}
    missing_columns = required_columns.difference(dataframe.columns)
    if missing_columns:
        raise ValueError(f"Workbook is missing required columns: {sorted(missing_columns)}")

    records: list[dict[str, str]] = []
    counts: Counter[str] = Counter()
    for command, raw_label in zip(
        dataframe["Commandline"], dataframe["Label"], strict=True
    ):
        if pd.isna(command):
            continue
        ground_truth = LABEL_MAP[int(raw_label)]
        records.append(
            {
                "command": str(command),
                "user": "test_user",
                "ground_truth": ground_truth,
            }
        )
        counts[ground_truth] += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    return counts


def main() -> None:
    counts = convert_dataset(INPUT_PATH, OUTPUT_PATH)
    print(f"Wrote {sum(counts.values())} records to {OUTPUT_PATH}")
    print(f"Benign: {counts['benign']}")
    print(f"Malicious: {counts['malicious']}")


if __name__ == "__main__":
    main()