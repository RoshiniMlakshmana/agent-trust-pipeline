"""Print the row count and column names of a CSV file."""

import csv
import sys


def summarise(path: str) -> dict:
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader, [])
        rows = sum(1 for _ in reader)
    return {"columns": header, "rows": rows}


if __name__ == "__main__":
    print(summarise(sys.argv[1]))
