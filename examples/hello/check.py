"""The verifier of the example claim: in data.csv, y = 2x on every row."""
import csv

rows = list(csv.DictReader(open("data.csv", encoding="utf-8")))
assert rows and all(int(r["y"]) == 2 * int(r["x"]) for r in rows)
print(f"{len(rows)} rows, y = 2x on all of them: PASS")
