"""Розрахунок покриття кінцевих точок: тестовані / усі з OpenAPI-специфікації.

Використання:
    python tools/endpoint_coverage.py openapi_specs/openapi3.yml endpoint_coverage.json [мінімум_%]
"""
import json
import sys

import yaml

METHODS = {"get", "post", "put", "delete", "patch"}


def main(spec_path, coverage_path):
    spec = yaml.safe_load(open(spec_path, encoding="utf-8"))
    declared = {(m.upper(), p) for p, ops in spec["paths"].items() for m in ops if m in METHODS}
    covered = {tuple(x) for x in json.load(open(coverage_path, encoding="utf-8"))["covered"]}
    hit = declared & covered
    pct = 100 * len(hit) / len(declared)
    print(f"Покриття кінцевих точок: {len(hit)}/{len(declared)} = {pct:.1f} %")
    for method, path in sorted(declared - covered):
        print(f"  не покрито: {method} {path}")
    threshold = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
    return 0 if pct >= threshold else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
