"""Jupyter notebook cleaning."""
import json


def clean_notebook(path):
    """Removes outputs and execution counts, where data samples and tokens often hide."""
    with open(path, encoding="utf-8") as f:
        nb = json.load(f)
    cells = nb.get("cells")
    if not isinstance(cells, list):
        raise ValueError(f"invalid notebook format: {path}")
    for cell in cells:
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            cell["outputs"], cell["execution_count"] = [], None
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(nb, f, ensure_ascii=False, indent=1)
        f.write("\n")
