# mlpreflight: scan ML models, notebooks and datasets before you load or push

Offline safety checks for machine learning projects. Pure Python 3.9+, no dependencies, no telemetry. Files are never loaded or executed.

- **Malicious model files**: PyTorch (`.pt`, `.pth`, `.ckpt`), pickle, joblib and scikit-learn dumps (also compressed), NumPy (`.npy`, `.npz`).
- **Secrets** in code, configs and notebooks, including Hugging Face tokens and `.env` files.
- **Risky loading code**: `torch.load` without `weights_only=True`, `allow_pickle=True`, `pickle.load`.
- **Notebook cleaning**: removes outputs so data samples and tokens don't reach GitHub.
- **Train/test leakage** in CSV files, including a different label for identical features.

## Install

    pip install git+https://github.com/Fayzimurod/mlpreflight.git

## Use

    mlpreflight scan .                 # whole project
    mlpreflight scan model.pt data/    # several paths
    mlpreflight clean notebook.ipynb   # strip outputs (edits the file)
    mlpreflight leak train.csv test.csv --ignore id --target label

Exit codes: 0 clean, 1 findings, 2 error. Add `--json` for machine-readable output.
