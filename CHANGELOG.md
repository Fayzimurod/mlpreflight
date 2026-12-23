# Changelog

## 1.0.0
- Refactored into a clean `src/mlpreflight` package with CLI and `python -m mlpreflight`.
- Added ZIP archive member size limits (`MAX_MEMBER_UNPACKED`) and notebook validation.
- Fixed GitHub Actions YAML indentation and added package installation smoke tests.
- Output no longer crashes on Windows consoles with unusual file names.
- Fixed false UNVERIFIED on legacy PyTorch files starting with `0x80`.
