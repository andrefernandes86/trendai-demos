# Northbridge payments service (deliberately vulnerable sample)

Holodeck's Code Security demo scans this directory with TMAS. It is never run.

- `requirements.txt` and `package-lock.json` pin old library versions with
  published CVEs (Flask, Jinja2, PyYAML, requests, urllib3, lodash, minimist).
- `config/settings.py` holds leaked credentials. They are random values
  generated when the image is built, not real secrets, and never committed.
