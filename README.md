# VTHashBulk

Bulk hash lookups for the VirusTotal API v3.

## Requirements
- Python 3.10+.
- A VirusTotal API key.

## Configuration
1) Fill in `.env`:
   - `VT_API_KEY_MODE_1=<your_VT_api_key>`
   - (Optional) `VT_USE_SOCKS_PROXY=true`
   - (Optional) `VT_SOCKS_PROXY_URL=socks5h://<socks-host>:<socks-port>`

2) Add your hashes to `hashes.txt` (one per line).

3) Install dependencies:
```
py -m pip install -r requirements.txt
```

## Usage
```
py vthashbulk.py
```

Results are saved to `results.csv`.

## CSV output
Columns:
- File Name
- Size
- File Type
- Detection Ratio
- Threat Label
- Last Analysis Date (-03:00)
- Link

## Notes
- VirusTotal enforces rate limits. The script handles 429 responses and waits the retry interval.
- If `VT_USE_SOCKS_PROXY=true`, the script tests the proxy before consuming the API.
- Proxy support is intended for legitimate network constraints (corporate routing, privacy).
- Do not use proxies to bypass VirusTotal quotas or restrictions; always comply with the VirusTotal Terms of Service.

## Troubleshooting
- "PySocks not found": install `requests[socks]` with the command above.
- Empty output: ensure `hashes.txt` has valid hashes (SHA256/MD5/SHA1).
