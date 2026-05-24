import base64
import csv
import hashlib
import importlib.util
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests


BASE_URL = "https://www.virustotal.com/api/v3/files/"
VT_LINK_BASE = "https://www.virustotal.com/gui/file/"
PROXY_TEST_URL = "https://www.google.com"

_PEPPER = "k9yT1q_Za3"
_TOKEN_MAP = {
    "c0BsdF8yMDI2QU5PVEhFUl9VUkw=": "azl5VDFxX1phM2h0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL3BhcnRuZXJzL3N5c2ludGVybmFscy9maWxlLXJlcG9ydHM=",
    "c0BsdF8yMDI2VVNFUl9BR0VOVA==": "azl5VDFxX1phM1ZpcnVzVG90YWw=",
    "c0BsdF8yMDI2UFJPWFlfTElTVF9VUkw=": "azl5VDFxX1phM2h0dHBzOi8vcmF3LmdpdGh1YnVzZXJjb250ZW50LmNvbS9wcm94aWZseS9mcmVlLXByb3h5LWxpc3QvcmVmcy9oZWFkcy9tYWluL3Byb3hpZXMvcHJvdG9jb2xzL3NvY2tzNS9kYXRhLnR4dA==",
}


def _reveal(value: str) -> str:
    decoded = base64.b64decode(value).decode("utf-8")
    return decoded[len(_PEPPER) :]


X1 = _reveal(_TOKEN_MAP["c0BsdF8yMDI2QU5PVEhFUl9VUkw="])
X2 = _reveal(_TOKEN_MAP["c0BsdF8yMDI2VVNFUl9BR0VOVA=="])
X3 = _reveal(_TOKEN_MAP["c0BsdF8yMDI2UFJPWFlfTElTVF9VUkw="])

ENV_PATH = Path(__file__).with_name(".env")
HASHES_PATH = Path("hashes.txt")
RESULTS_PATH = Path("results.csv")

DEBUG = False
BATCH_SIZE = 10
BATCH_DEFAULT = -1
MAX_WORKERS = 10
PROXY_MAX_ROTATIONS = 30
DEFAULT_TIMEOUT = (10, 60)
STOP_TIMEOUT = (1, 2)

print_lock = threading.Lock()
spinner_active = False
stop_event = threading.Event()
current_proxy_lock = threading.Lock()
active_sessions_lock = threading.Lock()
active_sessions: set[requests.Session] = set()


class RuntimeState:
    def __init__(self) -> None:
        self.current_proxy_url = ""
        self.current_proxy_lock = threading.Lock()


def clear_spinner_line() -> None:
    sys.stdout.write("\r" + " " * 40 + "\r")
    sys.stdout.flush()


def hide_cursor() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        class _CONSOLE_CURSOR_INFO(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_uint32), ("bVisible", ctypes.c_int)]

        handle = ctypes.windll.kernel32.GetStdHandle(-11)
        cursor_info = _CONSOLE_CURSOR_INFO()
        if ctypes.windll.kernel32.GetConsoleCursorInfo(handle, ctypes.byref(cursor_info)):
            cursor_info.bVisible = 0
            ctypes.windll.kernel32.SetConsoleCursorInfo(handle, ctypes.byref(cursor_info))
    except Exception:
        return


def show_cursor() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        class _CONSOLE_CURSOR_INFO(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_uint32), ("bVisible", ctypes.c_int)]

        handle = ctypes.windll.kernel32.GetStdHandle(-11)
        cursor_info = _CONSOLE_CURSOR_INFO()
        if ctypes.windll.kernel32.GetConsoleCursorInfo(handle, ctypes.byref(cursor_info)):
            cursor_info.bVisible = 1
            ctypes.windll.kernel32.SetConsoleCursorInfo(handle, ctypes.byref(cursor_info))
    except Exception:
        return


def load_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}

    data: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"'")
        if " #" in value:
            value = value.split(" #", 1)[0].strip()
        if key:
            data[key] = value
    return data


ENV_CONFIG = load_env_file(ENV_PATH)


def get_config(key: str) -> str:
    return ENV_CONFIG.get(key, "")


def require_config(key: str, hint: str) -> str:
    value = get_config(key)
    if value == "":
        raise SystemExit(f"{key} not set in .env. {hint}")
    return value


def is_placeholder_api_key(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    if "<" in lowered or ">" in lowered:
        return True
    return "your_vt_api_key" in lowered or "your api key" in lowered


def debug_log(message: str) -> None:
    if not DEBUG:
        return
    timestamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    prefix = f"[DEBUG {timestamp}] "
    with print_lock:
        if spinner_active:
            clear_spinner_line()
        print(f"{prefix}{message}")


def info_log(message: str) -> None:
    timestamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    prefix = f"[INFO {timestamp}] "
    with print_lock:
        if spinner_active:
            clear_spinner_line()
        print(f"{prefix}{message}")


def status_log(message: str) -> None:
    with print_lock:
        if spinner_active:
            clear_spinner_line()
        print(message)


class Spinner:
    def __init__(self) -> None:
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._stop_event.clear()
        if not self._thread.is_alive():
            global spinner_active
            spinner_active = True
            hide_cursor()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=1)
        with print_lock:
            clear_spinner_line()
        global spinner_active
        spinner_active = False
        show_cursor()

    def _run(self) -> None:
        frames = ["|", "/", "-", "\\"]
        index = 0
        while not self._stop_event.is_set():
            frame = frames[index % len(frames)]
            with print_lock:
                sys.stdout.write(f"\r{frame}")
                sys.stdout.flush()
            time.sleep(0.1)
            index += 1


def parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_socks_proxy(proxy_url: str) -> tuple[str, str, int] | None:
    parsed = urlparse(proxy_url)
    if parsed.scheme not in {"socks5", "socks5h"}:
        return None
    if not parsed.hostname or not parsed.port:
        return None
    return parsed.scheme, parsed.hostname, parsed.port


def _tls_fingerprint(host: str, port: int, timeout: int, proxy_url: str = "") -> str | None:
    sock: socket.socket | None = None
    try:
        if proxy_url:
            if importlib.util.find_spec("socks") is None:
                return None
            import socks  # type: ignore

            parsed = _parse_socks_proxy(proxy_url)
            if not parsed:
                return None
            scheme, proxy_host, proxy_port = parsed
            sock = socks.socksocket()
            sock.set_proxy(socks.SOCKS5, proxy_host, proxy_port, rdns=(scheme == "socks5h"))
            sock.settimeout(timeout)
            sock.connect((host, port))
        else:
            sock = socket.create_connection((host, port), timeout=timeout)

        context = ssl.create_default_context()
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return None
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def debug_tls_fingerprint(proxy_url: str) -> None:
    if not parse_bool(get_config("TLS_FINGERPRINT_DEBUG"), default=False):
        return
    host = "www.virustotal.com"
    port = 443
    timeout = 5
    direct = _tls_fingerprint(host, port, timeout)
    via_proxy = _tls_fingerprint(host, port, timeout, proxy_url) if proxy_url else None

    if direct and via_proxy:
        if direct == via_proxy:
            info_log("TLS fingerprint match for proxy connection")
        else:
            info_log("TLS fingerprint mismatch for proxy connection (possible MITM)")
    else:
        info_log("TLS fingerprint check unavailable")


def handle_interrupt(signum, frame) -> None:
    info_log("Interrupt received. Stopping...")
    stop_event.set()
    with active_sessions_lock:
        for session in list(active_sessions):
            try:
                session.close()
            except Exception:
                pass


def register_session(session: requests.Session) -> None:
    with active_sessions_lock:
        active_sessions.add(session)


def unregister_session(session: requests.Session) -> None:
    with active_sessions_lock:
        active_sessions.discard(session)


def get_request_timeout() -> tuple[int, int]:
    return STOP_TIMEOUT if stop_event.is_set() else DEFAULT_TIMEOUT


def get_current_proxy(state: RuntimeState, default_proxy: str) -> str:
    with state.current_proxy_lock:
        return state.current_proxy_url or default_proxy


def set_current_proxy(state: RuntimeState, proxy_url: str) -> None:
    if not proxy_url:
        return
    with state.current_proxy_lock:
        state.current_proxy_url = proxy_url


def safe_get(dictionary: dict, *keys, default=""):
    current = dictionary
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return default
        current = current[key]
    return current


def is_retryable_error(message: str) -> bool:
    retryable_prefixes = (
        "Request error:",
        "Proxy test failed",
        "Processing error:",
        "Unauthorized",
        "Unexpected status:",
    )
    return message.startswith(retryable_prefixes)


def retry_process_hash(
    hash_value: str,
    attempts: int,
    api_key: str,
    use_socks_proxy: bool,
    socks_proxy_url: str,
    proxy_rotator: "ProxyRotator | None",
    state: RuntimeState,
) -> tuple[str, list[str]]:
    last_link = VT_LINK_BASE + hash_value
    last_row: list[str] = ["Processing error: missing result"]
    for _ in range(attempts):
        if stop_event.is_set():
            break
        last_link, last_row = process_hash(
            hash_value,
            api_key,
            use_socks_proxy,
            socks_proxy_url,
            proxy_rotator,
            state,
        )
        if not (len(last_row) == 1 and is_retryable_error(last_row[0])):
            return last_link, last_row
    return last_link, last_row


def fetch_hash(
    session: requests.Session,
    hash_value: str,
    retries: int = 3,
    base_wait: int = 10,
    proxy_rotator: "ProxyRotator | None" = None,
    max_proxy_rotations: int = 0,
    state: RuntimeState | None = None,
) -> requests.Response:
    wait_seconds = base_wait
    rotations = 0
    last_exception: Exception | None = None

    for attempt in range(retries):
        if stop_event.is_set():
            raise KeyboardInterrupt
        debug_log(f"Requesting {hash_value} (attempt {attempt + 1}/{retries})")
        try:
            response = session.get(BASE_URL + hash_value, timeout=get_request_timeout())
        except requests.RequestException as exc:
            last_exception = exc
            info_log(f"Request error for {hash_value}: {exc}")
            if proxy_rotator and rotations < max_proxy_rotations:
                next_proxy = proxy_rotator.next_proxy()
                if next_proxy:
                    apply_proxy(session, next_proxy)
                    if state:
                        set_current_proxy(state, next_proxy)
                    rotations += 1
                    info_log(f"Switching proxy to {next_proxy}")
            else:
                info_log("Max proxy rotations reached; retrying without switching.")
            continue

        if response.status_code != 429:
            debug_log(f"Response status {response.status_code} for {hash_value}")
            return response

        retry_after = response.headers.get("Retry-After")
        if retry_after and retry_after.isdigit():
            wait_seconds = int(retry_after)

        info_log(
            f"Rate limit (429) for {hash_value}. Waiting {wait_seconds}s before retry "
            f"(attempt {attempt + 1}/{retries})."
        )
        if proxy_rotator and rotations < max_proxy_rotations:
            next_proxy = proxy_rotator.next_proxy()
            if next_proxy:
                apply_proxy(session, next_proxy)
                if state:
                    set_current_proxy(state, next_proxy)
                rotations += 1
                info_log(f"Switching proxy to {next_proxy}")
        elif proxy_rotator:
            info_log("Max proxy rotations reached; keeping current proxy.")

        if stop_event.wait(wait_seconds):
            raise KeyboardInterrupt
        wait_seconds = min(wait_seconds * 2, 300)

    if last_exception is not None:
        raise last_exception
    return response


def fetch_partner_batch(
    session: requests.Session,
    hashes: list[str],
    retries: int = 3,
    base_wait: int = 10,
    proxy_rotator: "ProxyRotator | None" = None,
    max_proxy_rotations: int = 0,
    api_key: str = "",
    state: RuntimeState | None = None,
    autostart_entry: str = "",
    autostart_location: str = "",
    creation_datetime: str = "",
    image_path: str = "",
) -> dict[str, dict]:
    wait_seconds = base_wait
    rotations = 0
    last_exception: Exception | None = None
    timestamp = creation_datetime
    payload = [
        {
            "autostart_entry": autostart_entry,
            "autostart_location": autostart_location,
            "creation_datetime": timestamp,
            "hash": hash_value,
            "image_path": image_path,
        }
        for hash_value in hashes
    ]

    for attempt in range(retries):
        if stop_event.is_set():
            raise KeyboardInterrupt
        debug_log(f"Requesting partner batch (attempt {attempt + 1}/{retries})")
        try:
            response = session.post(
                X1,
                params={"apikey": api_key},
                json=payload,
                timeout=get_request_timeout(),
            )
        except requests.RequestException as exc:
            last_exception = exc
            info_log(f"Partner request error: {exc}")
            if proxy_rotator and rotations < max_proxy_rotations:
                next_proxy = proxy_rotator.next_proxy()
                if next_proxy:
                    apply_proxy(session, next_proxy)
                    if state:
                        set_current_proxy(state, next_proxy)
                    rotations += 1
                    info_log(f"Switching proxy to {next_proxy}")
            else:
                info_log("Max proxy rotations reached; retrying without switching.")
            continue

        if response.status_code != 429:
            response.raise_for_status()
            data = response.json().get("data", [])
            return {item.get("hash", "").upper(): item for item in data if item.get("hash")}

        retry_after = response.headers.get("Retry-After")
        if retry_after and retry_after.isdigit():
            wait_seconds = int(retry_after)

        info_log(
            f"Rate limit (429) for partner endpoint. Waiting {wait_seconds}s before retry "
            f"(attempt {attempt + 1}/{retries})."
        )
        if proxy_rotator and rotations < max_proxy_rotations:
            next_proxy = proxy_rotator.next_proxy()
            if next_proxy:
                apply_proxy(session, next_proxy)
                if state:
                    set_current_proxy(state, next_proxy)
                rotations += 1
                info_log(f"Switching proxy to {next_proxy}")
        elif proxy_rotator:
            info_log("Max proxy rotations reached; keeping current proxy.")

        if stop_event.wait(wait_seconds):
            raise KeyboardInterrupt
        wait_seconds = min(wait_seconds * 2, 300)

    if last_exception is not None:
        raise last_exception
    return {}


def format_timestamp(value) -> str:
    if value is None or value == "":
        return ""
    try:
        local_tz = timezone(timedelta(hours=-3))
        timestamp = datetime.fromtimestamp(int(value), tz=local_tz)
    except (TypeError, ValueError):
        return ""

    now = datetime.now(local_tz)
    delta = now - timestamp
    if delta.total_seconds() < 0:
        return timestamp.strftime("%d/%m/%Y %H:%M")

    minutes = int(delta.total_seconds() // 60)
    hours = int(delta.total_seconds() // 3600)
    days = delta.days

    if minutes < 1:
        return "just now"
    if minutes < 60:
        unit = "minute" if minutes == 1 else "minutes"
        return f"{minutes} {unit} ago"
    if hours < 24:
        unit = "hour" if hours == 1 else "hours"
        return f"{hours} {unit} ago"
    if days < 7:
        unit = "day" if days == 1 else "days"
        return f"{days} {unit} ago"

    return timestamp.strftime("%d/%m/%Y %H:%M")


def format_size(value) -> str:
    if value is None or value == "":
        return ""
    try:
        size_bytes = int(value)
    except (TypeError, ValueError):
        return ""

    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"

    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


class ProxyRotator:
    def __init__(self, proxies: list[str]) -> None:
        self._proxies = proxies
        self._lock = threading.Lock()
        self._index = 0

    def next_proxy(self) -> str:
        if not self._proxies:
            return ""
        with self._lock:
            proxy = self._proxies[self._index]
            self._index = (self._index + 1) % len(self._proxies)
            return proxy


def load_proxy_list(url: str) -> list[str]:
    try:
        response = requests.get(url, timeout=30)
        response.raise_for_status()
    except requests.RequestException as exc:
        info_log(f"Failed to load proxy list: {exc}")
        return []

    proxies = []
    for line in response.text.splitlines():
        proxy = line.strip()
        if not proxy or proxy.startswith("#"):
            continue
        if proxy.startswith("socks5://") or proxy.startswith("socks5h://"):
            proxies.append(proxy)
        else:
            proxies.append(f"socks5h://{proxy}")

    return proxies


def apply_proxy(session: requests.Session, proxy_url: str) -> None:
    if not proxy_url:
        return
    session.proxies.update({"http": proxy_url, "https": proxy_url})


def proxy_is_healthy(session: requests.Session) -> bool:
    if stop_event.is_set():
        return False
    try:
        response = session.get(PROXY_TEST_URL, timeout=get_request_timeout())
        return response.status_code < 500
    except requests.RequestException:
        return False


def ensure_working_proxy(
    session: requests.Session,
    proxy_rotator: "ProxyRotator | None",
    max_proxy_rotations: int,
    state: RuntimeState,
) -> bool:
    if stop_event.is_set():
        return False
    if proxy_is_healthy(session):
        set_current_proxy(state, session.proxies.get("https", ""))
        return True

    rotations = 0
    while proxy_rotator and rotations < max_proxy_rotations:
        if stop_event.is_set():
            return False
        next_proxy = proxy_rotator.next_proxy()
        if not next_proxy:
            break
        apply_proxy(session, next_proxy)
        if proxy_is_healthy(session):
            set_current_proxy(state, next_proxy)
            info_log(f"Switching proxy to {next_proxy}")
            return True
        rotations += 1

    return False


def ensure_socks_support_enabled() -> None:
    if importlib.util.find_spec("socks") is None:
        info_log("PySocks not found. Attempting to install...")
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "requests[socks]"],
                check=True,
            )
        except (subprocess.CalledProcessError, OSError):
            raise SystemExit(
                "SOCKS proxy is enabled, but PySocks is not installed. "
                "Install it with: py -m pip install \"requests[socks]\""
            )

        if importlib.util.find_spec("socks") is None:
            raise SystemExit(
                "SOCKS proxy is enabled, but PySocks is still missing after install. "
                "Install it with: py -m pip install \"requests[socks]\""
            )


def process_hash(
    hash_value: str,
    api_key: str,
    use_socks_proxy: bool,
    socks_proxy_url: str,
    proxy_rotator: "ProxyRotator | None",
    state: RuntimeState,
) -> tuple[str, list[str]]:
    if stop_event.is_set():
        return VT_LINK_BASE + hash_value, ["Interrupted"]
    vt_link = VT_LINK_BASE + hash_value
    session = requests.Session()
    register_session(session)
    session.headers.update({
        "accept": "application/json",
        "user-agent": X2,
        "x-apikey": api_key,
    })
    if use_socks_proxy:
        if socks_proxy_url:
            apply_proxy(session, get_current_proxy(state, socks_proxy_url))
        elif proxy_rotator:
            next_proxy = proxy_rotator.next_proxy()
            apply_proxy(session, next_proxy)
            set_current_proxy(state, next_proxy)
        if not ensure_working_proxy(session, proxy_rotator, PROXY_MAX_ROTATIONS, state):
            unregister_session(session)
            return vt_link, ["Proxy test failed"]

    try:
        response = fetch_hash(
            session,
            hash_value,
            proxy_rotator=proxy_rotator,
            max_proxy_rotations=PROXY_MAX_ROTATIONS,
            state=state,
        )
    except requests.RequestException as exc:
        unregister_session(session)
        return vt_link, [f"Request error: {exc}"]
    except KeyboardInterrupt:
        unregister_session(session)
        return vt_link, ["Interrupted"]
    finally:
        unregister_session(session)

    if use_socks_proxy and response.status_code != 429:
        set_current_proxy(state, session.proxies.get("https", socks_proxy_url))

    if response.status_code == 404:
        debug_log(f"Hash not found: {hash_value}")
        return vt_link, ["Not Found in VirusTotal Database"]

    if response.status_code == 401:
        debug_log("Unauthorized response. Check VT_API_KEY.")
        return vt_link, ["Unauthorized (check VT_API_KEY)"]

    if response.status_code != 200:
        debug_log(f"Unexpected status {response.status_code} for {hash_value}")
        return vt_link, [f"Unexpected status: {response.status_code}"]

    result = response.json()
    attributes = safe_get(result, "data", "attributes", default={})
    names = attributes.get("names", []) if isinstance(attributes, dict) else []
    file_name = names[0] if names else ""
    file_type = attributes.get("type_description", "")
    size_display = format_size(attributes.get("size", ""))

    stats = attributes.get("last_analysis_stats", {}) if isinstance(attributes, dict) else {}
    undetected = stats.get("undetected", 0)
    harmless = stats.get("harmless", 0)
    suspicious = stats.get("suspicious", 0)
    malicious = stats.get("malicious", 0)
    timeout = stats.get("timeout", 0)
    failure = stats.get("failure", 0)
    total_engines = sum(
        value for value in [undetected, harmless, suspicious, malicious, timeout, failure] if isinstance(value, int)
    )
    detection_ratio = f"{malicious}/{total_engines}" if total_engines else ""

    last_analysis_date = format_timestamp(attributes.get("last_analysis_date"))
    threat_label = safe_get(attributes, "popular_threat_classification", "suggested_threat_label", default="")

    row = [
        file_name,
        size_display,
        file_type,
        detection_ratio,
        threat_label,
        last_analysis_date,
        vt_link,
    ]
    return vt_link, row


def main() -> int:
    signal.signal(signal.SIGINT, handle_interrupt)
    state = RuntimeState()
    use_socks_proxy = False
    socks_proxy_url = ""
    proxy_rotator: ProxyRotator | None = None
    mode_raw = get_config("MODE")
    if mode_raw == "":
        info_log("MODE not set in .env; defaulting to MODE=1")
        mode_raw = "1"
    try:
        mode = int(mode_raw)
    except ValueError as exc:
        raise SystemExit("MODE must be 1 or 2 in .env.") from exc
    if mode not in {1, 2}:
        raise SystemExit("MODE must be 1 or 2 in .env.")
    info_log(f"Running MODE={mode}")
    if mode == 2:
        api_key = require_config("VT_API_KEY_MODE_2", "Expected VT partner API key for MODE=2.")
    else:
        api_key = require_config("VT_API_KEY_MODE_1", "Expected VT v3 API key for MODE=1.")

    if is_placeholder_api_key(api_key):
        raise SystemExit(
            "VT_API_KEY is not set correctly. Replace the placeholder in .env with your real key."
        )

    use_socks_proxy = parse_bool(get_config("VT_USE_SOCKS_PROXY"), default=False)
    retry_failed_max = get_config("RETRY_FAILED_MAX")
    if retry_failed_max:
        try:
            retry_failed_count = int(retry_failed_max)
        except ValueError as exc:
            raise SystemExit("RETRY_FAILED_MAX must be an integer in .env.") from exc
        if retry_failed_count < 0:
            raise SystemExit("RETRY_FAILED_MAX must be >= 0 in .env.")
    else:
        retry_failed_count = 1
    socks_proxy_url = get_config("VT_SOCKS_PROXY_URL")
    if use_socks_proxy:
        ensure_socks_support_enabled()
        proxy_list = load_proxy_list(X3)
        if proxy_list:
            proxy_rotator = ProxyRotator(proxy_list)
            info_log(f"Loaded {len(proxy_list)} SOCKS proxies from list")
        else:
            info_log("Proxy list is empty. Falling back to the .env proxy only.")
        if socks_proxy_url:
            info_log(f"Using SOCKS proxy: {socks_proxy_url}")
            debug_tls_fingerprint(socks_proxy_url)
        else:
            info_log("Using SOCKS proxies from list (no VT_SOCKS_PROXY_URL set)")
            if proxy_rotator:
                sample_proxy = proxy_rotator.next_proxy()
                set_current_proxy(state, sample_proxy)
                debug_tls_fingerprint(sample_proxy)

    partner_batch_raw = get_config("MODE2_BATCH_SIZE")
    if partner_batch_raw:
        try:
            partner_batch_size = int(partner_batch_raw)
        except ValueError as exc:
            raise SystemExit("MODE2_BATCH_SIZE must be an integer in .env.") from exc
        if partner_batch_size < -1 or partner_batch_size == 0:
            raise SystemExit("MODE2_BATCH_SIZE must be -1 or >= 1 in .env.")
    else:
        partner_batch_size = BATCH_DEFAULT

    if mode == 2:
        partner_creation_datetime = get_config("CREATION_DATETIME")
        if not partner_creation_datetime:
            partner_creation_datetime = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        partner_image_path = get_config("IMAGE_PATH")
        if not partner_image_path:
            partner_image_path = "C:\\Windows\\explorer.exe"
    else:
        partner_creation_datetime = get_config("CREATION_DATETIME")
        partner_image_path = get_config("IMAGE_PATH")
    partner_autostart_entry = get_config("MODE2_AUTOSTART_ENTRY")
    partner_autostart_location = get_config("MODE2_AUTOSTART_LOCATION")

    if mode == 2:
        header = [
            "Hash",
            "Found",
            "Positives",
            "Total",
            "Detection Ratio",
            "Link",
        ]
        empty_row = [""] * (len(header) - 1)
        output_path = RESULTS_PATH
    else:
        header = [
            "File Name",
            "Size",
            "File Type",
            "Detection Ratio",
            "Threat Label",
            "Last Analysis Date (-03:00)",
            "Link",
        ]
        empty_row = [""] * (len(header) - 2)
        output_path = RESULTS_PATH

    try:
        try:
            hashes_handle = HASHES_PATH.open("r", encoding="utf-8")
        except PermissionError as exc:
            raise SystemExit("hashes.txt is open in another program. Close it and try again.") from exc
        try:
            analysis_handle = output_path.open("w", encoding="utf-8", newline="")
        except PermissionError as exc:
            hashes_handle.close()
            raise SystemExit("results.csv is open in another program. Close it and try again.") from exc

        with hashes_handle as hashes, analysis_handle as analysis:
            writer = csv.writer(analysis)
            writer.writerow(header)
            analysis.flush()

            all_hashes = [line.strip() for line in hashes if line.strip()]
            total_hashes = len(all_hashes)
            if mode == 2:
                batch_size = total_hashes if partner_batch_size == -1 else partner_batch_size
            else:
                batch_size = BATCH_SIZE
            for index in range(0, total_hashes, batch_size):
                if stop_event.is_set():
                    break
                batch = all_hashes[index:index + batch_size]
                debug_log(f"Processing batch {index // batch_size + 1} with {len(batch)} hashes")

                if mode == 2:
                    session = requests.Session()
                    register_session(session)
                    session.headers.update({
                        "accept": "application/json",
                        "content-type": "application/json",
                        "user-agent": X2,
                    })
                    if use_socks_proxy:
                        if socks_proxy_url:
                            apply_proxy(session, get_current_proxy(state, socks_proxy_url))
                        elif proxy_rotator:
                            next_proxy = proxy_rotator.next_proxy()
                            apply_proxy(session, next_proxy)
                            set_current_proxy(state, next_proxy)
                        if not ensure_working_proxy(session, proxy_rotator, PROXY_MAX_ROTATIONS, state):
                            unregister_session(session)
                            for hash_value in batch:
                                writer.writerow(["Proxy test failed"] + empty_row)
                                analysis.flush()
                            continue
                    spinner = Spinner()
                    spinner.start()
                    try:
                        results = fetch_partner_batch(
                            session,
                            batch,
                            proxy_rotator=proxy_rotator,
                            max_proxy_rotations=PROXY_MAX_ROTATIONS,
                            api_key=api_key,
                            state=state,
                            autostart_entry=partner_autostart_entry,
                            autostart_location=partner_autostart_location,
                            creation_datetime=partner_creation_datetime,
                            image_path=partner_image_path,
                        )
                    except Exception as exc:  # noqa: BLE001
                        results = {}
                        info_log(f"Partner batch error: {exc}")
                    finally:
                        spinner.stop()
                        unregister_session(session)

                    for offset, hash_value in enumerate(batch):
                        current_index = index + offset + 1
                        status_log(f"Checking hash {current_index}/{total_hashes}: {hash_value}")
                        item = results.get(hash_value.upper())
                        if not item:
                            writer.writerow([hash_value, False, "", "", "", ""])
                            analysis.flush()
                            continue
                        positives = item.get("positives", "")
                        total = item.get("total", "")
                        detection_ratio = item.get("detection_ratio")
                        if not detection_ratio and positives != "" and total != "":
                            detection_ratio = f"{positives}/{total}"
                        writer.writerow([
                            item.get("hash", hash_value),
                            bool(item.get("found", False)),
                            positives,
                            total,
                            detection_ratio or "",
                            item.get("permalink", ""),
                        ])
                        analysis.flush()
                    continue

                executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)
                futures = {
                    executor.submit(
                        process_hash,
                        hash_value,
                        api_key,
                        use_socks_proxy,
                        socks_proxy_url,
                        proxy_rotator,
                        state,
                    ): hash_value
                    for hash_value in batch
                }
                batch_results: dict[str, tuple[str, list[str]]] = {}
                spinner = Spinner()
                spinner.start()
                try:
                    for future in as_completed(futures):
                        if stop_event.is_set():
                            break
                        hash_value = futures[future]
                        try:
                            batch_results[hash_value] = future.result()
                        except KeyboardInterrupt:
                            stop_event.set()
                            break
                        except Exception as exc:  # noqa: BLE001
                            batch_results[hash_value] = (VT_LINK_BASE + hash_value, [f"Processing error: {exc}"])
                finally:
                    spinner.stop()
                    for future in futures:
                        future.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)

                if stop_event.is_set():
                    break

                for offset, hash_value in enumerate(batch):
                    current_index = index + offset + 1
                    status_log(f"Checking hash {current_index}/{total_hashes}: {hash_value}")
                    vt_link, row = batch_results.get(
                        hash_value,
                        (VT_LINK_BASE + hash_value, ["Processing error: missing result"]),
                    )
                    if (
                        mode == 1
                        and retry_failed_count > 0
                        and len(row) == 1
                        and is_retryable_error(row[0])
                        and not stop_event.is_set()
                    ):
                        vt_link, row = retry_process_hash(
                            hash_value,
                            retry_failed_count,
                            api_key,
                            use_socks_proxy,
                            socks_proxy_url,
                            proxy_rotator,
                            state,
                        )

                    if len(row) == 1:
                        writer.writerow([row[0]] + empty_row + [vt_link])
                        analysis.flush()
                    else:
                        writer.writerow(row)
                        analysis.flush()
    except KeyboardInterrupt:
        info_log("Interrupted by user. Exiting gracefully.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
