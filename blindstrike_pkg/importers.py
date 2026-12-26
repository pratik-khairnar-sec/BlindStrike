"""
blindstrike_pkg.importers — Input Parsers & Parameter Expansion (Features #7-#12)
Pure Python 3.8+ stdlib; zero required external dependencies.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_STATIC_EXTS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".map",
)


# --------------------------------------------------------------------------- #
# #7. Raw HTTP Request File Parser (-r request.txt, Burp / ZAP compatible)
# --------------------------------------------------------------------------- #
def parse_raw_http_request(raw_text: str, scheme: str = "https") -> Dict[str, Any]:
    """Parse a raw HTTP/1.1 request captured from Burp Suite or OWASP ZAP."""
    normalized = raw_text.replace("\r\n", "\n")
    head, sep, body = normalized.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip() != ""]
    if not lines:
        raise ValueError("Raw HTTP request file is empty.")
    req_parts = lines[0].strip().split()
    if len(req_parts) < 2:
        raise ValueError(f"Invalid HTTP request line: {lines[0]!r}")
    method = req_parts[0].upper()
    target_path = req_parts[1]
    headers: Dict[str, str] = {}
    host = ""
    cookie: Optional[str] = None
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, _, v = ln.partition(":")
        key, val = k.strip(), v.strip()
        kl = key.lower()
        if kl == "host":
            host = val
        elif kl == "cookie":
            cookie = val
        elif kl in ("content-length", "connection", "accept-encoding"):
            continue
        else:
            headers[key] = val
    if target_path.startswith(("http://", "https://")):
        url = target_path
    else:
        if not host:
            raise ValueError("Missing Host header in raw HTTP request.")
        if not target_path.startswith("/"):
            target_path = "/" + target_path
        url = f"{scheme}://{host}{target_path}"
    data = body if sep and body != "" else None
    return {"method": method, "url": url, "headers": headers, "cookie": cookie, "data": data}


def load_raw_http_request_file(path: str, scheme: str = "https") -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return parse_raw_http_request(fh.read(), scheme=scheme)


# --------------------------------------------------------------------------- #
# #8. HAR File Importer (--from-har capture.har)
# --------------------------------------------------------------------------- #
def import_har_targets(path: str, include_without_params: bool = False, max_targets: int = 500) -> List[Dict[str, Any]]:
    """Extract deduplicated API/web targets from a browser or proxy HAR archive."""
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        har = json.load(fh)
    entries = (har.get("log") or {}).get("entries") or []
    seen: Set[Tuple[str, str]] = set()
    targets: List[Dict[str, Any]] = []
    for entry in entries:
        req = entry.get("request") or {}
        url = str(req.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue
        parsed = urllib.parse.urlsplit(url)
        if parsed.path.lower().endswith(_STATIC_EXTS):
            continue
        post_data = ((req.get("postData") or {}).get("text")) or None
        has_params = bool(parsed.query or post_data)
        if not include_without_params and not has_params:
            continue
        key = (method, f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{sorted(urllib.parse.parse_qsl(parsed.query))}")
        if key in seen:
            continue
        seen.add(key)
        targets.append({"method": method, "url": url, "data": post_data})
        if len(targets) >= max_targets:
            break
    return targets


# --------------------------------------------------------------------------- #
# #9. OpenAPI / Swagger 3.x & 2.0 Importer (--from-openapi spec.json)
# --------------------------------------------------------------------------- #
def _load_spec_data(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return json.loads(text)
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else {}
    except ImportError as exc:
        raise ValueError(
            "YAML OpenAPI specs require PyYAML; export the spec as JSON or install pyyaml."
        ) from exc


def import_openapi_targets(path: str, base_url_override: str = "", fuzz_marker: str = "FUZZ") -> List[Dict[str, Any]]:
    """Build parameterized target definitions from an OpenAPI 3.x or Swagger 2.0 spec."""
    spec = _load_spec_data(path)
    base_url = base_url_override.rstrip("/")
    if not base_url:
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict):
            base_url = str(servers[0].get("url") or "").rstrip("/")
        elif spec.get("host"):
            scheme = (spec.get("schemes") or ["https"])[0]
            base_path = str(spec.get("basePath") or "").rstrip("/")
            base_url = f"{scheme}://{spec['host']}{base_path}"
    if not base_url:
        base_url = "https://target.example"

    targets: List[Dict[str, Any]] = []
    paths = spec.get("paths") or {}
    for route, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        common_params = ops.get("parameters") or []
        for method, op in ops.items():
            ml = method.lower()
            if ml not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            params = list(common_params) + list(op.get("parameters") or [])
            path_tmpl = route
            query_pairs: List[Tuple[str, str]] = []
            for p in params:
                if not isinstance(p, dict):
                    continue
                loc = str(p.get("in") or "").lower()
                pname = str(p.get("name") or "")
                if not pname:
                    continue
                if loc == "path":
                    path_tmpl = path_tmpl.replace("{" + pname + "}", "1")
                elif loc == "query":
                    query_pairs.append((pname, "1"))
            # Generate one FUZZ target per query parameter
            for idx, (qk, qv) in enumerate(query_pairs):
                mut = list(query_pairs)
                mut[idx] = (qk, f"{qv}{fuzz_marker}")
                qs = urllib.parse.urlencode(mut, doseq=True)
                targets.append({"method": ml.upper(), "url": f"{base_url}{path_tmpl}?{qs}", "data": None})
            # Extract JSON request body schema keys (OpenAPI 3.x)
            req_body = (op.get("requestBody") or {}).get("content") or {}
            json_media = req_body.get("application/json") or {}
            props = ((json_media.get("schema") or {}).get("properties")) or {}
            if props and isinstance(props, dict):
                base_obj = {k: ("1" if (v or {}).get("type") in ("integer", "number") else "test") for k, v in props.items()}
                for k in props:
                    cloned = dict(base_obj)
                    cloned[k] = f"{cloned[k]}{fuzz_marker}"
                    qs = urllib.parse.urlencode(query_pairs, doseq=True)
                    u = f"{base_url}{path_tmpl}" + (f"?{qs}" if qs else "")
                    targets.append({"method": ml.upper(), "url": u, "data": json.dumps(cloned)})
            elif not query_pairs:
                targets.append({"method": ml.upper(), "url": f"{base_url}{path_tmpl}", "data": None})
    return targets


# --------------------------------------------------------------------------- #
# #10. Nested JSON & Array Path Expander
# --------------------------------------------------------------------------- #
def _collect_json_paths(obj: Any, prefix: Tuple[Any, ...] = ()) -> List[Tuple[Any, ...]]:
    paths: List[Tuple[Any, ...]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                paths.extend(_collect_json_paths(v, prefix + (k,)))
            else:
                paths.append(prefix + (k,))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                paths.extend(_collect_json_paths(v, prefix + (idx,)))
            else:
                paths.append(prefix + (idx,))
    return paths


def _set_json_path(root: Any, path: Tuple[Any, ...], value: Any) -> Any:
    import copy
    clone = copy.deepcopy(root)
    cur = clone
    for step in path[:-1]:
        cur = cur[step]
    cur[path[-1]] = value
    return clone


def expand_nested_json(data: str, fuzz_marker: str = "FUZZ", max_params: int = 30) -> List[Tuple[str, str]]:
    """Expand nested JSON objects & arrays into (dot_path, mutated_json_str) pairs."""
    obj = json.loads(data)
    if not isinstance(obj, (dict, list)):
        return []
    paths = _collect_json_paths(obj)[:max(1, int(max_params))]
    out: List[Tuple[str, str]] = []
    for p in paths:
        cur = obj
        for step in p:
            cur = cur[step]
        new_val = f"{'' if cur is None else cur}{fuzz_marker}"
        mutated = _set_json_path(obj, p, new_val)
        label = ".".join(f"[{s}]" if isinstance(s, int) else str(s) for s in p).replace(".[", "[")
        out.append((label, json.dumps(mutated)))
    return out


# --------------------------------------------------------------------------- #
# #11. Cookie & XML/SOAP Parameter Expansion
# --------------------------------------------------------------------------- #
DEFAULT_PROTECTED_COOKIES = ("session", "sess", "auth", "token", "jwt", "csrf", "xsrf", "phpsessid", "jsessionid")


def expand_cookie_params(
    cookie_header: str,
    fuzz_marker: str = "FUZZ",
    skip_substrings: Sequence[str] = DEFAULT_PROTECTED_COOKIES,
) -> List[Tuple[str, str]]:
    """Expand a Cookie header into one FUZZ-marked header per non-protected cookie key."""
    if not cookie_header:
        return []
    pairs: List[Tuple[str, str]] = []
    for chunk in cookie_header.split(";"):
        if "=" not in chunk:
            continue
        k, _, v = chunk.partition("=")
        pairs.append((k.strip(), v.strip()))
    out: List[Tuple[str, str]] = []
    for idx, (k, v) in enumerate(pairs):
        kl = k.lower()
        if any(s in kl for s in skip_substrings):
            continue
        mut = list(pairs)
        mut[idx] = (k, f"{v}{fuzz_marker}")
        out.append((k, "; ".join(f"{ck}={cv}" for ck, cv in mut)))
    return out


def expand_xml_params(xml_body: str, fuzz_marker: str = "FUZZ", max_params: int = 20) -> List[Tuple[str, str]]:
    """Expand leaf text elements inside an XML/SOAP document with the FUZZ marker."""
    root = ET.fromstring(xml_body)
    leaves = [el for el in root.iter() if len(list(el)) == 0]
    out: List[Tuple[str, str]] = []
    for idx, target_el in enumerate(leaves[:max(1, int(max_params))]):
        orig_text = target_el.text or ""
        target_el.text = f"{orig_text}{fuzz_marker}"
        tag_name = target_el.tag.split("}")[-1] if "}" in target_el.tag else target_el.tag
        out.append((f"{tag_name}[{idx}]", ET.tostring(root, encoding="unicode")))
        target_el.text = orig_text
    return out


# --------------------------------------------------------------------------- #
# #12. Stdin Pipeline Reader (-l -)
# --------------------------------------------------------------------------- #
def read_urls_from_stdin(stream: Any = None) -> List[str]:
    """Read target URLs from stdin (ignoring blanks & # comments) for unix pipelines."""
    src = stream if stream is not None else sys.stdin
    return [ln.strip() for ln in src.read().splitlines() if ln.strip() and not ln.strip().startswith("#")]
