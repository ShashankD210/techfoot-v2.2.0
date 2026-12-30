"""
CISA Known Exploited Vulnerabilities (KEV) cross-reference.
"""

import json
import threading
import urllib.request

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_cache = {"data": None}
_cache_lock = threading.Lock()


def _load_kev_catalog(timeout=15, force_refresh=False):
    # Avoid duplicate downloads when multiple target scans request KEV data.
    with _cache_lock:
        if _cache["data"] is not None and not force_refresh:
            return _cache["data"]
        req = urllib.request.Request(
            KEV_FEED_URL, headers={"User-Agent": "techfoot-osint-tool/2.0"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (OSError, ValueError, TypeError):
            return None

        # Reject malformed/partial feeds instead of caching an empty catalog.
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            return None

        by_cve = {}
        for entry in data["vulnerabilities"]:
            if not isinstance(entry, dict):
                continue
            cve_id = entry.get("cveID")
            if not isinstance(cve_id, str) or not cve_id:
                continue
            by_cve[cve_id] = {
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
                "vulnerability_name": entry.get("vulnerabilityName"),
                "date_added": entry.get("dateAdded"),
                "short_description": entry.get("shortDescription"),
                "required_action": entry.get("requiredAction"),
                "due_date": entry.get("dueDate"),
                "known_ransomware_use": entry.get("knownRansomwareCampaignUse", "Unknown"),
            }
        catalog = {
            "by_cve": by_cve,
            "catalog_version": data.get("catalogVersion"),
            "date_released": data.get("dateReleased"),
            "count": len(by_cve),
        }
        _cache["data"] = catalog
        return catalog


def check_kev(cve_ids, timeout=15):
    """
    Return availability, matching KEV entries, and catalog count.
    Feed failures are non-fatal because KEV is enrichment, not core scanning.
    """
    catalog = _load_kev_catalog(timeout=timeout)
    if catalog is None:
        return {"available": False, "matches": {}, "catalog_count": None}
    matches = {cid: catalog["by_cve"][cid] for cid in cve_ids if cid in catalog["by_cve"]}
    return {"available": True, "matches": matches, "catalog_count": catalog["count"]}
