from __future__ import annotations

from typing import Any, Dict

# ═══════════════════════════════════════════════════════════════
# EVENT MODEL
# ═══════════════════════════════════════════════════════════════


#
#   Every parser returns a plain dict ("event") with the keys
#   below.  Unknown values are empty strings / None so filters
#   and exporters never need to special-case anything.

EVENT_KEYS = ("ts", "host", "service", "kind", "action", "user", "ip",
              "port", "method", "uri", "status", "size", "ua", "referer",
              "msg", "source", "line")

def new_event(**kw: Any) -> Dict[str, Any]:
    ev: Dict[str, Any] = {k: "" for k in EVENT_KEYS}
    ev["ts"] = None
    ev["status"] = 0
    ev["size"] = 0
    ev["line"] = 0
    ev.update(kw)
    return ev
