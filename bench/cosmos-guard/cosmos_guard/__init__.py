"""Ground-station software monitor for the COSMOS console.

The Space IDS (pwnsat_ids) watches the link to the spacecraft. It cannot see a
flaw inside the ground software, because that flaw never crosses the link. This
package is the second surface: it watches what COSMOS loads and what COSMOS is
handed, and raises the same shape of alert the sensor does, so a student reads
one panel.

Three published OpenC3 COSMOS findings, two detection surfaces:

  config, host side   CVE-2026-147525  ConfigParser#read_file path traversal
  config, host side   CVE-2026-147526  SECRET FILE directive path traversal
  telemetry, on wire  CVE-2026-147510  LENGTH field declares an impossible packet

The two path-traversal findings are one primitive, CWE-22, applied to two
places a config can name a file. The LENGTH finding is CWE-789: a declared size
nobody bounded, read before the body is. It is the only one the link IDS could
also catch, because it rides a frame.
"""
from .rules import CATALOG, CosmosGuard, Detection       # noqa: F401
