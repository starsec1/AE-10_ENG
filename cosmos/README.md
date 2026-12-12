# cosmos/: the ground-station lab targets

The ground-station track runs against **your own OpenC3 COSMOS 7.3.0**, installed
from OpenC3 (the published vulnerable version, patched in 7.4.0). This directory
is the Starsec lab material, all MIT: the malicious plugins you install into that
COSMOS, a clean baseline, and the build script. It ships **no COSMOS source**,
COSMOS is source-available under the OpenC3 Builder's License, so you install it
yourself. The install-and-start steps, with the `OPENC3_TAG=7.3.0` pin that makes
it the vulnerable build, are Step 0 of `../docs/GROUND-STATION.md`.

```
target/
  pwnsat-template-leak/   TEMPLATE_FILE /etc/passwd        CVE-2026-147525
  pwnsat-secret-leak/     SECRET FILE /etc/passwd          CVE-2026-147526
  pwnsat-dos-interface/   LENGTH interface, no max_length  CVE-2026-147510
  pwnsat-benign/          clean baseline, no finding
  build.sh                builds a .gem per plugin using the COSMOS image
VERIFICATION.md           the live evidence record for all three CVEs
```

## Build

```bash
cd target && ./build.sh      # one .gem per pwnsat-* plugin
```

The gems are build artifacts and are gitignored. The attacks that install them
and exfiltrate are in `../attacks/cosmos/`; the detector that catches them is
`../bench/cosmos-guard/`. The walkthrough is `../docs/GROUND-STATION.md`.

These plugins read `/etc/passwd` and exhaust memory on purpose. Install them only
into a COSMOS you own and run for the lab.
