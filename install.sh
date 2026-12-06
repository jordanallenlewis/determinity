#!/usr/bin/env bash
# determinity-addon installer. All logic is in lib/installer.py (python3, standard library only).
# Usage: ./install.sh --trinity-dir DIR [--root DIR] [--dry-run] [--components a,b] [--load-firewall] [--enable] [--force]
#        ./install.sh --uninstall [--root DIR] [--dry-run]
# Exit: 0 done or clean dry run; 2 usage error or refused (unknown component, not a stock Trinity dir, unsupported
#       version); 3 collisions with an older layer, dry and real run (--force overrides collisions only).
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v python3 >/dev/null || { echo "install.sh: python3 is required" >&2; exit 2; }
exec python3 -I "$HERE/lib/installer.py" --repo "$HERE" "$@"
