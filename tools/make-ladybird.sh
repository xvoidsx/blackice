#!/usr/bin/env bash
# blackice Ladybird variant: transform a Firefox MV3 build dir into the
# Ladybird build. Ladybird has no declarativeNetRequest, so network
# filtering runs through the webRequest fallback engine in
# uBlock/platform/mv3/ladybird/. This variant is distributed only via
# kori/GitHub — it never goes to an extension store, and
# webRequestBlocking must never ship in the Chrome/Edge/Firefox builds.
#
# Usage: make-ladybird.sh <firefox-build-dir> <output-dir>
set -e
SRC="$1"; DST="$2"
[ -d "$SRC" ] && [ -n "$DST" ] || { echo "usage: $0 <firefox-build-dir> <output-dir>" >&2; exit 1; }
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$DST"; cp -R "$SRC" "$DST"
mkdir -p "$DST/js/ladybird"
cp "$REPO_ROOT/uBlock/platform/mv3/ladybird/engine.js" "$DST/js/ladybird/"
cp "$REPO_ROOT/uBlock/platform/mv3/ladybird/ladybird-adapter.js" "$DST/js/ladybird/"
# Manifest delta: +webRequest/webRequestBlocking, -declarativeNetRequest,
# drop gecko settings, name it the Ladybird version. The
# declarative_net_request rule_resources catalog stays: the fallback
# engine reads enabled rulesets from it.
python3 - "$DST/manifest.json" <<'PYEOF'
import json, sys
p = sys.argv[1]
m = json.load(open(p))
m['name'] = 'blackice (Ladybird)'
m['short_name'] = 'blackice'
m['author'] = 'xvoidsx'
perms = [x for x in m.get('permissions', []) if x != 'declarativeNetRequest']
for x in ['webRequest', 'webRequestBlocking']:
    if x not in perms: perms.append(x)
m['permissions'] = perms
m.pop('browser_specific_settings', None)
m['background'] = {'scripts': ['/js/background.js'], 'type': 'module'}
json.dump(m, open(p, 'w'), indent=2); open(p, 'a').write('\n')
print('ladybird manifest:', m['name'], m['permissions'])
PYEOF
# Background bootstrap: dynamic import keeps the fallback out of every
# other build. Guarded so it only starts where DNR is absent.
cat >> "$DST/js/background.js" <<'JSEOF'

/******************************************************************************/
// blackice Ladybird variant: webRequest fallback engine (no DNR in Ladybird)
import('./ladybird/ladybird-adapter.js').then(async mod => {
    const api = globalThis.browser ?? globalThis.chrome;
    if (mod.needsWebRequestFallback(api)) {
        await mod.startLadybirdFallback(api);
    }
}).catch(err => console.error('blackice ladybird fallback', err));
JSEOF
echo "ladybird build ready: $DST"
