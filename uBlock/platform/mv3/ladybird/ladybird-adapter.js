/*******************************************************************************
    blackice Ladybird fallback adapter (prototype, standalone)

    Browser glue around engine.js: blocking webRequest.onBeforeRequest,
    per-tab badge counts, filtering-mode (trusted site) respect, and the
    matched-rules log the existing popup/dashboard already know how to read.

    Popup compatibility, as shipped in blackice-firefox-2026.1022.725.xpi:
      - popup.js renderBlockedHero() reads browser.action.getBadgeText()
        for the current tab. So the badge IS the interface: this adapter
        calls action.setBadgeText({tabId, text}) and the popup needs no
        changes at all. (On DNR builds the browser maintains that badge via
        declarativeNetRequest.setExtensionActionOptions; Firefox lacks it,
        Ladybird lacks DNR entirely -- here we maintain it ourselves.)
      - matched-rules.html sends {what:'getMatchedRules', tabId} to the
        background, which answers from debug.js. getMatchedRules() below
        returns the same entry shape ({request, rule}) so background.js
        only has to prefer it when the fallback is active.

    Everything browser-shaped is injected (`browser` param) so the Node
    harness can drive this with a fake.
*******************************************************************************/

import {
    DnrFallbackEngine,
    MODE_NONE,
    hostnameOf,
    lookupFilteringMode,
    resolveEnabledRulesets,
} from './engine.js';

/******************************************************************************/
/* webRequest type -> DNR resourceType                                        */
/* Ladybird/Firefox webRequest types are already DNR-shaped for the common    */
/* cases; the long tail collapses to 'other', exactly as DNR sees it.         */
/******************************************************************************/

const TYPE_MAP = {
    main_frame: 'main_frame',
    sub_frame: 'sub_frame',
    stylesheet: 'stylesheet',
    script: 'script',
    image: 'image',
    imageset: 'image',
    font: 'font',
    object: 'object',
    xmlhttprequest: 'xmlhttprequest',
    ping: 'ping',
    media: 'media',
    websocket: 'websocket',
    csp_report: 'csp_report',
    webbundle: 'webbundle',
    // Firefox-only extras with no DNR counterpart:
    beacon: 'ping',
    object_subrequest: 'object',
    xslt: 'stylesheet',
    dtd: 'other',
    speculative: 'other',
    other: 'other',
};

export function toResourceType(webRequestType) {
    return TYPE_MAP[webRequestType] ?? 'other';
}

// Initiator normalization across engines: Chrome MV3 gives `initiator`
// (origin), Firefox gives `originUrl`/`documentUrl`, Ladybird is expected
// to follow one of the two. documentUrl is the frame URL, which is what
// DNR's initiatorDomains actually keys on.
export function initiatorOf(details) {
    return details.initiator || details.originUrl || details.documentUrl || '';
}

/******************************************************************************/

export class LadybirdFallback {
    constructor(browser, { log = () => {} } = {}) {
        this.browser = browser;
        this.log = log;
        this.engine = null;
        this.ready = false;
        this.filteringModeDetails = null;
        this.showBlockedCount = true;
        this.strictBlockMode = false;
        this.tabCounts = new Map();      // tabId -> blocked+redirected count
        this.tabTopHostname = new Map(); // tabId -> top-frame hostname
        this.allowAllFrames = new Set(); // "tabId:frameId" under allowAllRequests
        this.matchedLog = [];            // ring, newest last
        this.matchedLogSize = 256;
        this._badgeTimers = new Map();
    }

    /* Loading ------------------------------------------------------------ */

    // fetchJSON(path) -> parsed JSON or null. In the extension this is
    // fetch(runtime.getURL(path)); in Node it reads the unpacked xpi.
    async load({ manifest, storage = {}, fetchJSON }) {
        const rulesetConfig = storage.rulesetConfig ?? {};
        this.showBlockedCount = rulesetConfig.showBlockedCount !== false;
        // config.js defaults strictBlockMode on (non-Safari).
        this.strictBlockMode = rulesetConfig.strictBlockMode !== false;
        this.filteringModeDetails = storage.filteringModeDetails ?? {
            none: [], basic: [], optimal: ['all-urls'], complete: [],
        };

        const engine = new DnrFallbackEngine({
            getExtensionURL: path => this.browser.runtime.getURL(path),
            log: this.log,
        });
        const enabled = resolveEnabledRulesets(manifest, rulesetConfig);
        for (const resource of enabled) {
            const main = await fetchJSON(resource.path.replace(/^\//, ''));
            if (Array.isArray(main)) { engine.addRuleset(resource.id, main); }
            // Regex rules are NOT in the manifest: uBOL keeps them out of
            // the static rulesets and installs them as dynamic rules at
            // runtime (ruleset-manager.js updateRegexRules). The fallback
            // must load rulesets/regex/<id>.json itself or lose 241 rules
            // in the default set.
            const regex = await fetchJSON(`rulesets/regex/${resource.id}.json`);
            if (Array.isArray(regex)) { engine.addRuleset(resource.id, regex); }
            if (this.strictBlockMode) {
                const strict = await fetchJSON(
                    `rulesets/strictblock/${resource.id}.json`);
                if (Array.isArray(strict)) {
                    // strictblock rules redirect main_frame to
                    // /strictblock.html#\0 via regexSubstitution, and the
                    // placeholder in the file is relative; absolutize it
                    // the way updateStrictBlockRules() does.
                    const substitution =
                        `${this.browser.runtime.getURL('/strictblock.html')}#\\0`;
                    for (const rule of strict) {
                        if (rule.action?.redirect?.regexSubstitution) {
                            rule.action.redirect.regexSubstitution = substitution;
                        }
                    }
                    engine.addRuleset(resource.id, strict);
                }
            }
        }
        this.engine = engine;
        this.ready = true;
        this.log(`ladybird-fallback: ${engine.stats.total} rules from ` +
            `${enabled.map(r => r.id).join(', ')}`);
        return engine.stats;
    }

    // Live updates when the user changes lists/modes in the dashboard.
    // In background.js these arrive via the existing message cases
    // (enableRulesets / setFilteringMode); the fallback re-runs load()
    // for rulesets and just swaps the mode details for modes.
    setFilteringModeDetails(details) {
        this.filteringModeDetails = details;
    }

    /* Request path ------------------------------------------------------- */

    // Returns a webRequest BlockingResponse ({} = allow).
    // Synchronous by design: blocking webRequest cannot await, so all
    // state (rules, modes, counts) is kept in memory.
    onBeforeRequest(details) {
        if (!this.ready) { return {}; } // fail open until rules load
        const { tabId, frameId } = details;
        const type = toResourceType(details.type);
        const hostname = hostnameOf(details.url);

        if (type === 'main_frame' && tabId >= 0) {
            // New top navigation: reset count, top host, allowAll state.
            this.tabCounts.set(tabId, 0);
            this.tabTopHostname.set(tabId, hostname);
            for (const key of this.allowAllFrames) {
                if (key.startsWith(`${tabId}:`)) { this.allowAllFrames.delete(key); }
            }
            this._pushBadge(tabId);
        }

        // Trusted-site / filtering mode: MODE_NONE for the initiator (or
        // for the tab's top site, or for a main_frame's own host) means
        // no network filtering. basic/optimal/complete share identical
        // network rules in uBOL, so nothing else to differentiate here.
        const initiator = initiatorOf(details);
        const initiatorHostname = hostnameOf(initiator);
        const modeHost = initiatorHostname ||
            this.tabTopHostname.get(tabId) || hostname;
        if (lookupFilteringMode(this.filteringModeDetails, modeHost) === MODE_NONE ||
            (tabId >= 0 &&
             lookupFilteringMode(this.filteringModeDetails,
                 this.tabTopHostname.get(tabId) ?? '') === MODE_NONE)) {
            return {};
        }
        if (this.allowAllFrames.has(`${tabId}:${frameId}`) ||
            this.allowAllFrames.has(`${tabId}:0`)) {
            return {};
        }

        const verdict = this.engine.match({
            url: details.url,
            type,
            initiator,
            method: details.method,
            tabId,
        });

        if (verdict.action === 'allow') { return {}; }
        if (verdict.action === 'allowAllRequests') {
            // DNR: allowAllRequests on a frame allows that frame's
            // subsequent requests. Track it per tab+frame.
            this.allowAllFrames.add(`${tabId}:${frameId}`);
            return {};
        }

        this._record(details, verdict);
        if (verdict.action === 'redirect') {
            return { redirectUrl: verdict.redirectUrl };
        }
        return { cancel: true };
    }

    _record(details, verdict) {
        const { tabId } = details;
        if (tabId >= 0) {
            this.tabCounts.set(tabId, (this.tabCounts.get(tabId) ?? 0) + 1);
            this._pushBadge(tabId);
        }
        this.matchedLog.push({
            request: {
                url: details.url,
                type: details.type,
                tabId,
                initiator: initiatorOf(details),
            },
            rule: {
                id: `${verdict.rule.rulesetId}/${verdict.rule.id}`,
                priority: verdict.rule.priority,
                action: verdict.rule.rawAction,
                condition: verdict.rule.condition,
            },
            timeStamp: Date.now(),
        });
        if (this.matchedLog.length > this.matchedLogSize) {
            this.matchedLog.splice(0, this.matchedLog.length - this.matchedLogSize);
        }
    }

    _pushBadge(tabId) {
        if (!this.showBlockedCount) { return; }
        // Coalesce: a page can block hundreds of requests in a burst.
        if (this._badgeTimers.has(tabId)) { return; }
        const timer = setTimeout(() => {
            this._badgeTimers.delete(tabId);
            const count = this.tabCounts.get(tabId) ?? 0;
            this.browser.action.setBadgeText({
                tabId,
                text: count > 0 ? String(count) : '',
            });
        }, 100);
        // Node harness: don't keep the process alive for a badge.
        timer.unref?.();
        this._badgeTimers.set(tabId, timer);
    }

    // Flush pending badge writes (tests, shutdown).
    flushBadges() {
        for (const [tabId, timer] of this._badgeTimers) {
            clearTimeout(timer);
            const count = this.tabCounts.get(tabId) ?? 0;
            this.browser.action.setBadgeText({
                tabId,
                text: count > 0 ? String(count) : '',
            });
        }
        this._badgeTimers.clear();
    }

    /* Popup / dashboard shims -------------------------------------------- */

    // Same shape debug.js getMatchedRules() returns for matched-rules.html.
    getMatchedRules(tabId) {
        return this.matchedLog
            .filter(entry => entry.request.tabId === tabId ||
                             entry.request.tabId === -1)
            .slice()
            .reverse();
    }

    getBlockedCount(tabId) {
        return this.tabCounts.get(tabId) ?? 0;
    }

    /* Wiring -------------------------------------------------------------- */

    register() {
        this.browser.webRequest.onBeforeRequest.addListener(
            details => this.onBeforeRequest(details),
            { urls: ['<all_urls>'] },
            ['blocking'],
        );
        this.browser.tabs?.onRemoved?.addListener(tabId => {
            this.tabCounts.delete(tabId);
            this.tabTopHostname.delete(tabId);
            for (const key of this.allowAllFrames) {
                if (key.startsWith(`${tabId}:`)) { this.allowAllFrames.delete(key); }
            }
        });
    }
}

/******************************************************************************/
/* Extension-side bootstrap (what background.js would call)                   */
/******************************************************************************/

export async function startLadybirdFallback(browser, { log = console.log } = {}) {
    const fallback = new LadybirdFallback(browser, { log });
    // Register first, load second: the listener fails open until ready,
    // so no request is ever blocked by a half-loaded engine, and none
    // slips past a not-yet-registered listener either way.
    fallback.register();
    const stored = await browser.storage.local.get(
        ['rulesetConfig', 'filteringModeDetails']);
    await fallback.load({
        manifest: browser.runtime.getManifest(),
        storage: stored,
        fetchJSON: async path => {
            try {
                const response = await fetch(browser.runtime.getURL(path));
                return response.ok ? await response.json() : null;
            } catch { return null; }
        },
    });
    browser.storage.onChanged.addListener((changes, area) => {
        if (area !== 'local') { return; }
        if (changes.filteringModeDetails) {
            fallback.setFilteringModeDetails(
                changes.filteringModeDetails.newValue);
        }
        // rulesetConfig.enabledRulesets changes need a full reload;
        // background.js already routes those through enableRulesets(),
        // which is the integration point documented in README.md.
    });
    return fallback;
}

// Detection: DNR present and functional -> native path, no fallback.
// Ladybird (Dec 2026): declarativeNetRequest undefined, webRequestBlocking
// available in MV3. Firefox: DNR present -> never take this path, so the
// AMO build never needs webRequestBlocking.
export function needsWebRequestFallback(browser) {
    return typeof browser?.declarativeNetRequest?.updateEnabledRulesets !== 'function' &&
        typeof browser?.webRequest?.onBeforeRequest?.addListener === 'function';
}
