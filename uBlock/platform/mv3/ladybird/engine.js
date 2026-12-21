/*******************************************************************************
    blackice Ladybird fallback engine (prototype, standalone)

    A pure-JS re-implementation of the subset of declarativeNetRequest (DNR)
    semantics that blackice's shipped static rulesets actually use, so the
    same rulesets/main/*.json + rulesets/regex/*.json files can be enforced
    through blocking webRequest on a browser with no DNR (Ladybird).

    No browser APIs are touched here: the adapter (ladybird-adapter.js) owns
    webRequest/badge/storage. This module is unit-testable under Node.

    Indexing (avoids O(n) regex tests per request):
      - "||host/path" urlFilters  -> hostIndex, keyed by the anchored host;
        lookup walks the request hostname's suffixes (a.b.c -> a.b.c, b.c, c).
      - requestDomains-only rules -> hostIndex per domain, except mega-lists
        (>64 domains, e.g. easylist's single 50,908-domain rule) which stay
        as a Set checked by suffix -- 8 such rules in the default set.
      - other urlFilters          -> tokenIndex, keyed by the longest
        delimiter-bounded alphanumeric token in the pattern; lookup tokenizes
        the URL once. A bounded token in the pattern is a bounded token in
        any URL it matches, so this has no false negatives.
      - regexFilter rules         -> hostIndex if they carry requestDomains,
        initiatorIndex if they carry initiatorDomains, else always-list.
      - everything else (no usable token, edge-glued token, no filter)
                                  -> always-list, prefiltered by the cheap
        condition checks before any regex runs.
    urlFilter/regexFilter patterns compile to RegExp lazily, on first
    candidacy, and are cached on the rule. Startup is indexing only.

    Precedence (simplified DNR, documented in README.md):
      highest priority wins; ties broken allow/allowAllRequests > block >
      redirect > modifyHeaders. modifyHeaders is never applied (logged).
*******************************************************************************/

const ACTION_RANK = {
    allowAllRequests: 4,
    allow: 4,
    block: 3,
    redirect: 2,
    modifyHeaders: 1,
    upgradeScheme: 2,
};

// Condition keys this engine evaluates. A rule carrying any other key is
// counted as unsupported and never matches (fail-open, never fail-closed).
const SUPPORTED_CONDITIONS = new Set([
    'urlFilter', 'regexFilter', 'isUrlFilterCaseSensitive',
    'resourceTypes', 'excludedResourceTypes',
    'initiatorDomains', 'excludedInitiatorDomains',
    'requestDomains', 'excludedRequestDomains',
    'domainType', 'requestMethods', 'excludedRequestMethods',
    'tabIds', 'excludedTabIds',
]);

const MEGA_DOMAIN_LIST = 64;

/******************************************************************************/
/* Hostname helpers                                                           */
/******************************************************************************/

export function hostnameOf(url) {
    try { return new URL(url).hostname.toLowerCase(); }
    catch { return ''; }
}

// "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com", "com"]
export function hostnameSuffixes(hostname) {
    const out = [];
    let hn = hostname;
    while (hn) {
        out.push(hn);
        const dot = hn.indexOf('.');
        if (dot === -1) { break; }
        hn = hn.slice(dot + 1);
    }
    return out;
}

export function hostnameMatchesDomain(hostname, domain) {
    return hostname === domain || hostname.endsWith('.' + domain);
}

// domainSet: Set of domains. True if hostname is at/under any of them.
function suffixInSet(hostname, domainSet) {
    for (const suffix of hostnameSuffixes(hostname)) {
        if (domainSet.has(suffix)) { return true; }
    }
    return false;
}

// Approx eTLD+1. A full public-suffix list is out of scope for the
// prototype; cover the common two-level suffixes and fall back to last-2.
const TWO_LEVEL_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.jp', 'co.kr', 'com.au',
    'net.au', 'org.au', 'com.br', 'com.cn', 'com.tw', 'com.hk', 'co.in',
    'co.nz', 'co.za', 'com.mx', 'com.ar', 'com.pl', 'com.tr', 'co.il',
    'github.io', 'pages.dev', 'appspot.com',
]);

export function registrableDomain(hostname) {
    if (!hostname) { return ''; }
    const labels = hostname.split('.');
    if (labels.length <= 2) { return hostname; }
    const last2 = labels.slice(-2).join('.');
    return TWO_LEVEL_SUFFIXES.has(last2)
        ? labels.slice(-3).join('.')
        : last2;
}

export function isFirstParty(requestHostname, initiatorHostname) {
    if (!initiatorHostname) { return true; } // typed navigation etc.
    return registrableDomain(requestHostname) ===
        registrableDomain(initiatorHostname);
}

/******************************************************************************/
/* urlFilter -> RegExp                                                        */
/*                                                                            */
/* DNR urlFilter grammar:                                                     */
/*   ||  domain anchor (start of hostname, subdomains allowed)                */
/*   |   left anchor at pattern start, right anchor at pattern end           */
/*   *   wildcard                                                             */
/*   ^   separator: any char except [A-Za-z0-9_\-.%], or end of URL           */
/* Everything else is literal. Default matching is case-insensitive.          */
/******************************************************************************/

const REGEX_ESCAPE = /[.+?${}()[\]\\]/g;

export function urlFilterToRegExpSource(pattern) {
    let i = 0;
    let source = '';
    if (pattern.startsWith('||')) {
        // scheme:// [userinfo@] [subdomain.]*
        source += '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/?#]*@)?(?:[^/?#.]+\\.)*';
        i = 2;
    } else if (pattern.startsWith('|')) {
        source += '^';
        i = 1;
    }
    let end = pattern.length;
    let rightAnchored = false;
    if (end > i && pattern.endsWith('|')) {
        rightAnchored = true;
        end -= 1;
    }
    for (; i < end; i++) {
        const c = pattern[i];
        if (c === '*') {
            source += '.*';
        } else if (c === '^') {
            source += '(?:[^a-zA-Z0-9_\\-.%]|$)';
        } else {
            source += c.replace(REGEX_ESCAPE, '\\$&');
        }
    }
    if (rightAnchored) {
        source += '$';
    } else if (pattern.startsWith('||') && /^[a-zA-Z0-9._-]+$/.test(pattern.slice(2))) {
        // "||example.com" alone must not match example.com.evil.com.
        source += '(?=[/?#:]|$)';
    }
    return source;
}

/******************************************************************************/
/* Token extraction for the token index                                       */
/******************************************************************************/

// Longest alphanumeric token bounded by non-alphanumerics on both sides
// inside the pattern. Such a token appears as a whole token in any URL the
// pattern matches. Returns null if there is no token of length >= 2.
function boundedToken(pattern) {
    const lower = pattern.toLowerCase();
    let best = null;
    const re = /[a-z0-9]+/g;
    let m;
    while ((m = re.exec(lower)) !== null) {
        const token = m[0];
        if (token.length < 2) { continue; }
        // A token is a safe index key only if both neighbours in the
        // pattern force a non-alphanumeric boundary in any matching URL:
        // a literal separator, a ^ separator, or a | anchor. A token
        // touching an unanchored pattern edge, or adjacent to *, can be
        // glued to more alphanumerics in the URL ("*ads*" matches
        // "xadsy", whose only token is "xadsy") -- not safe.
        const left = m.index > 0 ? lower[m.index - 1] : '';
        const right = m.index + token.length < lower.length
            ? lower[m.index + token.length] : '';
        if (!left || left === '*' || !right || right === '*') { continue; }
        if (best === null || token.length > best.length) { best = token; }
    }
    return best;
}

function urlTokens(url) {
    return new Set(url.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
}

// Host part of a "||host/..." pattern, or null if it contains a wildcard
// or is otherwise not a plain hostname.
function anchoredHost(pattern) {
    if (!pattern.startsWith('||')) { return null; }
    const rest = pattern.slice(2);
    const host = rest.split(/[/^*|:?#]/, 1)[0].toLowerCase();
    if (!host || !/^[a-z0-9._-]+$/.test(host)) { return null; }
    return host;
}

/******************************************************************************/
/* Rule compilation                                                           */
/******************************************************************************/

function toDomainSet(list) {
    if (!Array.isArray(list) || list.length === 0) { return null; }
    return new Set(list.map(d => String(d).toLowerCase()));
}

class CompiledRule {
    constructor(rulesetId, raw) {
        this.rulesetId = rulesetId;
        this.id = raw.id;
        this.priority = raw.priority ?? 1;
        this.action = raw.action?.type ?? 'block';
        this.rawAction = raw.action ?? {};
        const c = raw.condition ?? {};
        this.condition = c;
        this.urlFilter = c.urlFilter ?? null;
        this.regexFilter = c.regexFilter ?? null;
        this.caseSensitive = c.isUrlFilterCaseSensitive === true;
        this.resourceTypes = c.resourceTypes ? new Set(c.resourceTypes) : null;
        this.excludedResourceTypes = c.excludedResourceTypes
            ? new Set(c.excludedResourceTypes) : null;
        this.initiatorDomains = toDomainSet(c.initiatorDomains);
        this.excludedInitiatorDomains = toDomainSet(c.excludedInitiatorDomains);
        this.requestDomains = toDomainSet(c.requestDomains);
        this.excludedRequestDomains = toDomainSet(c.excludedRequestDomains);
        this.domainType = c.domainType ?? null;
        this.requestMethods = c.requestMethods
            ? new Set(c.requestMethods.map(m => m.toUpperCase())) : null;
        this.excludedRequestMethods = c.excludedRequestMethods
            ? new Set(c.excludedRequestMethods.map(m => m.toUpperCase())) : null;
        this.tabIds = c.tabIds ? new Set(c.tabIds) : null;
        this.excludedTabIds = c.excludedTabIds ? new Set(c.excludedTabIds) : null;
        this.unsupported = Object.keys(c).filter(k => !SUPPORTED_CONDITIONS.has(k));
        this._regex = undefined; // lazy; null = failed to compile
        this._seen = 0;
    }

    regex() {
        if (this._regex !== undefined) { return this._regex; }
        try {
            const source = this.regexFilter !== null
                ? this.regexFilter
                : urlFilterToRegExpSource(this.urlFilter);
            this._regex = new RegExp(source, this.caseSensitive ? '' : 'i');
        } catch {
            this._regex = null; // RE2-vs-JS divergence: fail open, count it
        }
        return this._regex;
    }

    // Cheap checks first; the regex (if any) runs last.
    matches(req) {
        if (this.resourceTypes && !this.resourceTypes.has(req.type)) { return false; }
        if (this.excludedResourceTypes?.has(req.type)) { return false; }
        if (this.requestMethods && !this.requestMethods.has(req.method)) { return false; }
        if (this.excludedRequestMethods?.has(req.method)) { return false; }
        if (this.tabIds && !this.tabIds.has(req.tabId)) { return false; }
        if (this.excludedTabIds?.has(req.tabId)) { return false; }
        if (this.domainType) {
            const first = isFirstParty(req.hostname, req.initiatorHostname);
            if (this.domainType === 'firstParty' && !first) { return false; }
            if (this.domainType === 'thirdParty' && first) { return false; }
        }
        if (this.requestDomains &&
            !suffixInSet(req.hostname, this.requestDomains)) { return false; }
        if (this.excludedRequestDomains &&
            suffixInSet(req.hostname, this.excludedRequestDomains)) { return false; }
        if (this.initiatorDomains) {
            if (!req.initiatorHostname) { return false; }
            if (!suffixInSet(req.initiatorHostname, this.initiatorDomains)) { return false; }
        }
        if (this.excludedInitiatorDomains && req.initiatorHostname &&
            suffixInSet(req.initiatorHostname, this.excludedInitiatorDomains)) {
            return false;
        }
        if (this.urlFilter === null && this.regexFilter === null) { return true; }
        const re = this.regex();
        return re !== null && re.test(req.url);
    }
}

/******************************************************************************/
/* Redirect resolution                                                        */
/******************************************************************************/

export function resolveRedirect(rule, req, getExtensionURL) {
    const redirect = rule.rawAction.redirect ?? {};
    if (redirect.extensionPath) {
        return getExtensionURL
            ? getExtensionURL(redirect.extensionPath.replace(/^\//, ''))
            : redirect.extensionPath;
    }
    if (redirect.url) { return redirect.url; }
    if (redirect.regexSubstitution && rule.regexFilter) {
        const re = rule.regex();
        if (!re) { return null; }
        // DNR substitution: \0..\9. Expand via a function replacer --
        // string replacement would interpret $& / $1 in the substituted
        // URL itself.
        const out = req.url.replace(re, (...args) =>
            redirect.regexSubstitution.replace(/\\([0-9])/g, (_, n) =>
                n === '0' ? args[0] : (args[Number(n)] ?? '')));
        return out === req.url ? null : out;
    }
    if (redirect.transform) {
        return applyTransform(req.url, redirect.transform);
    }
    return null;
}

function applyTransform(url, transform) {
    let u;
    try { u = new URL(url); } catch { return null; }
    if (transform.scheme) { u.protocol = transform.scheme + ':'; }
    if (transform.host) { u.hostname = transform.host; }
    if (transform.port !== undefined) { u.port = transform.port; }
    if (transform.path) { u.pathname = transform.path; }
    if (transform.fragment !== undefined) {
        u.hash = transform.fragment ? '#' + transform.fragment : '';
    }
    const qt = transform.queryTransform;
    if (qt) {
        for (const name of qt.removeParams ?? []) { u.searchParams.delete(name); }
        for (const { key, value, replaceOnly } of qt.addOrReplaceParams ?? []) {
            if (replaceOnly && !u.searchParams.has(key)) { continue; }
            u.searchParams.set(key, value ?? '');
        }
    }
    const out = u.href;
    return out === url ? null : out; // no-op transform: don't loop
}

/******************************************************************************/
/* The engine                                                                 */
/******************************************************************************/

export class DnrFallbackEngine {
    constructor({ getExtensionURL = null, log = () => {} } = {}) {
        this.getExtensionURL = getExtensionURL;
        this.log = log;
        this.rules = [];
        this.hostIndex = new Map();      // hostname -> CompiledRule[]
        this.tokenIndex = new Map();     // token -> CompiledRule[]
        this.initiatorIndex = new Map(); // initiator hostname -> CompiledRule[]
        this.megaDomainRules = [];       // requestDomains-only, huge list
        this.alwaysRules = [];           // no index key, no resourceTypes
        this.alwaysByType = new Map();   // resourceType -> CompiledRule[]
        this._seq = 0;
        this.stats = {
            total: 0, unsupported: 0, hostIndexed: 0, tokenIndexed: 0,
            initiatorIndexed: 0, megaDomain: 0, always: 0,
            byAction: {}, byCondition: {},
        };
    }

    _index(map, key, rule) {
        const bucket = map.get(key);
        if (bucket) { bucket.push(rule); }
        else { map.set(key, [rule]); }
    }

    addRuleset(rulesetId, rawRules) {
        for (const raw of rawRules) {
            const rule = new CompiledRule(rulesetId, raw);
            this.rules.push(rule);
            const s = this.stats;
            s.total += 1;
            s.byAction[rule.action] = (s.byAction[rule.action] ?? 0) + 1;
            for (const key of Object.keys(rule.condition)) {
                s.byCondition[key] = (s.byCondition[key] ?? 0) + 1;
            }
            if (rule.unsupported.length !== 0) {
                s.unsupported += 1;
                continue; // never indexed, never matches
            }
            this._place(rule);
        }
        return this;
    }

    _pushAlways(rule) {
        // Bucket by resource type when possible: strictblock alone adds
        // 1,137 main_frame regex rules that subresource requests should
        // never even iterate over.
        if (rule.resourceTypes) {
            for (const type of rule.resourceTypes) {
                this._index(this.alwaysByType, type, rule);
            }
        } else {
            this.alwaysRules.push(rule);
        }
    }

    _place(rule) {
        const s = this.stats;
        const host = rule.urlFilter ? anchoredHost(rule.urlFilter) : null;
        if (host) {
            this._index(this.hostIndex, host, rule);
            s.hostIndexed += 1;
            return;
        }
        if (rule.urlFilter) {
            const token = boundedToken(rule.urlFilter);
            if (token) {
                this._index(this.tokenIndex, token, rule);
                s.tokenIndexed += 1;
                return;
            }
            this._pushAlways(rule);
            s.always += 1;
            return;
        }
        if (rule.regexFilter) {
            if (rule.requestDomains && rule.requestDomains.size <= MEGA_DOMAIN_LIST) {
                for (const domain of rule.requestDomains) {
                    this._index(this.hostIndex, domain, rule);
                }
                s.hostIndexed += 1;
            } else if (rule.initiatorDomains &&
                       rule.initiatorDomains.size <= MEGA_DOMAIN_LIST) {
                for (const domain of rule.initiatorDomains) {
                    this._index(this.initiatorIndex, domain, rule);
                }
                s.initiatorIndexed += 1;
            } else {
                this._pushAlways(rule);
                s.always += 1;
            }
            return;
        }
        // No url/regex filter: domain-list rules (pgl, urlhaus, the
        // easylist/easyprivacy mega-lists, initiator-scoped rules).
        if (rule.requestDomains) {
            if (rule.requestDomains.size > MEGA_DOMAIN_LIST) {
                this.megaDomainRules.push(rule);
                s.megaDomain += 1;
            } else {
                for (const domain of rule.requestDomains) {
                    this._index(this.hostIndex, domain, rule);
                }
                s.hostIndexed += 1;
            }
            return;
        }
        if (rule.initiatorDomains &&
            rule.initiatorDomains.size <= MEGA_DOMAIN_LIST) {
            for (const domain of rule.initiatorDomains) {
                this._index(this.initiatorIndex, domain, rule);
            }
            s.initiatorIndexed += 1;
            return;
        }
        this._pushAlways(rule);
        s.always += 1;
    }

    // req: { url, type, initiator (url), method, tabId }
    // -> { action, rule, redirectUrl, matched, modifyHeaders }
    //    action: 'allow' | 'block' | 'redirect' | 'allowAllRequests'
    match(input) {
        const req = {
            url: input.url,
            type: input.type ?? 'other',
            method: (input.method ?? 'GET').toUpperCase(),
            tabId: input.tabId ?? -1,
            hostname: hostnameOf(input.url),
            initiatorHostname: input.initiator ? hostnameOf(input.initiator) : '',
        };
        const seq = ++this._seq;
        const candidates = [];
        const collect = bucket => {
            if (!bucket) { return; }
            for (const rule of bucket) {
                if (rule._seen === seq) { continue; }
                rule._seen = seq;
                candidates.push(rule);
            }
        };
        for (const suffix of hostnameSuffixes(req.hostname)) {
            collect(this.hostIndex.get(suffix));
        }
        if (req.initiatorHostname) {
            for (const suffix of hostnameSuffixes(req.initiatorHostname)) {
                collect(this.initiatorIndex.get(suffix));
            }
        }
        // Token lookup only pays for itself if there is a token index;
        // tokenizing is one split of the URL.
        if (this.tokenIndex.size !== 0) {
            for (const token of urlTokens(req.url)) {
                collect(this.tokenIndex.get(token));
            }
        }
        collect(this.megaDomainRules);
        collect(this.alwaysByType.get(req.type));
        collect(this.alwaysRules);

        let winner = null;
        const matched = [];
        const modifyHeaders = [];
        for (const rule of candidates) {
            if (!rule.matches(req)) { continue; }
            matched.push(rule);
            if (rule.action === 'modifyHeaders') {
                modifyHeaders.push(rule);
                continue;
            }
            if (winner === null ||
                rule.priority > winner.priority ||
                (rule.priority === winner.priority &&
                 (ACTION_RANK[rule.action] ?? 0) >
                 (ACTION_RANK[winner.action] ?? 0))) {
                winner = rule;
            }
        }
        if (modifyHeaders.length !== 0) {
            this.log(`modifyHeaders skipped (${modifyHeaders.length} rule(s)) for ${req.url}`);
        }
        if (winner === null) {
            return { action: 'allow', rule: null, redirectUrl: null, matched, modifyHeaders, candidates: candidates.length };
        }
        let redirectUrl = null;
        if (winner.action === 'redirect' || winner.action === 'upgradeScheme') {
            redirectUrl = winner.action === 'upgradeScheme'
                ? req.url.replace(/^http:/i, 'https:')
                : resolveRedirect(winner, req, this.getExtensionURL);
            if (!redirectUrl || redirectUrl === req.url) {
                // Unresolvable / no-op redirect degrades to block for
                // subresources (the resource was meant to be neutralized)
                // and to allow for main_frame (never trap navigation).
                const action = req.type === 'main_frame' ? 'allow' : 'block';
                return { action, rule: winner, redirectUrl: null, matched, modifyHeaders, candidates: candidates.length };
            }
            return { action: 'redirect', rule: winner, redirectUrl, matched, modifyHeaders, candidates: candidates.length };
        }
        return {
            action: winner.action, // block | allow | allowAllRequests
            rule: winner,
            redirectUrl: null,
            matched,
            modifyHeaders,
            candidates: candidates.length,
        };
    }
}

/******************************************************************************/
/* Storage-format helpers (shapes discovered in the shipped xpi)              */
/******************************************************************************/

// manifest.declarative_net_request.rule_resources + storage
// rulesetConfig.enabledRulesets (config.js / ruleset-manager.js).
// rulesetConfig.enabledRulesets is authoritative once non-empty (it is what
// background.js passes to enableRulesets()); before first run it is [] and
// the manifest enabled:true defaults apply.
export function resolveEnabledRulesets(manifest, rulesetConfig) {
    const resources = manifest?.declarative_net_request?.rule_resources ?? [];
    const known = new Map(resources.map(r => [r.id, r]));
    const stored = rulesetConfig?.enabledRulesets;
    if (Array.isArray(stored) && stored.length !== 0) {
        return stored.filter(id => known.has(id)).map(id => known.get(id));
    }
    return resources.filter(r => r.enabled === true);
}

// storage filteringModeDetails: { none: [], basic: [], optimal: ['all-urls'],
// complete: [] } (mode-manager.js). Network blocking is identical for
// basic/optimal/complete (they differ in cosmetic/scriptlet injection), so
// for webRequest only MODE_NONE matters -- but resolve the real level so
// callers/logging see the truth. Mirrors lookupFilteringMode() incl. the
// descendant-hostname and 'all-urls' default rules.
export const MODE_NONE = 0;
export const MODE_BASIC = 1;
export const MODE_OPTIMAL = 2;
export const MODE_COMPLETE = 3;

export function lookupFilteringMode(details, hostname) {
    const sets = {
        none: new Set(details?.none ?? []),
        basic: new Set(details?.basic ?? []),
        optimal: new Set(details?.optimal ?? []),
        complete: new Set(details?.complete ?? []),
    };
    const levels = [
        [sets.none, MODE_NONE],
        [sets.basic, MODE_BASIC],
        [sets.optimal, MODE_OPTIMAL],
        [sets.complete, MODE_COMPLETE],
    ];
    if (hostname && hostname !== 'all-urls') {
        for (const [set, level] of levels) {
            if (set.has(hostname)) { return level; }
            if (!set.has('all-urls') && suffixInSet(hostname, set)) {
                return level;
            }
        }
    }
    for (const [set, level] of levels) {
        if (set.has('all-urls')) { return level; }
    }
    return MODE_BASIC;
}
