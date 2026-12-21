/*******************************************************************************

    uBlock Origin Lite - a comprehensive, MV3-compliant content blocker
    Copyright (C) 2014-present Raymond Hill

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see {http://www.gnu.org/licenses/}.

    Home: https://github.com/gorhill/uBlock

*/

// ruleset: brave-unbreak

// Important!
// Isolate from global scope

// Start of local scope
(function uBOL_scriptlets($SECRET_ID$) {

/******************************************************************************/

const scriptletGlobals = self[$SECRET_ID$];

if ( scriptletGlobals.origins.length === 0 ) { return; }

/******************************************************************************/

const $hasHostnames$ = true;
const $hasEntities$ = true;
const $hasAncestors$ = false;
const $hasRegexes$ = false;

/******************************************************************************/

const todo = new Set();

if ( $hasHostnames$ ) {
    const scriptletHostnames = /* 321 */ ["ak.sv","yts.mx","anix.ac","anix.to","anix.vc","dlhd.so","dlhd.sx","dood.wf","kaas.ro","kaas.to","kwik.si","movi.pk","veev.to","bunkr.si","cineb.rs","jav.guru","klz9.com","megaf.cc","mgeko.cc","poop.run","sflix.to","4anime.gg","apl332.me","apl337.me","apl351.me","cineby.ru","cinego.tv","crichd.bi","doods.pro","dwish.pro","elixx.xyz","hitomi.la","jcrew.com","live9.pro","mcloud.bz","mlbbox.me","nbabox.me","pornhub.*","sflix2.to","tube8.com","vidco.pro","vidsrc.cc","vipbox.lc","viprow.nu","webtor.io","zpjid.com","1stream.eu","alions.pro","aniwave.to","anroll.net","cuevana.is","doood.site","flixhub.co","gopst.link","hdfilme.my","hianime.to","hydrahd.me","ibotta.com","masa49.com","mycima.vin","popcdn.day","s3taku.com","snowmtl.ru","sxyprn.com","sxyprn.net","usgate.xyz","vidsrc.net","vidsrc.top","xasiat.com","161.97.70.5","9animetv.to","arlive.shop","bigwarp.art","crvsport.ru","cuervotv.me","cuevana.biz","filemoon.nl","fmoviesz.la","hdtodayz.to","hexload.com","hianimez.to","hocast4.com","javclan.com","jkanime.net","kerapoxy.cc","lol-foot.ru","misshit.top","myflixer.gs","pornhub.com","redtube.com","simpcity.su","storyy.shop","streamed.su","thedaddy.to","topembed.pw","tv1337.buzz","tvableon.me","twitter.com","vid142.site","vid41c.site","vipboxtv.sk","vixcloud.co","vkprime.com","xgroovy.com","zonatmo.com","1azayf9w.xyz","81u6xl9d.xyz","abysscdn.com","alphatron.tv","animeflv.net","animeland.tv","animexin.dev","autoembed.cc","codesnse.com","coolrea.link","datanodes.to","flixmomo.com","flstv.online","focus4ca.com","foxtrend.net","getemoji.com","godzcast.com","godzlive.com","mangabat.com","movies4us.co","myflixerz.to","netmovies.to","neymartv.net","pepepeyo.xyz","reddithd.lol","s2watch.link","sportea.link","tutlehd4.xyz","tv247365.net","vid2a41.site","vid2faf.site","visortmo.com","vvid30c.site","wideiptv.top","xhamster.com","zvision.link","111movies.net","1qwebplay.xyz","4kwebplay.xyz","4stream.watch","9anime.org.lv","animeunity.to","aniwatchtv.to","aparttent.com","bolly4u.promo","bollyflix.how","c8365730d4.nl","camspider.com","cloutgist.com","cricfree.live","cricplay2.xyz","cricstream.me","davidstea.com","fastreams.com","gogoanimes.fi","hdcast123.com","listeamed.net","lolcalhost.ru","manhuatop.org","manhwatop.com","maxstream.org","mmastreams.me","movies4u.food","mp4upload.com","shahidd4u.net","sportshub.fan","sportsnest.co","stream23.live","streambtw.com","streameast.gd","streamtp1.com","streamwish.to","techclips.net","tv247365.info","tv247365.link","ufckhabib.com","vegamovies.st","vstream.store","wwwstream.pro","xsportbox.com","yellswsa.site","animesaturn.cx","cdnplaypro.com","cracksports.me","crichdplays.ru","dotmovies.guru","embedstream.me","emturbovid.com","gdmirrorbot.nl","gogoanimes.org","megacloud.blog","methstreams.to","omegascans.org","pelismkvhd.com","poscitechs.lol","primasport.one","rapid-cloud.co","shazysport.xyz","streamruby.com","streams.center","vidplay.online","worldsports.me","yomucomics.com","zizicoi.online","antenasport.org","antenasport.top","bestsolaris.com","brownheaven.net","buffstreams.app","cloudnestra.com","cloudy.upns.one","computerbase.de","couchtuner.show","crunchyroll.com","embedstreams.me","firstthings.com","fiveyardlab.com","flamecomics.xyz","flowermanga.net","forex4news.info","generalpill.net","givemereddit.eu","go-streamer.net","ilovetoplay.xyz","jwplayerhls.com","kickassanime.mx","linecrystal.com","livestreames.us","mangakatana.com","movies2watch.tv","o2tvseries4.com","paltrypaste.com","pandamovies.org","poscitechs.shop","rugbystreams.me","socceronline.me","sons-stream.com","sportsonline.si","streamhd247.pro","subtitlecat.com","tennisonline.me","topstreams.info","tvsportslive.fr","valhallas.click","videograbber.cc","vidhideplus.com","watchseries8.to","absentescape.net","antennasports.ru","chapmanganato.to","crackstreams.app","daddy-stream.xyz","epicplayplay.cfd","forgepattern.net","hanatyury.online","kickassanimes.io","live.redditf.xyz","mylivestream.pro","nativesurge.info","olympuscomic.com","play.frembed.lol","popcornfilmz.com","rojadirecta1.net","rule34hentai.net","smartermuver.com","speci4leagle.com","sportshub.stream","streambucket.net","streamexpert.pro","streamingnow.mov","stronstream.shop","techonthenet.com","vidstreaming.xyz","viwlivehdplay.ru","vsichkifilmi.net","ziggo-gratis.com","ziggogratis.shop","bunniescdn.online","chapmanganelo.com","cookiewebplay.xyz","dynamicsupply.net","euro2024direct.ru","gamehdlive.online","lewblivehdplay.ru","multimovies.cloud","snapinsta.monster","streamblasters.pm","streamingunity.to","super-sports.shop","vacantseats.click","bizz-streams2u.xyz","brjogostorrent.net","cnnespanol.cnn.com","extremosports.club","livefootball24.com","readcomiconline.li","stylisheleg4nt.com","thejakartapost.com","choosingnothing.com","daddylivestream.xyz","footballstreams.lol","freestreams-live.my","live.esportivos.fun","live.esportivos.one","sports-stream.click","tube.perverzija.com","designeroccasion.com","loriwithinfamily.com","sandratableother.com","viaplaysports.online","librarywhispering.com","live.esportivos.click","polovniautomobili.com","totalsportek.football","whisperingauroras.com","file-zz40pd56-embed.com"];
    const collectArglistRefIndices = (out, hn, r) => {
        let l = 0, i = 0, d = 0;
        let candidate = '';
        while ( l < r ) {
            i = l + r >>> 1;
            candidate = scriptletHostnames[i];
            d = hn.length - candidate.length;
            if ( d === 0 ) {
                if ( hn === candidate ) {
                    out.add(i); break;
                }
                d = hn < candidate ? -1 : 1;
            }
            if ( d < 0 ) {
                r = i;
            } else {
                l = i + 1;
            }
        }
        return i + 1;
    };
    const indicesFromHostname = (out, hnDetails, suffix = '') => {
        if ( hnDetails.hns.length === 0 ) { return; }
        let r = scriptletHostnames.length;
        for ( const hn of hnDetails.hns ) {
            r = collectArglistRefIndices(out, `${hn}${suffix}`, r);
        }
        if ( $hasEntities$ ) {
            let r = scriptletHostnames.length;
            for ( const en of hnDetails.ens ) {
                r = collectArglistRefIndices(out, `${en}${suffix}`, r);
            }
        }
    };
    const todoIndices = new Set();
    indicesFromHostname(todoIndices, scriptletGlobals.origins[0]);
    if ( $hasAncestors$ ) {
        for ( const entry of scriptletGlobals.origins ) {
            if ( entry.i === 0 ) { continue; }
            indicesFromHostname(todoIndices, entry, '>>');
        }
    }
    // Collect arglist references
    if ( todoIndices.size ) {
        const arglistRefs = /* 321 */ ["18","18,19,21","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","6","18","18","18","18","8","18","18","18","18","19,20","19,20","18","18","18","18","18","18","18","18","18","18","18","18","18","15","18","18","18","18","18","18","18","18","18","18","17","9","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","2,3,4","18","18","19,20","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","10","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","12","18","18","18","18","15","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","-15","18","5","18","1","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","7","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","18","13","18","18","11,18","18","16","18","18","18","18","18","18","18","18","18","18","18","18","18","18","15","18","18","18"];
        for ( const i of todoIndices ) {
            for ( const ref of JSON.parse(`[${arglistRefs[i]}]`) ) {
                todo.add(ref);
            }
        }
    }
}

if ( $hasRegexes$ ) {
    const scriptletFromRegexes = /* 0 */ [];
    const { hns, path } = scriptletGlobals.origins[0];
    for ( let i = 0, n = scriptletFromRegexes.length; i < n; i += 2 ) {
        const { needle, hn, pn } = scriptletFromRegexes[i+0];
        let rehn, repn;
        for ( const target of hns ) {
            if ( target.includes(needle) === false ) { continue; }
            if ( rehn === undefined ) { rehn = new RegExp(hn); }
            if ( rehn.test(target) === false ) { continue; }
            if ( pn && path ) {
                if ( repn === undefined ) { repn = new RegExp(pn); }
                if ( repn.test(path) === false ) { continue; }
            }
            for ( const ref of JSON.parse(`[${scriptletFromRegexes[i+1]}]`) ) {
                todo.add(ref);
            }
        }
    }
}

// Execute scriptlets
if ( todo.size && todo.has(0) === false ) {
    const arglists = /* 22 */ ["","8,0,1","9,2","9,3","9,4","5,5,6","9,7","8,8,1","13,9,10","1,11,12","15,13,1","1,11,14","5,15,16","1,11,17","13,18,19","13,20,21,22","13,23,24,22","1,11,25","1,11,26","1,11,27","1,11,28","1,11,29"];
    const args = /* 30 */ ["pum_popup_14631_page_views","1","d_prefs","twid","personalization_id","/_evidon_consent_ls_\\d+/","$remove$","dns_cookie","sabl","hasAdAlert","header","script","isadb","fs.adb.dis","checkAdsBlocked","adblockNoticePermaDismiss","true","location.replace","consent-dialog-open","body","async-hide","","stay","tjp-single__content-ads","div","adManager","break;case $.","/h=decodeURIComponent|popundersPerIP/",";}}};break;case $.","document.write"];
    const { functionRefs } = scriptletGlobals;
    for ( const ref of todo ) {
        if ( ref < 0 ) { continue; }
        if ( todo.has(~ref) ) { continue; }
        const arglist = JSON.parse(`[${arglists[ref]}]`);
        const fn = functionRefs[arglist[0]];
        try { fn(...arglist.slice(1).map(a => args[a])); }
        catch { }
    }
}

/******************************************************************************/

// End of local scope
})("296f3e23-7013-4140-8ea1-c2ccd4b26ab7");

void 0;
