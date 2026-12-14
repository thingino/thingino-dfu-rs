/**
 * Thingino Web Flasher — Application Logic
 *
 * Drives the tdfu-wasm engine through ./tdfu.js and manages the UI state
 * machine. Every engine call is a plain promise, so there is no module mutex
 * and no staging a transfer through a virtual filesystem: the bytes go in and
 * come back as Uint8Arrays.
 */

import * as tdfu from './tdfu.js';
import { RemoteClient } from './remote.js';
import { DEFAULT_BRANCH, groupByBranch, menuBranchOf, releaseLabel } from './releases.js';
import { injectOverlay, overlayFilesFor } from './inject.js';

/* ------------------------------------------------------------------ */
/*  State                                                              */
/* ------------------------------------------------------------------ */

var tdfuReady = false;
var currentState = 'idle';
var firmwareData = null;
var firmwareFileName = '';
var detectedVariantName = '';
var detectedChip = '';        /* the chip as detected ("T31ZX"); '' until a bootrom answered */

/* The engine's handle for the device we are working on. Null when nothing is
 * attached. The local path used to pass a bare 0 to every C entry point, which
 * was only ever right because the shim held one device.
 *
 * What the engine promises: an id names one USBDevice *object* for as long as
 * the page holds it, and nothing more. It is NOT stable across a
 * re-enumeration - Chromium's USBDevice objects are keyed by a per-connection
 * guid, so the gadget that comes back after a bootstrap is a new object and the
 * engine interns it as a new id. The old id then names a dead handle that will
 * never work again. So every place a device re-enumerates re-discovers and takes
 * the id from the fresh DeviceInfo, and drops this one first. */
var deviceId = null;

/* Optional user-supplied DFU bootloader (Advanced area). When BOTH are set, the
 * next DFU Bootstrap uses these instead of the bundled images and skips SoC
 * detection. Each is { name: string, data: Uint8Array } or null. */
var customSpl = null;
var customUboot = null;

/* Backend: 'dfu' (default) drives the on-device U-Boot DFU gadget; 'remote'
 * proxies to a dfu-remote daemon. Persisted across reloads. */
var backendMode = localStorage.getItem('tdfu_backend') || 'dfu';
var inDfuMode = false; /* connected device is a U-Boot DFU gadget */

/* Remote daemon backend state. The transport is fetch(), not WebSocket; see the
 * header of remote.js for why. */
var remoteClient = null;
var remoteDevices = [];
var selectedRemoteIndex = 0;
var remoteUrl = localStorage.getItem('tdfu_remote_url') || '';
var remoteToken = localStorage.getItem('tdfu_remote_token') || '';

/* Verbose [DEBUG]/[shim] diagnostics are gated behind ?debug in the URL. The
 * shim reads window.__tdfu_debug; the C side is toggled via tdfu_web_set_debug()
 * once the module loads. Normal info/warn/error always show. */
var debugEnabled = localStorage.getItem('tdfu_debug') === '1' ||
    new URLSearchParams(location.search).has('debug') || /\bdebug\b/.test(location.hash);
window.__tdfu_debug = debugEnabled;

/* Read the flash back and compare after every write (opt-in; roughly doubles
 * flash time). Applies to both the DFU and remote backends. */
var verifyAfterWrite = localStorage.getItem('tdfu_verify') === '1';

/* Reboot the SoC after a successful write (opt-in). Fires the loader's "reboot"
 * alt via whichever backend flashed, so the box boots into what was flashed. */
var rebootAfterWrite = localStorage.getItem('tdfu_reboot') === '1';

/* Surface the Advanced (custom SPL/U-Boot) panel in the main view. Opt-in: the
 * bundled loaders are correct for every supported SoC, so this is an expert
 * escape hatch rather than a normal step. */
var advancedEnabled = localStorage.getItem('tdfu_advanced') === '1';

/* Surface the "Flash a prebuilt thingino release" panel in the main view. Opt-in,
 * so the default view stays a plain flash-the-file-I-picked flow. */
var releasesEnabled = localStorage.getItem('tdfu_releases') === '1';

/* Surface the "Pre-configure" panel (Wi-Fi / SSH / arbitrary overlay files) in the
 * main view. Opt-in, off by default — it's a power-user step. */
var injectEnabled = localStorage.getItem('tdfu_inject') === '1';

/* ------------------------------------------------------------------ */
/*  Logging                                                            */
/* ------------------------------------------------------------------ */

/* One engine or daemon rejection, as a line for the log panel.
 *
 * The seam's rejection value is an Error carrying `message` and `kind`:
 * the message is tdfu-core's own wording and the kind is the
 * error variant's name, which is the only part stable enough for an operator to
 * look up or quote. The C had neither - it had an int code it turned into prose
 * at the call site - so showing the kind is a deliberate divergence, and a cheap
 * one: "device 0 is not in DFU mode [NotDfu]" says what failed and what class of
 * thing it was.
 *
 * Anything else that reaches a catch (a TypeError from the page's own code, a
 * bare string) still has to read as something, so fall back to what the value
 * can give rather than printing "undefined". */
function failureText(e) {
    if (!e) return 'unknown error';
    var msg = e.message || String(e);
    return e.kind ? msg + ' [' + e.kind + ']' : msg;
}

function log(msg, level) {
    level = level || 'info';
    if (level === 'debug' && !debugEnabled) return; // gated by the debug toggle
    var el = document.getElementById('log');
    var line = document.createElement('div');
    line.className = level;
    line.textContent = msg;
    el.appendChild(line);
    el.scrollTop = el.scrollHeight;
}

/* ------------------------------------------------------------------ */
/*  Progress                                                           */
/* ------------------------------------------------------------------ */

function showProgress(percent, label) {
    var container = document.getElementById('progress');
    container.classList.remove('d-none');
    var fill = document.getElementById('progress-fill');
    fill.classList.remove('progress-bar-striped', 'progress-bar-animated');
    fill.style.width = percent + '%';
    document.getElementById('progress-label').textContent = label || '';
}

/* Indeterminate progress (moving stripes) for operations whose total length the
 * browser can't know up front - e.g. a DFU upload, where the device decides how
 * much to send. The live byte count from the C side fills in the label. */
function showProgressBusy(label) {
    var container = document.getElementById('progress');
    container.classList.remove('d-none');
    var fill = document.getElementById('progress-fill');
    fill.classList.add('progress-bar-striped', 'progress-bar-animated');
    fill.style.width = '100%';
    document.getElementById('progress-label').textContent = label || '';
}

function hideProgress() {
    document.getElementById('progress').classList.add('d-none');
}

/* Runtime counterpart to data-i18n, for strings built in JS (dropdown options,
 * status lines) that I18N.apply() cannot reach. t() resolves against the current
 * language, falling back to English then to the key. */
function t(key, params) {
    return window.I18N ? I18N.t(key, params) : key;
}

/* Hex SHA-256 of a byte buffer via Web Crypto (available in the secure context
 * the flasher runs in). */
async function sha256Hex(data) {
    var digest = await crypto.subtle.digest('SHA-256', data);
    var bytes = new Uint8Array(digest);
    var hex = '';
    for (var i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return hex;
}

/* Log "SHA256: ..." for a just-saved buffer; quietly skip if unavailable. */
async function logSha256(data) {
    try {
        log('SHA256: ' + await sha256Hex(data));
    } catch (e) {
        console.warn('sha256 failed', e);
    }
}

/* Unique dump filename matching the Android app: firmware_<SOC>_<yyyyMMdd_HHmm>.bin */
function readFilename() {
    var soc = (detectedVariantName || '').toUpperCase() || 'DFU';
    var d = new Date();
    var p = function(n) { return String(n).padStart(2, '0'); };
    var ts = '' + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '_' + p(d.getHours()) + p(d.getMinutes());
    return 'firmware_' + soc + '_' + ts + '.bin';
}

/* ------------------------------------------------------------------ */
/*  UI State                                                           */
/* ------------------------------------------------------------------ */

function setState(state) {
    currentState = state;
    var badge = document.getElementById('status-badge');

    var labels = {
        idle: ['Idle', 'secondary'],
        connecting: ['Connecting...', 'warning'],
        detecting: ['Detecting...', 'warning'],
        bootstrapping: ['Bootstrapping...', 'warning'],
        writing: ['Writing...', 'warning'],
        reading: ['Reading...', 'warning'],
        done: ['Ready', 'success'],
        error: ['Error', 'danger'],
    };
    var info = labels[state] || ['Unknown', 'secondary'];
    badge.textContent = info[0];
    badge.className = 'badge bg-' + info[1] + ' ms-auto';

    var busy = ['connecting', 'detecting', 'bootstrapping', 'writing', 'reading'].indexOf(state) !== -1;
    var warn = document.getElementById('op-warning');
    if (['bootstrapping', 'writing', 'reading'].indexOf(state) !== -1) {
        warn.classList.remove('d-none');
    } else {
        warn.classList.add('d-none');
    }
    // Enable actions based on the actual workflow, not just "a device exists":
    //  - DFU backend: a bootrom must be BOOTSTRAPPED into the U-Boot DFU gadget
    //    before Read/Write work, so only Bootstrap is live with a bootrom, and
    //    only Read/Write are live once we're in DFU mode.
    //  - Remote backend: the daemon owns the bootstrap/flash flow, so once a
    //    device is discovered, Bootstrap/Read/Write are all live.
    var hasDevice = state === 'done';
    var dfu = backendMode === 'dfu';
    // Bootstrap only acts on a bootrom (a108:c309); Read/Write only once the
    // device is the DFU gadget. DFU and remote both gate on inDfuMode.
    var canBoot = hasDevice && !busy && !inDfuMode;
    var canRW = hasDevice && !busy && inDfuMode;

    // Settings is gated like every other action: saving it can switch backend,
    // which resets the state machine and disconnects a live remote transfer
    // mid-flash. A disabled button emits no hover events, so the "wait" tooltip
    // goes on the wrapper span; the balloon (data-help) resolves it either way.
    var settingsBtn = document.getElementById('btn-settings');
    if (settingsBtn) settingsBtn.disabled = busy;
    var settingsWrap = document.getElementById('btn-settings-wrap');
    if (settingsWrap) {
        if (busy) settingsWrap.setAttribute('title', window.I18N ? I18N.t('title_settings_busy') : '');
        else settingsWrap.removeAttribute('title');
    }

    document.getElementById('btn-connect').disabled = busy;
    document.getElementById('btn-bootstrap').disabled = !canBoot;
    document.getElementById('btn-write').disabled = !canRW;
    document.getElementById('btn-read').disabled = !canRW;
    // Info/diag reads the eFuse on a bootrom device (same stage as Bootstrap);
    // it also stays live post-bootstrap when there's a cached readout to show.
    document.getElementById('btn-diag').disabled = !(canBoot || (lastDiagText && !busy));
    // The hidden ROM dump reads the same stage as Info, and only exists behind ?rom.
    var romBtn = document.getElementById('btn-rom');
    if (romBtn) romBtn.disabled = !canBoot;

    updateReleaseFlash();

    // Glow the single "next action" so it's obvious what to click. In local DFU
    // mode with a bootrom attached, that's Bootstrap. The remote flow sets its
    // own Read/Bootstrap glow after discover/bootstrap, so clear Read on every
    // state change here and let those re-apply it.
    setAttention('btn-bootstrap', canBoot && dfu);
    setAttention('btn-read', false);
}

/* Does this release asset belong to that SoC?
 *
 * The SoC is a whole underscore-separated field of the asset name
 * (thingino-<vendor>_<model>_<soc>_<sensor>_<wifi>.bin), so the delimiters are
 * part of the test: `_t31_` must not match a `t31x` image. An unknown SoC
 * matches everything, because there is then nothing to contradict - a DFU
 * gadget picked up without a bootrom detection is exactly that case. */
function assetFitsSoc(name, soc) {
    if (!soc) return true;
    return new RegExp('_' + soc + '[._]').test(String(name).toLowerCase());
}

/* The SoC field of an asset name, spelled as the engine's own variant table
 * spells it, or '' when no field of the name is a variant. Used only to say
 * what a refused image was built for. */
function assetSoc(name) {
    var fields = String(name).toLowerCase().replace(/\.bin$/, '').split('_');
    var known = tdfu.variantNames();
    for (var i = 0; i < fields.length; i++)
        if (known.indexOf(fields[i]) !== -1) return fields[i];
    return '';
}

/* Gate the release panel's Flash button. Unlike Write it does not require
 * inDfuMode - it is one-click by design and bootstraps a bootrom itself - but it
 * does require a device to actually be there, exactly like every other action.
 * hasDevice is state === 'done', which is true for a connected local USB device
 * and for a device discovered by the remote daemon, and false before either.
 *
 * It also requires the picked image to be built for the SoC that is attached.
 * A selection outlives the device it was made for: the list is filtered when it
 * is built, and a camera unplugged and replaced by another SoC leaves the old
 * image selected. Flashing it writes another SoC's U-Boot and DDR init. */
function updateReleaseFlash() {
    var btn = document.getElementById('rel-flash');
    if (!btn) return;
    var img = document.getElementById('rel-device');
    btn.disabled = !(currentState === 'done' && img && img.value &&
                     assetFitsSoc(img.value, detectedVariantName));
}

/* Rebuild the release picker against the device that is current now.
 *
 * The image list and the Flash button are only as good as the SoC they were
 * built against, and that SoC changes when a device is connected, detected,
 * bootstrapped, or picked on the daemon. Rebuilding at each of those points
 * drops a selection made for another camera instead of leaving it armed for
 * this one; nothing else re-runs the filter, so without this the panel keeps
 * showing the previous device's images. */
function releasesForCurrentDevice() {
    releaseChanged();
}

/* Toggle the pulsing "click me" glow on a button. */
function setAttention(id, on) {
    var el = document.getElementById(id);
    if (el) el.classList.toggle('btn-attention', !!on);
}

function showDeviceInfo(soc, stage, vid, pid) {
    document.getElementById('device-disconnected').classList.add('d-none');
    document.getElementById('device-info').classList.remove('d-none');
    document.getElementById('info-soc').textContent = soc || '—';
    document.getElementById('info-stage').textContent = stage || '—';
    document.getElementById('info-vidpid').textContent =
        '0x' + vid.toString(16).padStart(4, '0') + ':0x' + pid.toString(16).padStart(4, '0');
}

/* ------------------------------------------------------------------ */
/*  DFU loader images                                                  */
/* ------------------------------------------------------------------ */

/**
 * Fetch the DFU-capable stage 1 + U-Boot for a variant, as bytes.
 *
 * The engine takes the two images, both or neither, so the page
 * fetches them and hands them over - there is no virtual filesystem to stage
 * them through any more, and no C-side path resolution to keep in step.
 *
 * The directory is the variant's own name: the engine reports the loader name
 * (`Variant::loader_dir`), which is what these directories are called, so the
 * hand-kept JS map the C repo replaced with a `tdfu_web_dfu_dir` export has no
 * successor here - there is nothing left to map.
 */
async function fetchDfuLoaders(variant) {
    // stage1 is tpl.bin on the capped XBurst1 SoCs (T10/T20/T21/T30) and spl.bin
    // on the big-SPL SoCs. The choice is by what is published, never by family:
    // 28 of the 34 loader directories ship a tpl.bin, so a 404 here is the
    // ordinary answer for the other six and we fall through to spl.bin.
    var stage1Name = 'tpl.bin';
    var s1 = await fetch('firmware/dfu/' + variant + '/tpl.bin');
    if (!s1.ok) {
        stage1Name = 'spl.bin';
        s1 = await fetch('firmware/dfu/' + variant + '/spl.bin');
    }
    if (!s1.ok) {
        throw new Error('Failed to fetch dfu stage1 for ' + variant + ': ' + s1.status);
    }
    var stage1 = new Uint8Array(await s1.arrayBuffer());
    console.log('Loaded dfu stage1 ' + stage1Name + ': ' + stage1.length + ' bytes');

    var ub = await fetch('firmware/dfu/' + variant + '/uboot.bin');
    if (!ub.ok) {
        throw new Error('Failed to fetch firmware/dfu/' + variant + '/uboot.bin: ' + ub.status);
    }
    var uboot = new Uint8Array(await ub.arrayBuffer());
    console.log('Loaded dfu uboot.bin: ' + uboot.length + ' bytes');
    return { spl: stage1, uboot: uboot };
}

/* ------------------------------------------------------------------ */
/*  Device discovery helper                                            */
/* ------------------------------------------------------------------ */

/* A device's SoC, as far as it can be known at this stage.
 *
 * `info` is the engine's DeviceInfo, { id, vid, pid, stage, variant }, where
 * `stage` is classified from the descriptors rather than the PID - which is
 * what stops a DFU gadget sharing the bootrom's 0xC309 from being read as a
 * bootrom. Only a bootrom answers the three register reads; past that
 * the engine reports what it cached, or nothing. */
async function socNameFor(info) {
    if (info.stage !== 'bootrom') return { variant: info.variant || '', chip: '' };
    var d = await tdfu.detect(info.id);
    if (d.caveat) log(d.caveat, 'warn');
    return { variant: d.variant, chip: d.chip || '' };
}

/* What the device row shows for the SoC: the chip itself when detection named it
 * ("T31ZX"), else the loader variant, else the placeholder. The CLI's longer form
 * ("T31ZX (loader t31x, DDR2)") does not fit the row. */
function socLabel() {
    return detectedChip || (detectedVariantName ? detectedVariantName.toUpperCase() : '—');
}

/* ------------------------------------------------------------------ */
/*  Engine init                                                        */
/* ------------------------------------------------------------------ */

/* One log line from the engine. The level arrives with it, so there is no
 * prefix to sniff, and byte counts are not log lines any more - they come
 * through onEngineProgress as numbers. */
function routeEngineLog(text, level) {
    log(text, level || 'info');
}

/* The engine names its phases in plain words rather than the DFU protocol's (where an
 * "upload" moves bytes from the device to the host and a "download" the other way);
 * the bar keeps the fuller labels the shipped flasher used, and a phase not listed
 * here shows as its own name. */
var PHASE_LABELS = {
    'reading': 'Reading flash via DFU...',
    'writing': 'Writing flash via DFU...',
    'finishing': 'Finishing the write via DFU...',
    'verifying': 'Verifying flash via DFU...',
    'erasing': 'Erasing flash via DFU...',
    'stage1': 'USB-booting U-Boot (DFU)...',
    'u-boot': 'USB-booting U-Boot (DFU)...'
};

/* One progress frame from the engine: the phase it is in, bytes done, and the
 * total when there is one. A whole-chip read ends on a short block, so it has
 * no knowable total, and draws the striped bar with a live byte
 * count instead of a percentage. */
function onEngineProgress(phase, done, total) {
    var mb = (done / 1048576).toFixed(1);
    var label = (PHASE_LABELS[phase] || phase) + ' ' + mb +
        (total ? ' / ' + (total / 1048576).toFixed(1) : '') + ' MB';
    // The striped bar for the whole operation, as the shipped page drew it. An
    // operation is several phases (stage 1 then U-Boot, a write then its verify), and
    // a percentage per phase runs the bar to the end and back to the start for each
    // one, so the bar stays the one the page always had. The count in the label is
    // what the engine adds. Completion sets 100% ("Read complete", ...).
    showProgressBusy(label);
}

async function initEngine() {
    console.log('Loading the flasher engine...');

    try {
        var banner = await tdfu.initTdfu({ log: routeEngineLog, progress: onEngineProgress });

        // Verbose engine diagnostics, off unless the Settings toggle is on.
        if (debugEnabled) {
            tdfu.setDebug(true);
            log('Debug logging enabled', 'debug');
        }

        tdfuReady = true;

        // The engine's banner already carries its version and the commit it was
        // built from, and the page bundle is content-hashed beside it, so the
        // two cannot drift the way the fixed-name glue could. __GIT_SHA__ is the
        // fallback that still identifies the page when the engine did not load.
        var verEl = document.getElementById('version-num');
        if (verEl) verEl.textContent = 'v' + banner;

        log('Ready — click Connect Device to begin');
        // Nothing on initial load: auto-attach happens ONLY via the USB 'connect'
        // event (re-enumeration / hotplug of an already-authorized device).
    } catch (e) {
        log('Failed to initialize — check console for details', 'error');
        var el = document.getElementById('version-num');
        var sha = typeof __GIT_SHA__ !== 'undefined' ? __GIT_SHA__ : 'dev';
        if (el) el.textContent = 'page ' + sha + ', no engine';
        console.error(e);
    }
}

/* ------------------------------------------------------------------ */
/*  Connect Device                                                     */
/* ------------------------------------------------------------------ */

async function connectDevice() {
    lastDiagText = null; // fresh session: drop any cached Info from a prior device
    if (backendMode === 'remote') return doRemoteConnect();
    if (!tdfuReady) {
        log('Engine not ready', 'warn');
        return;
    }

    setState('connecting');
    setAttention('btn-connect', false); // user is acting on the prompt
    log('Requesting USB device...');

    try {
        // The chooser and its Ingenic filters (bootrom, firmware and the DFU
        // gadget, so re-enumeration keeps the grant) belong to the engine now.
        // It resolves null when the user dismisses the chooser.
        var info = await tdfu.requestDevice();
        if (!info) {
            log('No device selected', 'warn');
            setState('idle');
            return;
        }

        console.log('Device selected: VID=0x' + info.vid.toString(16) +
            ' PID=0x' + info.pid.toString(16) + ' (' + info.stage + ')');
        deviceId = info.id;

        // A U-Boot DFU gadget is ready to flash directly. It is recognised by its
        // DFU interface, never by a PID: the gadget was re-PID'd to the bootrom's
        // 0xC309 in 2026-07, so both stages of a flash share one VID:PID and only
        // the descriptors tell them apart.
        if (info.stage === 'dfu') {
            inDfuMode = true;
            showDeviceInfo(socLabel(), 'U-Boot DFU',
                       info.vid, info.pid);
            log('Device in U-Boot DFU mode — ready (Write to flash, Read to dump).');
            setState('done');
            releasesForCurrentDevice();
            return;
        }
        inDfuMode = false;

        setState('detecting');

        // The bootrom magic can't distinguish every SoC (e.g. the T32 reports the
        // same "T31V" as the T31), so a bootrom device gets the three register
        // reads and whatever caveat they come with.
        var probed = await socNameFor(info);
        detectedVariantName = probed.variant;
        detectedChip = probed.chip;

        var stageName = info.stage === 'bootrom' ? 'Bootrom' : 'Firmware';
        var soc = socLabel();
        showDeviceInfo(soc, stageName, info.vid, info.pid);
        log('Detected: ' + soc + ' (' + stageName + ')');

        setState('done');
        releasesForCurrentDevice();
    } catch (e) {
        log('Connection error: ' + failureText(e), 'error');
        console.error(e);
        setState('error');
    }
}

/* Attach a device we ALREADY have permission for, with no chooser and no user
 * gesture. Driven by the USB 'connect' event, and by nothing else: there is no
 * sweep at load, because a device that is already present when the page opens
 * was not re-enumerated and the user has not asked for anything yet.
 *
 * This is what removes the manual re-pick after a bootstrap: the bootrom and the
 * DFU gadget share one VID:PID (a108:c309), so the grant the user gave the
 * bootrom still covers the gadget that replaces it, and when the device
 * re-enumerates the 'connect' event fires and we wire it up automatically. The
 * very first authorization still needs one chooser click, because WebUSB will not
 * surface a device that is not present yet.
 *
 * Every await below can reject, and this one runs with no user waiting on a
 * promise: it is called from an event listener, so a rejection lands nowhere at
 * all unless it is caught here. It also sets 'detecting' before its first await,
 * and 'detecting' disables Connect, Bootstrap, Write, Read, Info and Settings -
 * so an uncaught rejection used to leave every control greyed and the log panel
 * silent. The C could not hit this: its discoverDevices() answered
 * null on a failure code rather than rejecting. */

async function autoAttachDevice(device) {
    if (!tdfuReady || !device) { log('autoAttach: not ready', 'debug'); return; }
    if (device.vendorId !== 0x601A && device.vendorId !== 0xA108) {
        log('autoAttach: ignoring non-Ingenic 0x' + device.vendorId.toString(16), 'debug');
        return;
    }
    /* Never hijack an operation in flight (read/write/bootstrap). 'error' is not
     * one: every catch in this file sets it after its await has already settled,
     * so nothing is running. The C skipped it too and left a failed page unable
     * to pick up a re-plug at all; here the next hotplug is exactly the retry the
     * user was told to make, so let it through. */
    if (currentState !== 'idle' && currentState !== 'done' && currentState !== 'error') {
        log('autoAttach: skipped, busy (' + currentState + ')', 'debug');
        return;
    }
    log('autoAttach: attaching 0x' + device.productId.toString(16) + ' (state ' + currentState + ')', 'debug');
    setAttention('btn-connect', false); // device is here; no manual re-pick needed

    setState('detecting');
    try {
        // The event carries a USBDevice; the engine's list is what we work from,
        // so find the arrival in it. Its id is a NEW id: a re-enumerated device
        // is a new USBDevice object, so the engine interns it as a new handle
        // and the id that named this camera before the bootstrap names nothing
        // now.
        //
        // Which of several matching entries is the arrival is decided by the id,
        // never by where it sits in the list. The engine interns by object
        // identity and appends, so an object it has not seen before - which a
        // re-enumerated device always is - carries the largest id of any entry
        // that matches. getDevices() order is the browser's and says nothing
        // about arrival, so with two authorized cameras of one model the last
        // list element is the other camera as often as it is this one, and every
        // later Bootstrap, Write and Read in the session would go to it.
        var all = await tdfu.discover();
        var matches = all.filter(function (d) {
            return d.vid === device.vendorId && d.pid === device.productId;
        });
        var info = matches.length
            ? matches.reduce(function (best, d) { return d.id > best.id ? d : best; })
            : null;
        if (!info) { log('autoAttach: the engine does not see it', 'debug'); setState('idle'); return; }
        deviceId = info.id;

        if (info.stage === 'dfu') {
            inDfuMode = true;
            showDeviceInfo(socLabel(), 'U-Boot DFU',
                           info.vid, info.pid);
            log('Device reconnected in U-Boot DFU mode — ready (no re-pick needed).');
            setState('done');
            releasesForCurrentDevice();
            return;
        }

        // Bootrom / firmware stage: probe and show what it is.
        inDfuMode = false;
        var probed = await socNameFor(info);
        detectedVariantName = probed.variant;
        detectedChip = probed.chip;
        var stageName = info.stage === 'bootrom' ? 'Bootrom' : 'Firmware';
        var soc = socLabel();
        showDeviceInfo(soc, stageName, info.vid, info.pid);
        log('Detected: ' + soc + ' (' + stageName + ')');
        setState('done');
        releasesForCurrentDevice();
    } catch (e) {
        // Say what happened and hand the controls back. Connect is live in
        // 'error', so the manual pick is one click away.
        log('Auto-attach failed: ' + failureText(e), 'error');
        log('Click Connect Device to pick it by hand.', 'warn');
        console.error(e);
        setState('error');
    }
}

/* ------------------------------------------------------------------ */
/*  Bootstrap                                                          */
/* ------------------------------------------------------------------ */

/* An engine that failed to load leaves these three buttons doing nothing. Say so
 * rather than returning in silence: connectDevice already did, and
 * the footer reads "page <sha>, no engine", but a button that no-ops with an
 * empty log panel is indistinguishable from a hung one. Copied-verbatim silence
 * from the C, corrected here. */
async function doBootstrap() {
    if (backendMode === 'remote') return doRemoteBootstrap();
    if (!tdfuReady) { log('Engine not ready', 'warn'); return; }
    return doDfuBootstrap();
}

/* ------------------------------------------------------------------ */
/*  Write Firmware                                                     */
/* ------------------------------------------------------------------ */

function selectFirmware() {
    document.getElementById('firmware-file').click();
}

function firmwareSelected(input) {
    if (!input.files || !input.files[0]) return;

    var file = input.files[0];
    firmwareFileName = file.name;

    var reader = new FileReader();
    reader.onload = function(e) {
        firmwareData = new Uint8Array(e.target.result);
        var sizeMB = (firmwareData.length / (1024 * 1024)).toFixed(2);
        document.getElementById('file-info').textContent =
            firmwareFileName + ' (' + sizeMB + ' MB)';
        log('Firmware loaded: ' + firmwareFileName + ' (' + sizeMB + ' MB)');

        // Auto-start write if device is in firmware stage
        doWrite();
    };
    reader.readAsArrayBuffer(file);
}

async function doWrite() {
    if (!(await applyOverlayInjection())) return;   // abort if injection was requested but failed
    if (backendMode === 'remote') {
        if (firmwareData) return doRemoteWrite(firmwareData);
        log('Select a firmware file first', 'warn');
        return;
    }
    if (!tdfuReady) { log('Engine not ready', 'warn'); return; }
    if (!firmwareData) { log('Select a firmware file first', 'warn'); return; }
    return doDfuWrite();
}

/* If the user entered any pre-configuration (Wi-Fi, SSH key), bake the
 * corresponding files into the loaded image's overlay (client-side, in the
 * browser) before flashing. Returns false to abort the flash only when an
 * injection was requested but failed - so it's never silently dropped. */
async function applyOverlayInjection() {
    if (!firmwareData) return true;
    if (!injectEnabled) return true;   // Pre-configure is disabled in Settings
    var ssid = ((document.getElementById('wifi-ssid') || {}).value || '').trim();
    var psk = (document.getElementById('wifi-psk') || {}).value || '';
    var sshKey = (document.getElementById('ssh-key') || {}).value || '';
    /* Building the files can refuse: a passphrase carrying a character
     * wpa_supplicant.conf has no spelling for is an abort, not a truncation. */
    var files;
    try {
        files = overlayFilesFor({ ssid: ssid, psk: psk, sshKey: sshKey });
    } catch (e) {
        log('Overlay injection failed: ' + e.message);
        alert(t('wifi_inject_failed') + '\n\n' + e.message);
        return false;
    }

    // generic user-added files: each row is a target path + a local file
    var rows = document.querySelectorAll('#extra-files .xf-row');
    for (var i = 0; i < rows.length; i++) {
        var p = (rows[i].querySelector('.xf-path').value || '').trim();
        var f = rows[i].querySelector('.xf-file').files[0];
        if (!p && !f) continue;                       // untouched row - ignore
        if (!p || !f) {                               // half-filled - don't silently drop
            log('Overlay injection failed: each added file needs both a target path and a file.');
            alert(t('wifi_inject_failed') + '\n\n' + t('xf_incomplete'));
            return false;
        }
        files['/' + p.replace(/^\/+/, '')] = new Uint8Array(await f.arrayBuffer());
    }

    var names = Object.keys(files);
    if (!names.length) return true;
    try {
        log('Baking overlay files into the image (' + names.join(', ') + ')...');
        firmwareData = await injectOverlay(firmwareData, files);
        log('Overlay injected - flashing the customised image.');
        return true;
    } catch (e) {
        log('Overlay injection failed: ' + e.message);
        alert(t('wifi_inject_failed') + '\n\n' + e.message);
        return false;
    }
}

/* Append an empty "add a file" row (target path + file picker + remove button).
 * Placeholders/labels are set via t() so dynamically-added rows are localized. */
function addExtraFileRow() {
    var box = document.getElementById('extra-files');
    if (!box) return;
    var row = document.createElement('div');
    row.className = 'd-flex flex-wrap gap-2 mt-2 xf-row';
    var path = document.createElement('input');
    path.className = 'form-control form-control-sm xf-path';
    path.style.maxWidth = '16rem';
    path.setAttribute('autocomplete', 'off');
    path.placeholder = t('xf_path_ph');
    var file = document.createElement('input');
    file.type = 'file';
    file.className = 'form-control form-control-sm xf-file';
    file.style.maxWidth = '16rem';
    var del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn btn-sm btn-outline-danger xf-del';
    del.textContent = '×';
    del.title = t('xf_remove');
    del.onclick = function () { row.remove(); };
    row.append(path, file, del);
    box.appendChild(row);
    path.focus();
}

/* ------------------------------------------------------------------ */
/*  Read Firmware                                                      */
/* ------------------------------------------------------------------ */

async function doRead() {
    if (backendMode === 'remote') return doRemoteRead();
    if (!tdfuReady) { log('Engine not ready', 'warn'); return; }
    return doDfuRead();
}

/* ------------------------------------------------------------------ */
/*  Advanced: custom DFU bootloader (optional SPL + U-Boot upload)      */
/* ------------------------------------------------------------------ */

function toggleAdvanced(e) {
    if (e) e.preventDefault();
    var controls = document.getElementById('adv-controls');
    var chev = document.getElementById('adv-chevron');
    var hidden = controls.classList.toggle('d-none');
    if (chev) chev.className = hidden ? 'bi bi-chevron-right' : 'bi bi-chevron-down';
}

/* Flip a Select button between its idle (blue outline + file icon) and loaded
 * (solid green + check) look, so it's obvious which images are staged. */
function setSelectButtonLoaded(id, loaded) {
    var b = document.getElementById(id);
    if (!b) return;
    var icon = b.querySelector('i');
    if (loaded) {
        b.classList.remove('btn-outline-primary');
        b.classList.add('btn-success');
        if (icon) icon.className = 'bi bi-check-circle-fill me-1';
    } else {
        b.classList.remove('btn-success');
        b.classList.add('btn-outline-primary');
        if (icon) icon.className = 'bi bi-file-earmark-binary me-1';
    }
}

/* Read a chosen file into a { name, data } record and report it. */
function readCustomBootloaderFile(input, which) {
    if (!input.files || !input.files[0]) return;
    var file = input.files[0];
    var isSpl = which === 'spl';
    var infoId = isSpl ? 'custom-spl-info' : 'custom-uboot-info';
    var btnId = isSpl ? 'btn-sel-spl' : 'btn-sel-uboot';
    var label = isSpl ? 'SPL' : 'U-Boot';
    var reader = new FileReader();
    reader.onload = function(e) {
        var rec = { name: file.name, data: new Uint8Array(e.target.result) };
        if (isSpl) customSpl = rec; else customUboot = rec;
        document.getElementById(infoId).textContent =
            label + ': ' + file.name + ' (' + rec.data.length + ' bytes)';
        setSelectButtonLoaded(btnId, true);
        log('Custom ' + label + ' selected: ' + file.name + ' (' + rec.data.length + ' bytes)');
        if (customSpl && customUboot)
            log('Custom SPL + U-Boot ready — next Bootstrap will use them.', 'warn');
    };
    reader.readAsArrayBuffer(file);
}

function customSplSelected(input) { readCustomBootloaderFile(input, 'spl'); }
function customUbootSelected(input) { readCustomBootloaderFile(input, 'uboot'); }

function clearCustomBootloader() {
    customSpl = null;
    customUboot = null;
    document.getElementById('custom-spl-info').textContent = 'SPL: bundled';
    document.getElementById('custom-uboot-info').textContent = 'U-Boot: bundled';
    document.getElementById('custom-spl-file').value = '';
    document.getElementById('custom-uboot-file').value = '';
    setSelectButtonLoaded('btn-sel-spl', false);
    setSelectButtonLoaded('btn-sel-uboot', false);
    log('Custom bootloader cleared — using bundled DFU U-Boot.');
}

/* ------------------------------------------------------------------ */
/*  DFU backend flows (default)                                        */
/* ------------------------------------------------------------------ */

async function doDfuBootstrap() {
    var custom = !!(customSpl && customUboot);
    if (deviceId === null) { log('Connect a device in bootrom mode first', 'warn'); return; }
    if (!detectedVariantName && !custom) { log('Connect a device in bootrom mode first', 'warn'); return; }
    setState('bootstrapping');
    showProgress(10, custom ? 'Loading custom U-Boot...' : 'Loading DFU U-Boot...');
    log(custom ? 'DFU bootstrap with custom SPL + U-Boot...'
               : 'DFU bootstrap for ' + detectedVariantName.toUpperCase() + '...');
    try {
        // Both images or neither: the custom pair when the Advanced
        // panel has one loaded, otherwise the bundled pair for this SoC.
        var images = custom
            ? { spl: customSpl.data, uboot: customUboot.data }
            : await fetchDfuLoaders(detectedVariantName);
        showProgress(40, custom ? 'USB-booting custom U-Boot (DFU)...' : 'USB-booting U-Boot (DFU)...');
        await tdfu.bootstrap(deviceId, {
            variant: custom ? undefined : detectedVariantName,
            spl: images.spl,
            uboot: images.uboot,
        });
        showProgress(100, 'U-Boot DFU running');
        /* The bootrom is gone and its id with it: the gadget enumerates as a new
         * USBDevice, so the engine issues a new id for it. Drop this
         * one now rather than carrying a dead handle through the wait - the
         * 'connect' listener's discover() below is what supplies the new one. */
        deviceId = null;
        log('Device is re-enumerating as a U-Boot DFU gadget.');
        log('First time: click Connect and pick "USB download gadget" once. After that it reconnects automatically.', 'warn');
        setTimeout(hideProgress, 1500);
        document.getElementById('device-info').classList.add('d-none');
        document.getElementById('device-disconnected').classList.remove('d-none');
        setState('idle');
        releasesForCurrentDevice();
        // Auto-attach happens via the USB 'connect' event when the gadget
        // enumerates (only if it was authorized before). One-shot (NOT a poll):
        // if it hasn't auto-attached within a few seconds, the gadget isn't
        // authorized yet, so glow Connect to prompt the one-time manual pick.
        setTimeout(function() {
            if (currentState === 'idle' && !inDfuMode) setAttention('btn-connect', true);
        }, 3000);
    } catch (e) {
        log('DFU bootstrap error: ' + failureText(e), 'error');
        console.error(e); hideProgress(); setState('error');
    }
}

async function doDfuRead() {
    if (!inDfuMode) { log('Not a DFU device — bootstrap into DFU mode first', 'warn'); return; }
    setState('reading');
    showProgressBusy('Reading flash via DFU...');
    log('Reading flash via DFU...');
    try {
        // No size: the whole alt. A DFU upload ends on a short block, so the
        // engine reports bytes with no total and the bar stays indeterminate.
        var data = await tdfu.read(deviceId, {});
        log('Read ' + data.length + ' bytes from flash (DFU)');
        var blob = new Blob([data], { type: 'application/octet-stream' });
        var url = URL.createObjectURL(blob);
        var fname = readFilename();
        var a = document.createElement('a'); a.href = url; a.download = fname; a.click();
        URL.revokeObjectURL(url);
        showProgress(100, 'Read complete'); log('Firmware saved as ' + fname);
        await logSha256(data);
        setTimeout(hideProgress, 1500); setState('done');
    } catch (e) {
        log('DFU read error: ' + failureText(e), 'error'); console.error(e); hideProgress(); setState('error');
    }
}

async function doDfuWrite() {
    if (!firmwareData) { log('Select a firmware file first', 'warn'); return; }
    if (!inDfuMode) { log('Not a DFU device — bootstrap into DFU mode first', 'warn'); return; }
    setState('writing');
    /* Snapshot the flashing options. The transfer below is a minutes-long await
     * with a live event loop, and these are module-scope globals - reading them
     * afterwards lets a change made mid-write retarget an operation that is
     * already running. The image is staged the same way, just below. */
    var doVerify = verifyAfterWrite, doReboot = rebootAfterWrite;
    var image = firmwareData;
    showProgressBusy('Writing flash via DFU...');
    log('Writing ' + firmwareFileName + ' (' + image.length + ' bytes) to flash via DFU...');
    try {
        // One call, so the read-back compares against exactly the bytes that were
        // written: the engine does the download and, with verify, reads the flash
        // back itself. There is no temporary file for either half to disagree on.
        await tdfu.write(deviceId, { image: image, verify: doVerify });
        log('Firmware written via DFU!');
        showProgress(100, doVerify ? 'Write + verify complete' : 'Write complete');
        if (doVerify) log('Verify OK: flash matches');
        if (doReboot) {
            log('Rebooting the device...');
            try { await tdfu.reboot(deviceId); log('Reboot triggered'); }
            catch (e) { log('Reboot failed: ' + failureText(e), 'warn'); }
        }
        setTimeout(hideProgress, 1500); setState('done');
    } catch (e) {
        /* A verify mismatch is not a failed download: the bytes went, and the
         * read-back disagreed. The C said which it was in its own
         * wording ("DFU verify FAILED ... flash does not match"); one call now
         * does both passes, so the prefix branches on the rejection's kind, which
         * is the seam's stable name for it, never on the message text. */
        var verifyFailed = !!(e && e.kind === 'Verify');
        log((verifyFailed ? 'DFU verify failed: ' : 'DFU write error: ') + failureText(e), 'error');
        console.error(e); hideProgress(); setState('error');
    }
}

/* ------------------------------------------------------------------ */
/*  Info / diagnostics (read-only eFuse + secure-boot)                 */
/* ------------------------------------------------------------------ */

/* Last successful readout, cached so the Info button still works after the
 * device is bootstrapped out of bootrom (the eFuse can no longer be re-read).
 * Cleared when a new device connection starts. */
var lastDiagText = null;

async function doDiag() {
    // Already bootstrapped (DFU gadget): the eFuse can't be re-read, so show the
    // cached readout captured before the bootstrap.
    if (inDfuMode) {
        if (lastDiagText) showDiagModal(lastDiagText, true);
        else log('No cached info yet — click Info before bootstrapping.', 'warn');
        return;
    }
    var text = null;
    try {
        if (backendMode === 'remote') {
            if (!remoteReady()) { log('Connect to the daemon first', 'warn'); return; }
            log('Reading device info (eFuse) via daemon...');
            text = await remoteClient.diag(selectedRemoteIndex);
        } else {
            if (deviceId === null) { log('Connect a device first', 'warn'); return; }
            log('Reading device info (eFuse)...');
            text = await tdfu.diag(deviceId);
        }
    } catch (e) {
        log('Info error: ' + failureText(e), 'error'); console.error(e);
    }
    // A failed readout now rejects rather than returning prose, so there is no
    // "Diag failed" sentinel to sniff for: text or nothing.
    var ok = !!(text && text.length);
    if (ok) {
        lastDiagText = text;
        showDiagModal(text, false);
    } else if (lastDiagText) {
        showDiagModal(lastDiagText, true);
    } else {
        showDiagModal(text && text.length ? text : 'Diag failed — see log.', false);
    }
}

/* The mask ROM dump is not part of the normal page: ?rom in the URL reveals its
 * button, and nothing else about the page changes. */
(function () {
    var romBtn = document.getElementById('btn-rom');
    if (romBtn && new URLSearchParams(location.search).has('rom')) romBtn.classList.remove('d-none');
})();

async function doDumpRom() {
    if (inDfuMode) { log('The ROM can only be read from a bootrom device, not the DFU gadget', 'warn'); return; }
    var data = null;
    try {
        if (backendMode === 'remote') {
            if (!remoteReady()) { log('Connect to the daemon first', 'warn'); return; }
            log('Reading the bootrom via daemon...');
            data = await remoteClient.dumpRom(selectedRemoteIndex);
        } else {
            if (deviceId === null) { log('Connect a device first', 'warn'); return; }
            log('Reading the bootrom...');
            data = await tdfu.dumpRom(deviceId);
        }
    } catch (e) {
        log('ROM dump error: ' + failureText(e), 'error'); console.error(e);
        return;
    }
    if (!data || !data.length) { log('ROM dump failed - see log.', 'error'); return; }
    var url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
    var a = document.createElement('a'); a.href = url; a.download = 'bootrom.bin'; a.click();
    URL.revokeObjectURL(url);
    log('Bootrom saved as bootrom.bin (' + data.length + ' bytes)');
    await logSha256(data);
}

function showDiagModal(text, cached) {
    document.getElementById('diag-output').textContent =
        cached ? text + '\n\n(cached — device is no longer in bootrom mode)' : text;
    document.getElementById('diag-overlay').classList.remove('d-none');
}

function closeDiag() {
    document.getElementById('diag-overlay').classList.add('d-none');
}

function copyDiag() {
    var text = document.getElementById('diag-output').textContent || '';
    if (navigator.clipboard)
        navigator.clipboard.writeText(text).then(function () { log('Info copied to clipboard'); }, function () {});
}

/* ------------------------------------------------------------------ */
/*  Opt-in help balloons (the ? button / Settings toggle; off default) */
/* ------------------------------------------------------------------ */

var helpMode = localStorage.getItem('tdfu_help') === '1';
var _helpBalloon = null, _helpHover = null;

function applyHelpMode() {
    document.body.classList.toggle('help-on', helpMode);
    var s = document.getElementById('setting-help');
    if (s) s.checked = helpMode;
    // Suppress native title tooltips while help mode is on so they don't double
    // up with our balloons; restore them when it's off.
    var els = document.querySelectorAll('[data-help]');
    for (var i = 0; i < els.length; i++) {
        var el = els[i];
        if (helpMode && el.hasAttribute('title')) {
            el.setAttribute('data-saved-title', el.getAttribute('title'));
            el.removeAttribute('title');
        } else if (!helpMode && el.hasAttribute('data-saved-title')) {
            el.setAttribute('title', el.getAttribute('data-saved-title'));
            el.removeAttribute('data-saved-title');
        }
    }
    if (!helpMode) hideHelpBalloon();
}
function setHelp(on) {
    helpMode = !!on;
    localStorage.setItem('tdfu_help', helpMode ? '1' : '0');
    applyHelpMode();
}

/* About: a plain show/hide of static, already-translated markup. The version
 * comes off the footer's own span rather than a second read of the wasm, so it
 * is right whenever the footer is and blank only if the module never came up. */
function openAbout() {
    var v = document.getElementById('version-num');
    var a = document.getElementById('about-version');
    if (a && v) a.textContent = v.textContent || '\u2026';
    document.getElementById('about-overlay').classList.remove('d-none');
}
function closeAbout() {
    document.getElementById('about-overlay').classList.add('d-none');
}

/* Verbose diagnostics — Settings toggle, persisted (replaces the old ?debug). */
function setDebug(on) {
    debugEnabled = !!on;
    window.__tdfu_debug = debugEnabled;
    localStorage.setItem('tdfu_debug', debugEnabled ? '1' : '0');
    var s = document.getElementById('setting-debug');
    if (s) s.checked = debugEnabled;
    /* Takes effect at once, mid-transfer included: the engine's setter is a
     * plain synchronous call, not an entry into a module that can only be
     * inside itself once. (The old one silently did nothing until a reload.) */
    tdfu.setDebug(debugEnabled);
    /* The daemon backend asks per request, so a connected client carries this
     * into its next command with nothing to reconnect. */
    if (remoteClient) remoteClient.debug = debugEnabled;
    log('Debug logging ' + (debugEnabled ? 'enabled' : 'disabled'));
}

/* Verify-after-write — Settings toggle, persisted. */
function setVerify(on) {
    verifyAfterWrite = !!on;
    localStorage.setItem('tdfu_verify', verifyAfterWrite ? '1' : '0');
    var s = document.getElementById('setting-verify');
    if (s) s.checked = verifyAfterWrite;
}

/* Reboot-after-write — Settings toggle, persisted. */
function setReboot(on) {
    rebootAfterWrite = !!on;
    localStorage.setItem('tdfu_reboot', rebootAfterWrite ? '1' : '0');
    var s = document.getElementById('setting-reboot');
    if (s) s.checked = rebootAfterWrite;
}

/* Advanced (custom SPL/U-Boot) — Settings toggle, persisted. */
function setAdvanced(on) {
    advancedEnabled = !!on;
    localStorage.setItem('tdfu_advanced', advancedEnabled ? '1' : '0');
    var s = document.getElementById('setting-advanced');
    if (s) s.checked = advancedEnabled;
    applyAdvanced();
}

function applyAdvanced() {
    var adv = document.getElementById('adv-wrap');
    if (adv) adv.classList.toggle('d-none', !advancedEnabled);
    /* Hiding the panel must not leave a custom loader armed for the next
     * bootstrap: it would be used with nothing on screen saying so, and no way
     * to clear it. Turning Advanced off therefore drops any loaded override. */
    if (!advancedEnabled && (customSpl || customUboot)) clearCustomBootloader();
}

/* Prebuilt-release picker — Settings toggle, persisted. */
function setReleases(on) {
    releasesEnabled = !!on;
    localStorage.setItem('tdfu_releases', releasesEnabled ? '1' : '0');
    var s = document.getElementById('setting-releases');
    if (s) s.checked = releasesEnabled;
    applyReleases();
}

function applyReleases() {
    var rel = document.getElementById('rel-wrap');
    if (rel) rel.classList.toggle('d-none', !releasesEnabled);
}

/* Pre-configure (Wi-Fi / SSH / arbitrary overlay files) — Settings toggle, persisted. */
function setInject(on) {
    injectEnabled = !!on;
    localStorage.setItem('tdfu_inject', injectEnabled ? '1' : '0');
    var s = document.getElementById('setting-inject');
    if (s) s.checked = injectEnabled;
    applyInject();
}

function applyInject() {
    var el = document.getElementById('wifi-inject');
    if (el) el.classList.toggle('d-none', !injectEnabled);
}

/* Collapse/expand the Pre-configure panel, like Advanced and the release picker.
 * Purely cosmetic: whatever is typed in still gets injected when collapsed (and
 * applyOverlayInjection logs every file it bakes in), so nothing is hidden. */
function toggleInject(e) {
    if (e) e.preventDefault();
    var panel = document.getElementById('inject-panel');
    var chev = document.getElementById('inject-chevron');
    var hidden = panel.classList.toggle('d-none');
    if (chev) chev.className = hidden ? 'bi bi-chevron-right' : 'bi bi-chevron-down';
}

function hideHelpBalloon() {
    _helpHover = null;
    if (_helpBalloon) _helpBalloon.classList.remove('show');
}
function showHelpBalloon(el) {
    if (!_helpBalloon) {
        _helpBalloon = document.createElement('div');
        _helpBalloon.className = 'help-balloon';
        document.body.appendChild(_helpBalloon);
    }
    // data-help now holds an i18n key; resolve it (fall back to the raw value).
    _helpBalloon.textContent = window.I18N ? I18N.t(el.getAttribute('data-help')) : el.getAttribute('data-help');
    _helpBalloon.classList.add('show');
    var r = el.getBoundingClientRect();
    var bw = _helpBalloon.offsetWidth, bh = _helpBalloon.offsetHeight;
    var left = Math.min(Math.max(8, r.left), window.innerWidth - bw - 8);
    var top = r.bottom + 9, above = false;
    if (top + bh > window.innerHeight - 8) { top = r.top - bh - 9; above = true; } // flip above if it would overflow
    if (top < 8) top = 8;
    _helpBalloon.classList.toggle('above', above);
    _helpBalloon.style.left = left + 'px';
    _helpBalloon.style.top = top + 'px';
}

/* Track the topmost helpable element under the cursor. elementFromPoint respects
 * z-order (a control inside the Settings modal wins over anything behind it) and
 * still resolves disabled buttons, which don't emit their own hover events. */
document.addEventListener('mousemove', function (e) {
    if (!helpMode) return;
    var top = document.elementFromPoint(e.clientX, e.clientY);
    var el = top && top.closest ? top.closest('[data-help]') : null;
    if (el) { if (el !== _helpHover) { _helpHover = el; showHelpBalloon(el); } }
    else if (_helpHover) { hideHelpBalloon(); }
});

/* ------------------------------------------------------------------ */
/*  Remote daemon backend (dfu-remote over HTTP)                       */
/* ------------------------------------------------------------------ */

/* Populate the remote device <select>, showing it only when more than one device
 * is connected to the daemon. */
function renderRemoteDevicePicker() {
    var row = document.getElementById('device-picker-row');
    var sel = document.getElementById('device-picker');
    if (!row || !sel) return;
    if (!remoteDevices || remoteDevices.length <= 1) { row.classList.add('d-none'); return; }
    sel.innerHTML = '';
    remoteDevices.forEach(function (x, i) {
        var stage = x.stage === 0 ? 'bootrom' : (x.stage === 2 ? 'DFU' : 'firmware');
        var opt = document.createElement('option');
        opt.value = String(i);
        opt.textContent = x.variantName.toUpperCase() + ' (' + stage + ') — bus ' + x.bus + ' addr ' + x.address;
        sel.appendChild(opt);
    });
    sel.value = String(selectedRemoteIndex);
    row.classList.remove('d-none');
}

/* Select the i-th discovered remote device and refresh the SoC/stage display and
 * which actions are live. */
function selectRemoteDevice(idx) {
    if (!remoteDevices || idx < 0 || idx >= remoteDevices.length) return;
    selectedRemoteIndex = idx;
    var d = remoteDevices[idx];
    detectedVariantName = d.variantName;
    inDfuMode = d.stage !== 0;
    showDeviceInfo(d.variantName.toUpperCase(),
        d.stage === 0 ? 'Bootrom' : (d.stage === 2 ? 'DFU' : 'Firmware'), d.vendor, d.product);
    var picker = document.getElementById('device-picker');
    if (picker) picker.value = String(idx);
    setState('done');
    releasesForCurrentDevice();
    setAttention(d.stage === 0 ? 'btn-bootstrap' : 'btn-read', true);
}

async function doRemoteConnect() {
    if (remoteClient && remoteClient.isConnected()) {
        remoteClient.disconnect();
        remoteClient = null;
        remoteDevices = [];
        log('Disconnected from daemon.');
        document.getElementById('device-info').classList.add('d-none');
        document.getElementById('device-disconnected').classList.remove('d-none');
        setState('idle');
        return;
    }
    if (!remoteUrl) { log('Set the daemon URL in Settings first.', 'warn'); openSettings(); return; }
    setState('connecting');
    setAttention('btn-connect', false);
    log('Connecting to ' + remoteUrl + ' ...');
    var client = new RemoteClient(
        // Whole log lines, already stripped of their frame's terminator by
        // remote.js. Byte counts do not come this way any more: this daemon
        // sends RESP_PROGRESS frames, which land below.
        function(m) { log(m, 'info'); },
        // A progress frame. The message carries the stage and the live byte count;
        // the bar stays the striped one for the whole operation, as on the local
        // path (a percentage per phase would run it forwards and back for each of
        // a write's phases). Completion sets 100%.
        function(p, msg) {
            showProgressBusy(msg || '');
        },
        // Resolve a DISCOVER ordinal to its name through the engine's copy of the
        // frozen table. Never a hardcoded JS table: that drifts as
        // per-variant loaders are added and mis-bootstraps the SoC.
        function(v) { return tdfu.variantName(v); },
        // The daemon's protocol narration: GETSTATUS poll rounds, alt claiming,
        // descriptor lines, one per downloaded block. It is the same material the
        // local backend puts on the engine's debug channel, so it renders at the
        // same level and behind the same toggle.
        function(m) { log(m, 'debug'); }
    );
    // Narration is a frame per line, so the daemon is only asked for it while the
    // toggle is on. A later flip reaches this same client through setDebug().
    client.debug = debugEnabled;
    try {
        await client.connect(remoteUrl, remoteToken || null);
    } catch (e) {
        log('Connection failed: ' + failureText(e), 'error');
        log('If Chrome blocked it, allow the "access your local network" prompt and retry.', 'warn');
        setState('error');
        return;
    }
    remoteClient = client;
    log('Connected. Discovering devices...');
    var devs = [];
    try {
        devs = await client.discover();
        /* null is a refusal, not an empty bus; the daemon's own ERROR line is
         * already in the log above. Fall into the same handling a thrown
         * failure gets rather than into "no devices found". */
        if (!devs) throw new Error('the daemon refused the device listing');
    } catch (e) {
        /* A refusal is not an empty list. The commonest remote failure is a wrong
         * --token, which this daemon answers with a 403 the browser can actually
         * read (the daemon puts CORS on its refusals); falling through to the
         * empty-list branch below then told the user "No Ingenic devices found on
         * the daemon", which is the opposite of the truth. Drop the
         * client too, so the next Connect retries instead of disconnecting. */
        log('Discover failed: ' + failureText(e), 'error');
        log('Check the daemon URL and token in Settings, then Connect again.', 'warn');
        remoteClient = null;
        remoteDevices = [];
        document.getElementById('device-info').classList.add('d-none');
        document.getElementById('device-disconnected').classList.remove('d-none');
        setState('error');
        return;
    }
    remoteDevices = devs;
    if (client.version === 1) {
        /* The daemon is older than this page. Everything the page does works on it
         * (list, bootstrap, read, write), but it cannot check an image before it
         * writes, and its write is capped at 64 MiB. Said once, up front. */
        log('The daemon speaks protocol 1 (an older dfu-remote or a backpack\'s firmware): it cannot ' +
            'check an image before writing it, and takes at most 64 MiB per write. Update it for the checks.', 'warn');
    }
    if (!devs.length) {
        log('No Ingenic devices found on the daemon.', 'warn');
        showDeviceInfo('—', 'no device', 0, 0);
        setState('idle');
        return;
    }
    selectedRemoteIndex = 0;
    renderRemoteDevicePicker();
    selectRemoteDevice(0); // sets state, the SoC/stage display, and the next-action glow
    log('Found ' + devs.length + ' device(s)' + (devs.length > 1 ? ' (pick one above)' : '') +
        '; using ' + devs[0].variantName.toUpperCase() + ' (' + devs[0].stageName + ').');
}

function remoteReady() {
    if (remoteClient && remoteClient.isConnected()) return true;
    log('Not connected to a daemon.', 'warn');
    return false;
}

async function doRemoteBootstrap() {
    if (!remoteReady()) return;
    // Snapshot devices already in DFU so we can pick out our re-enumerated gadget
    // among them afterward (correct even with several devices connected).
    var beforeDfu = remoteDevices.filter(function (x) { return x.stage !== 0; })
        .map(function (x) { return x.bus + ':' + x.address; });
    setState('bootstrapping');
    showProgressBusy('Bootstrapping via daemon...');
    log('Remote bootstrap for ' + (detectedVariantName || '').toUpperCase() + '...');
    try {
        var spl = null, uboot = null;
        if (customSpl && customUboot) {
            log('Using custom SPL (' + customSpl.data.length + ' B) + U-Boot (' + customUboot.data.length + ' B)');
            spl = customSpl.data; uboot = customUboot.data;
        } else {
            /* A daemon with no loader tree of its own - the ESP32 backpack - is sent
             * this page's pair for the detected SoC, the same files a WebUSB bootstrap
             * uploads. One with a tree, or one that predates the question (null), is
             * sent the variant alone, as before. */
            var info = await remoteClient.info();
            if (info && info.loaders === 'none') {
                if (!detectedVariantName || detectedVariantName === 'unknown') {
                    log('Remote bootstrap failed: the daemon has no loaders of its own and the SoC is unknown, ' +
                        'so this page cannot pick a pair. Choose the SPL and U-Boot under Advanced.', 'error');
                    hideProgress(); setState('error'); return;
                }
                var own = await fetchDfuLoaders(detectedVariantName);
                spl = own.spl; uboot = own.uboot;
                log('The daemon has no loaders of its own; sending this page\'s ' + detectedVariantName + ' pair.');
            }
        }
        var ok = await remoteClient.bootstrap(selectedRemoteIndex, detectedVariantName, spl, uboot);
        if (!ok) { log('Remote bootstrap failed.', 'error'); hideProgress(); setState('error'); return; }
        log('Remote bootstrap complete.');
        // The device re-enumerates bootrom -> U-Boot DFU gadget, which takes a
        // few seconds. The daemon owns the USB (no browser reconnect, unlike
        // local WebUSB), so just poll discover until it reappears past bootrom -
        // then it's ready to Read/Write with no manual reconnect.
        showProgressBusy('Waiting for DFU gadget to re-enumerate...');
        var d = null;
        for (var i = 0; i < 20 && !d; i++) {
            await new Promise(function (r) { setTimeout(r, 700); });
            try {
                /* A refusal mid-poll is answered like a failed one: keep waiting
                 * for the gadget rather than treating null as a list. */
                remoteDevices = (await remoteClient.discover()) || [];
            } catch (e) { remoteDevices = []; }
            d = remoteDevices.find(function (x) {
                return x.stage !== 0 && beforeDfu.indexOf(x.bus + ':' + x.address) === -1;
            }) || null;
        }
        if (d) {
            // Re-point to the DFU gadget for Read/Write, but KEEP the SoC detected at
            // the bootrom stage. A DFU gadget is past the bootrom, so its SoC can't be
            // re-detected and its reported variant is just the default placeholder
            // (T31X) - don't overwrite the real one with it.
            selectedRemoteIndex = remoteDevices.indexOf(d);
            renderRemoteDevicePicker(); // the list changed (this device went bootrom -> DFU)
            inDfuMode = true; // now a DFU gadget: Bootstrap off, Read/Write on
            var soc = (detectedVariantName || d.variantName || 'dfu').toUpperCase();
            showDeviceInfo(soc, 'DFU', d.vendor, d.product);
            log('Device re-enumerated in DFU mode (' + soc + ') - ready to Read/Write.');
            showProgress(100, 'Ready');
            setTimeout(hideProgress, 1200);
            setState('done');
            setAttention('btn-read', true);
        } else {
            log('Device did not reappear as a DFU gadget after bootstrap; try Connect again.', 'warn');
            hideProgress();
            setState('done');
        }
    } catch (e) { log('Remote bootstrap error: ' + failureText(e), 'error'); hideProgress(); setState('error'); }
}

async function doRemoteRead() {
    if (!remoteReady()) return;
    setState('reading');
    showProgressBusy('Reading flash via daemon...');
    log('Remote read...');
    try {
        var data = await remoteClient.readFirmware(selectedRemoteIndex, detectedVariantName);
        if (!data) { log('Remote read failed.', 'error'); hideProgress(); setState('error'); return; }
        var fname = readFilename();
        var blob = new Blob([data], { type: 'application/octet-stream' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a'); a.href = url; a.download = fname; a.click();
        URL.revokeObjectURL(url);
        showProgress(100, 'Read complete');
        log('Read ' + data.length + ' bytes; saved as ' + fname);
        await logSha256(data);
        setTimeout(hideProgress, 1500);
        setState('done');
    } catch (e) { log('Remote read error: ' + failureText(e), 'error'); hideProgress(); setState('error'); }
}

async function doRemoteWrite(data) {
    if (!remoteReady()) return;
    /* Same guard doDfuWrite has: a bootrom exposes no DFU gadget, so the daemon
     * would sit waiting for one that never answers. Fail fast, don't hang. */
    if (!inDfuMode) { log('Not a DFU device — bootstrap into DFU mode first', 'warn'); return; }
    setState('writing');
    /* Snapshot the flashing options. The transfer below is a minutes-long await
     * with a live event loop, and these are module-scope globals - reading them
     * afterwards lets a change made mid-write retarget an operation that is
     * already running. The image is staged the same way, just below. */
    var doVerify = verifyAfterWrite, doReboot = rebootAfterWrite;
    showProgressBusy('Writing flash via daemon...');
    log('Remote write (' + data.length + ' bytes)' + (doVerify ? ' + verify...' : '...'));
    try {
        var ok = await remoteClient.writeFirmware(selectedRemoteIndex, detectedVariantName, data, doVerify);
        if (!ok) { log('Remote write failed.', 'error'); hideProgress(); setState('error'); return; }
        showProgress(100, doVerify ? 'Write + verify complete' : 'Write complete');
        log('Remote write complete.' + (doVerify ? ' Verify OK.' : ''));
        if (doReboot) {
            log('Rebooting the device (remote)...');
            try {
                var rebooted = await remoteClient.reboot(selectedRemoteIndex);
                log(rebooted ? 'Reboot triggered' : 'The daemon refused the reboot; see the ERROR line above.',
                    rebooted ? 'info' : 'warn');
            }
            catch (e) { log('Reboot failed: ' + failureText(e), 'warn'); }
        }
        setTimeout(hideProgress, 1500);
        setState('done');
    } catch (e) { log('Remote write error: ' + failureText(e), 'error'); hideProgress(); setState('error'); }
}

/* ------------------------------------------------------------------ */
/*  Settings (backend selection)                                       */
/* ------------------------------------------------------------------ */

function applyBackendMode(mode) {
    backendMode = (mode === 'remote') ? mode : 'dfu';
    localStorage.setItem('tdfu_backend', backendMode);
    var ind = document.getElementById('mode-indicator');
    if (ind) ind.textContent = backendMode === 'remote' ? 'Remote' : 'DFU';
    // The custom SPL/U-Boot override works in both backends, so its visibility is
    // owned solely by the Advanced setting (see applyAdvanced), not by the backend.
    // Leaving remote mode drops any open daemon connection.
    if (backendMode !== 'remote' && remoteClient) {
        remoteClient.disconnect();
        remoteClient = null;
        remoteDevices = [];
    }
    var cb = document.getElementById('btn-connect');
    if (cb) cb.innerHTML = backendMode === 'remote'
        ? '<i class="bi bi-hdd-network me-1"></i> Connect Daemon'
        : '<i class="bi bi-usb-symbol me-1"></i> Connect Device';
    setState(currentState); // re-evaluate which action buttons are live for this backend
}

function toggleRemoteFields() {
    var sel = document.getElementById('setting-remote');
    var rf = document.getElementById('remote-fields');
    if (rf) rf.classList.toggle('d-none', !(sel && sel.checked));
}

function openSettings() {
    var r = document.getElementById('setting-' + backendMode);
    if (r) r.checked = true;
    var u = document.getElementById('remote-url'); if (u) u.value = remoteUrl;
    var t = document.getElementById('remote-token'); if (t) t.value = remoteToken;
    var h = document.getElementById('setting-help'); if (h) h.checked = helpMode;
    var v = document.getElementById('setting-verify'); if (v) v.checked = verifyAfterWrite;
    var rb = document.getElementById('setting-reboot'); if (rb) rb.checked = rebootAfterWrite;
    var d = document.getElementById('setting-debug'); if (d) d.checked = debugEnabled;
    var a = document.getElementById('setting-advanced'); if (a) a.checked = advancedEnabled;
    var rl = document.getElementById('setting-releases'); if (rl) rl.checked = releasesEnabled;
    var ij = document.getElementById('setting-inject'); if (ij) ij.checked = injectEnabled;
    toggleRemoteFields();
    document.getElementById('settings-overlay').classList.remove('d-none');
}

function closeSettings() {
    document.getElementById('settings-overlay').classList.add('d-none');
}

/* Windows needs a WinUSB driver (via Zadig) before WebUSB can open the device,
 * so the driver prompt is only relevant there. */
function isWindows() {
    if (navigator.userAgentData && navigator.userAgentData.platform)
        return navigator.userAgentData.platform === 'Windows';
    return /win/i.test(navigator.platform || navigator.userAgent || '');
}

function openWindowsHelp() {
    document.getElementById('windows-help-overlay').classList.remove('d-none');
}

function closeWindowsHelp() {
    document.getElementById('windows-help-overlay').classList.add('d-none');
}

function saveSettings() {
    var sel = document.querySelector('input[name="backend-mode"]:checked');
    var mode = sel ? sel.value : 'dfu';
    if (mode === 'remote') {
        var u = document.getElementById('remote-url');
        var t = document.getElementById('remote-token');
        remoteUrl = (u ? u.value : '').trim();
        remoteToken = (t ? t.value : '').trim();
        localStorage.setItem('tdfu_remote_url', remoteUrl);
        localStorage.setItem('tdfu_remote_token', remoteToken);
    }
    var changed = mode !== backendMode;
    applyBackendMode(mode);
    log('Backend: ' + (backendMode === 'remote' ? 'Remote daemon (' + (remoteUrl || 'no URL set') + ')' : 'DFU'));
    if (changed) {
        detectedVariantName = '';
        detectedChip = '';
        deviceId = null;
        inDfuMode = false;
        document.getElementById('device-info').classList.add('d-none');
        document.getElementById('device-disconnected').classList.remove('d-none');
        setState('idle');
        releasesForCurrentDevice();
    }
    closeSettings();
}

/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */
/*  Prebuilt thingino releases                                         */
/* ------------------------------------------------------------------ */

/* Where the firmware BYTES come from. GitHub release assets carry no
 * Access-Control-Allow-Origin, so a browser cannot fetch them directly - the
 * bytes must pass through a hop that adds the header. That hop is a Cloudflare
 * Worker (worker/src/index.js in this repo): it streams the asset through and
 * adds the header, refusing anything outside the thingino firmware allow-list.
 * Listing releases needs no hop - api.github.com does send CORS. */
var FW_PROXY = 'https://thingino-dfu-fw.thingino.workers.dev/fw';

var relAssets = {}; /* tag -> assets[] from the releases API */
var relBranches = { branches: [], byBranch: {} }; /* the same listing, grouped (releases.js) */
var relLoaded = false;
/* Which branch's releases the picker shows: `master` by default, and
 * the choice is remembered like the other settings. */
var relBranch = localStorage.getItem('tdfu_rel_branch') || DEFAULT_BRANCH;

function toggleReleases(e) {
    if (e) e.preventDefault();
    var panel = document.getElementById('rel-panel');
    var chev = document.getElementById('rel-chevron');
    var hidden = panel.classList.toggle('d-none');
    if (chev) chev.className = hidden ? 'bi bi-chevron-right' : 'bi bi-chevron-down';
    if (!hidden && !relLoaded) loadReleases();
}

/* (Re)build the branch dropdown from the grouped listing, keeping the remembered
 * branch when the listing still has it and falling back to the first one (the
 * stable line whenever it exists). */
function renderBranchOptions() {
    var sel = document.getElementById('rel-branch');
    if (!sel) return;
    sel.innerHTML = '';
    relBranches.branches.forEach(function(branch) {
        sel.appendChild(new Option(branch, branch));
    });
    if (relBranches.branches.indexOf(relBranch) === -1) relBranch = relBranches.branches[0] || '';
    sel.value = relBranch;
    sel.disabled = relBranches.branches.length === 0;
}

/* (Re)build the release dropdown for the chosen branch, preserving the selection.
 * Split out of loadReleases so a language switch or a branch change can rebuild
 * the options without hitting the API again. Newest first, as the API lists them. */
function renderReleaseOptions() {
    var sel = document.getElementById('rel-release');
    if (!sel) return;
    var keep = sel.value;
    sel.innerHTML = '';
    sel.appendChild(new Option(t('rel_select_release'), ''));
    (relBranches.byBranch[relBranch] || []).forEach(function(entry) {
        sel.appendChild(new Option(releaseLabel(entry, t('rel_prerelease')), entry.tag));
    });
    sel.value = keep;
}

/* The branch menu changed: remember it, list that branch's releases, and reset the
 * device list, which belonged to a release of the old branch. */
function branchChanged() {
    var sel = document.getElementById('rel-branch');
    relBranch = sel ? sel.value : DEFAULT_BRANCH;
    localStorage.setItem('tdfu_rel_branch', relBranch);
    var rel = document.getElementById('rel-release');
    if (rel) rel.value = '';
    renderReleaseOptions();
    releaseChanged();
}

/* List the releases of the two branches the menu offers (releases.js: `master-`
 * builds and the stable `firmware-` line built from `ciao`). api.github.com sends
 * ACAO:*, so this is a plain cross-origin fetch - no proxy involved. 100 is the API's
 * page maximum; with several branches publishing, 30 no longer reached back far
 * enough. */
async function loadReleases() {
    var sel = document.getElementById('rel-release');
    try {
        var r = await fetch('https://api.github.com/repos/themactep/thingino-firmware/releases?per_page=100');
        if (!r.ok) throw new Error('HTTP ' + r.status);
        var rels = (await r.json()).filter(function(x) {
            return !x.draft && menuBranchOf(x.tag_name);
        });
        relAssets = {};
        rels.forEach(function(x) { relAssets[x.tag_name] = x.assets; });
        relBranches = groupByBranch(rels);
        relLoaded = true;
        renderBranchOptions();
        renderReleaseOptions();
        log('Found ' + rels.length + ' thingino firmware releases on ' +
            relBranches.branches.length + ' branch' + (relBranches.branches.length === 1 ? '' : 'es') + '.');
    } catch (e) {
        sel.innerHTML = '';
        sel.appendChild(new Option(t('rel_load_error'), ''));
        log('Could not list releases: ' + e.message, 'error');
    }
}

/* Fill the device list for the selected release. The SoC is part of the asset
 * name (thingino-<vendor>_<model>_<soc>_<sensor>_<wifi>.bin), so the detected
 * SoC narrows ~160 images down to the handful that fit this board. */
function releaseChanged() {
    var tag = document.getElementById('rel-release').value;
    var dev = document.getElementById('rel-device');
    var info = document.getElementById('rel-info');
    var btn = document.getElementById('rel-flash');
    /* Survive a rebuild triggered by a language switch or the show-all tick. */
    var keep = dev.value;
    btn.disabled = true;

    if (!tag || !relAssets[tag]) {
        dev.disabled = true;
        dev.innerHTML = '';
        dev.appendChild(new Option(t('rel_pick_release'), ''));
        info.textContent = '';
        return;
    }

    var soc = (detectedVariantName || '').toLowerCase();
    var all = document.getElementById('rel-all').checked;
    var bins = relAssets[tag].filter(function(a) { return /\.bin$/.test(a.name); });
    var list = bins;
    if (soc && !all) list = bins.filter(function(a) { return assetFitsSoc(a.name, soc); });

    dev.disabled = false;
    dev.onchange = updateReleaseFlash;
    if (!list.length) {
        dev.innerHTML = '';
        dev.appendChild(new Option(t('rel_no_match'), ''));
        info.textContent = soc && !all
            ? t('rel_info_none_soc', { soc: soc.toUpperCase() })
            : t('rel_info_no_bins');
        return;
    }
    dev.innerHTML = '';
    dev.appendChild(new Option(t('rel_select_device'), ''));
    list.forEach(function(a) {
        dev.appendChild(new Option(
            a.name.replace(/^thingino-/, '').replace(/\.bin$/, '').replace(/_/g, ' '), a.name));
    });
    /* A browser <select> drops a value it has no option for; do it here too, so
     * the rule holds wherever the page runs and so the operator is told that the
     * image they picked went away with the device it was picked for. */
    var offered = list.some(function(a) { return a.name === keep; });
    dev.value = offered ? keep : '';
    if (keep && !offered)
        log('Cleared the selected image ' + keep + ': this release list no longer offers it.', 'warn');
    updateReleaseFlash();

    /* Count last, so no translation has to agree with a plural. */
    info.textContent = (soc && !all
        ? t('rel_info_soc', { soc: soc.toUpperCase(), n: list.length })
        : t('rel_info_all', { n: list.length })) +
        (soc ? '' : ' ' + t('rel_info_connect'));
}

/* fetch() the image with a live progress bar. */
async function downloadWithProgress(url, label) {
    var r = await fetch(url);
    if (!r.ok) throw new Error('HTTP ' + r.status);
    var total = parseInt(r.headers.get('Content-Length') || '0', 10);
    var reader = r.body.getReader();
    var chunks = [], got = 0;
    for (;;) {
        var res = await reader.read();
        if (res.done) break;
        chunks.push(res.value);
        got += res.value.length;
        var mb = (got / 1048576).toFixed(1);
        if (total)
            showProgress(Math.floor(got * 100 / total), label + ' ' + mb + ' / ' + (total / 1048576).toFixed(1) + ' MB');
        else
            showProgressBusy(label + ' ' + mb + ' MB');
    }
    var out = new Uint8Array(got), off = 0;
    chunks.forEach(function(c) { out.set(c, off); off += c.length; });
    return out;
}

/* Every .bin ships a .bin.sha256sum next to it - verify before flashing.
 *
 * Fails closed. These bytes are about to be written to a camera's flash and
 * this is the only check on them: downloadWithProgress compares nothing, and a
 * truncated or substituted image bricks the box until someone flashes it again
 * over USB. So a sums file that is missing, unreadable or cannot be parsed, and any
 * error on the way, refuse the flash. A warn line in a log nobody is watching
 * during a download is not a decision the operator made, and there is no
 * "flash it unverified" control in this page for them to make it with. */
async function verifySha256(tag, name, data) {
    try {
        var r = await fetch(FW_PROXY + '?tag=' + encodeURIComponent(tag) +
                            '&name=' + encodeURIComponent(name + '.sha256sum'));
        if (!r.ok) {
            log('No sha256sum published for ' + name + ' (HTTP ' + r.status +
                '); the image was NOT verified, so it will not be flashed.', 'error');
            return false;
        }
        /* thingino's .sha256sum starts with '#' comment lines, then the usual
         * "<hash>  <filename>" line - so skip comments, take the first hash. */
        var want = '';
        (await r.text()).split('\n').forEach(function(line) {
            line = line.trim();
            if (want || !line || line.charAt(0) === '#') return;
            var tok = line.split(/\s+/)[0].toLowerCase();
            if (/^[0-9a-f]{64}$/.test(tok)) want = tok;
        });
        if (!want) {
            log('Could not parse the published sha256sum for ' + name +
                '; the image was NOT verified, so it will not be flashed.', 'error');
            return false;
        }
        var got = (await sha256Hex(data)).toLowerCase();
        if (want !== got) {
            log('SHA256 mismatch: expected ' + want + ', got ' + got, 'error');
            return false;
        }
        return true;
    } catch (e) {
        log('SHA256 check failed: ' + e.message +
            '; the image was NOT verified, so it will not be flashed.', 'error');
        return false;
    }
}

/* A bootrom has no DFU gadget to write to, so bootstrap it first. The Write
 * button is gated on inDfuMode, but Flash-from-release is one-click by design,
 * so it bootstraps on demand - same as a plain `thingino-dfu -w` on the CLI.
 * Returns true once the device is a DFU gadget. */
async function ensureDfuMode() {
    if (inDfuMode) return true;
    log('Device is in bootrom mode; bootstrapping into DFU first...');
    await doBootstrap();
    /* The remote bootstrap polls discover until the gadget re-enumerates and
     * sets inDfuMode itself. The local WebUSB path re-attaches asynchronously
     * via the 'connect' event, so give that a moment to land. */
    for (var i = 0; i < 40 && !inDfuMode; i++)
        await new Promise(function(r) { setTimeout(r, 500); });

    /* The gadget has only just enumerated. Starting a 16 MB download the instant
     * it appears races U-Boot's DFU coming fully up; a wedged transfer leaves a
     * stale block sequence behind (U-Boot then reports "Wrong sequence number"
     * on the next attempt). A short settle avoids that. */
    if (inDfuMode) await new Promise(function(r) { setTimeout(r, 1500); });
    return inDfuMode;
}

/* Download the chosen image, verify it, bootstrap if needed, then hand the bytes
 * to the normal write path - identical to picking a local file. */
async function flashFromRelease() {
    var tag = document.getElementById('rel-release').value;
    var name = document.getElementById('rel-device').value;
    if (!tag || !name) return;
    /* The button is gated on this too, but do not rely on the button alone: a
     * device can go away between the last render and the click. */
    if (currentState !== 'done') {
        log('Connect a device first.', 'warn');
        return;
    }

    /* The image carries this SoC's U-Boot and DDR init, so one built for another
     * SoC leaves the camera unable to boot. The button is gated on this too, and
     * the list is filtered when it is built, but neither survives a device
     * swapped under a made selection - and this is the last point before the
     * bytes are fetched and written. */
    if (!assetFitsSoc(name, detectedVariantName)) {
        var built = assetSoc(name);
        log('Refusing to flash ' + name + ': it is built for ' +
            (built ? built.toUpperCase() : 'another SoC') +
            ' and the connected device is ' + detectedVariantName.toUpperCase() + '.', 'error');
        updateReleaseFlash();
        return;
    }

    var btn = document.getElementById('rel-flash');
    btn.disabled = true;
    try {
        log('Downloading ' + name + ' ...');
        var data = await downloadWithProgress(
            FW_PROXY + '?tag=' + encodeURIComponent(tag) + '&name=' + encodeURIComponent(name),
            t('rel_downloading'));

        if (!await verifySha256(tag, name, data)) {
            hideProgress();
            updateReleaseFlash();
            return; /* refuse to flash a corrupt download */
        }
        hideProgress();

        firmwareData = data;
        firmwareFileName = name;
        var sizeMB = (data.length / (1024 * 1024)).toFixed(2);
        document.getElementById('file-info').textContent = t('rel_file_ok', { name: name, size: sizeMB });
        log('Firmware loaded: ' + name + ' (' + sizeMB + ' MB), sha256 verified.');

        /* Bootstrap a bootrom target before writing, or the write has no gadget
         * to talk to (the daemon would just sit there waiting). */
        if (!await ensureDfuMode()) {
            log('Device did not enter DFU mode; not flashing.', 'error');
            updateReleaseFlash();
            return;
        }
        doWrite();
    } catch (e) {
        hideProgress();
        log('Download failed: ' + e.message, 'error');
        updateReleaseFlash();
    }
}

/* ------------------------------------------------------------------ */
/*  Init                                                               */
/* ------------------------------------------------------------------ */

/* Every overlay closes the two ways a dialog is expected to, on top of its own
 * buttons: Escape, and a click on the dimmed backdrop rather than on the card.
 * Driven from one table so a new overlay gets both by adding a line here
 * instead of by copying a pair of handlers.
 *
 * All four close functions are pure hides. Settings persists through
 * saveSettings(), so dismissing it this way discards, which is what Escape is
 * expected to do. */
var OVERLAYS = [
    ['settings-overlay', closeSettings],
    ['about-overlay', closeAbout],
    ['diag-overlay', closeDiag],
    ['windows-help-overlay', closeWindowsHelp],
];

document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    for (var i = 0; i < OVERLAYS.length; i++) {
        var el = document.getElementById(OVERLAYS[i][0]);
        if (el && !el.classList.contains('d-none')) OVERLAYS[i][1]();
    }
});

OVERLAYS.forEach(function (entry) {
    var el = document.getElementById(entry[0]);
    if (!el) return;
    // Only a click on the backdrop itself: a click inside the card bubbles up
    // to the overlay too, and must not be taken for a dismissal.
    el.addEventListener('click', function (e) { if (e.target === el) entry[1](); });
});

// Expose handlers referenced by HTML onclick/onchange attributes
Object.assign(window, { connectDevice, doBootstrap, selectFirmware, firmwareSelected, doRead,
                        doDiag, doDumpRom, closeDiag, copyDiag, openAbout, closeAbout, setHelp, setDebug, setVerify, setReboot, setAdvanced, setReleases,
                        openSettings, closeSettings, openWindowsHelp, closeWindowsHelp, saveSettings, toggleRemoteFields,
                        toggleAdvanced, customSplSelected, customUbootSelected, clearCustomBootloader,
                        selectRemoteDevice, toggleReleases, branchChanged, releaseChanged, flashFromRelease, addExtraFileRow,
                        setInject, toggleInject });

(function() {
    if (!navigator.usb) {
        document.getElementById('browser-warning').classList.remove('d-none');
        document.querySelector('.flasher-card').classList.add('d-none');
        return;
    }

    navigator.usb.addEventListener('connect', function(e) {
        var id = '0x' + e.device.vendorId.toString(16) + ':0x' + e.device.productId.toString(16);
        console.log('USB device connected: ' + id);
        log('USB connect event: ' + id, 'debug');
        // Re-attach automatically if we already have permission for it. The
        // .catch is belt and braces: autoAttachDevice handles its own failures,
        // and a listener is the one place where a promise nobody holds can
        // reject into the void if it ever stops doing so.
        autoAttachDevice(e.device).catch(function (err) {
            log('Auto-attach failed: ' + failureText(err), 'error');
            console.error(err);
            setState('error');
        });
    });
    navigator.usb.addEventListener('disconnect', function(e) {
        console.log('USB device disconnected: PID=0x' + e.device.productId.toString(16));
        // The engine keeps the device list; nothing to unregister here. A device
        // that leaves mid-operation surfaces as a rejected transfer, which is
        // where the user can see it.
    });

    applyBackendMode(backendMode);
    applyAdvanced(); // restore the saved Advanced-panel preference (default off)
    applyReleases(); // restore the saved release-picker preference (default off)
    applyInject();   // restore the saved Pre-configure preference (default off)
    setState('idle');
    // The Windows-driver prompt only matters on Windows (WinUSB via Zadig);
    // the link is hidden by default and revealed here only on Windows.
    if (isWindows()) {
        var winLink = document.getElementById('windows-help-link');
        if (winLink) winLink.classList.remove('d-none');
    }
    // i18n: translate the static UI, build the language picker (in Settings), and
    // re-translate on a language switch. Help balloons resolve their key lazily in
    // showHelpBalloon(), so they pick up the new language on the next hover.
    if (window.I18N) {
        I18N.apply();
        I18N.selector('lang-slot');
        window.addEventListener('i18nchange', function () {
            I18N.apply();
            // I18N.apply() only reaches data-i18n elements. The release dropdowns
            // are built in JS, so they retranslate themselves here.
            if (relLoaded) { renderBranchOptions(); renderReleaseOptions(); releaseChanged(); }
        });
    }
    applyHelpMode(); // restore the saved help-hints preference (default off)
    initEngine();
})();
