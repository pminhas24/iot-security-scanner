function toggleSettings() {
  const panel = document.getElementById('settings-panel');
  panel.classList.toggle('hidden');
  const open = !panel.classList.contains('hidden');
  document.getElementById('settings-btn').setAttribute('aria-expanded', String(open));
  if (open) {
    _showSettingsError('');
    _loadSettings();
  }
}

function _showSettingsError(message) {
  const line = document.getElementById('settings-error');
  line.textContent = message;
  line.classList.toggle('hidden', !message);
}

// Clicking anywhere on a device's row opens it. Its link handles itself, so
// keyboard use and "open in new tab" work as usual.
function openRow(event, row) {
  if (!event.target.closest('a')) {
    window.location = row.querySelector('a').href;
  }
}

// The server writes times in UTC; show them in the reader's own time zone.
document.querySelectorAll('time.local-time').forEach(el => {
  const date = new Date(el.dateTime);
  if (!isNaN(date)) {
    el.textContent = date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  }
});

// Whether a scan with these settings would try to log in to devices.
function _triesPasswords(depth, tryPasswords) {
  return (depth || 'full') === 'full' && !!tryPasswords;
}

function _updatePasswordWarning() {
  const tries = _triesPasswords(
    document.getElementById('setting-depth').value,
    document.getElementById('setting-passwords').checked,
  );
  document.getElementById('password-warning').classList.toggle('hidden', !tries);
}

['setting-depth', 'setting-passwords'].forEach(id => {
  document.getElementById(id).addEventListener('change', _updatePasswordWarning);
});

// Until the saved settings are in the form, saving it would replace them with
// the page's own defaults.
let _settingsLoaded = false;
// The scan the user is being asked about.
let _pendingScan = null;
const SETTINGS_NOT_LOADED = 'Your saved settings could not be loaded, so they ' +
  'cannot be changed now. Close Settings and open it again.';

function _loadSettings() {
  _settingsLoaded = false;
  fetch('/api/settings')
    .then(r => {
      if (!r.ok) throw new Error(`error ${r.status}`);
      return r.json();
    })
    .then(s => {
      document.getElementById('setting-subnet').value = s.subnet || '';
      document.getElementById('setting-depth').value = s.scan_depth || 'full';
      document.getElementById('setting-ports').value = s.custom_ports || '';
      document.getElementById('setting-passwords').checked = !!s.try_passwords;
      document.getElementById('setting-cve').checked = !!s.enable_cve_lookup;
      _updatePasswordWarning();
      _settingsLoaded = true;
      _showSettingsError(s.warning || '');
      if (!s.subnet) {
        fetch('/api/network/detect')
          .then(r => r.json())
          .then(d => {
            if (d.subnet) document.getElementById('setting-subnet').value = d.subnet;
          })
          .catch(() => {});  // only a suggestion
      }
    })
    .catch(() => _showSettingsError(SETTINGS_NOT_LOADED));
}

function saveSettings(e) {
  e.preventDefault();
  if (!_settingsLoaded) {
    _showSettingsError(SETTINGS_NOT_LOADED);
    return;
  }
  const settings = {
    subnet: document.getElementById('setting-subnet').value.trim(),
    scan_depth: document.getElementById('setting-depth').value,
    custom_ports: document.getElementById('setting-ports').value.trim(),
    try_passwords: document.getElementById('setting-passwords').checked,
    enable_cve_lookup: document.getElementById('setting-cve').checked,
  };
  fetch('/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(settings),
  }).then(async response => {
    if (!response.ok) {
      const reply = await response.json().catch(() => ({}));
      throw new Error(reply.error || `the scanner answered with error ${response.status}`);
    }
    _showSettingsError('');
    document.getElementById('settings-panel').classList.add('hidden');
    // An open question before a scan is about the old settings.
    _pendingScan = null;
    _show('scan-confirm', false);
    const button = document.getElementById('settings-btn');
    button.setAttribute('aria-expanded', 'false');
    button.focus();
  }).catch(error => {
    // fetch itself only fails when there was no answer at all.
    const reason = error.name === 'TypeError'
      ? 'the scanner did not answer. Is it still running?' : error.message;
    _showSettingsError(`Your settings were not saved: ${reason}`);
  });
}

function _show(id, visible) {
  document.getElementById(id).classList.toggle('hidden', !visible);
}

function _showScanError(message) {
  document.getElementById('scan-error').textContent = message;
  _show('scan-error', !!message);
}

async function _getJson(url, options) {
  let response;
  try {
    response = await fetch(url, options);
  } catch {
    throw new Error('The scanner did not answer. Is it still running?');
  }
  const reply = await response.json().catch(() => ({}));
  // 428 means "ask the user first" and carries what to ask.
  if (!response.ok && response.status !== 428) {
    throw new Error(reply.error || `The scanner answered with error ${response.status}.`);
  }
  return reply;
}

async function startScan() {
  _showScanError('');
  const button = document.getElementById('scan-btn');
  button.disabled = true;  // until the answer is there: one click, one scan
  try {
    const settings = await _getJson('/api/settings');
    const range = settings.subnet || (await _getJson('/api/network/detect')).subnet;
    // Without a range there is nothing to ask about, and so no scan.
    if (!range) {
      throw new Error('Your network could not be detected. Check that this ' +
        'computer is connected, or enter the range in Settings.');
    }
    const depth = settings.scan_depth || 'full';
    const scan = {
      scan_type: depth,
      network_range: range,
      // What the user is told; the server compares.
      tries_passwords: _triesPasswords(depth, settings.try_passwords),
      looks_up_cves: depth !== 'discovery' && !!settings.enable_cve_lookup,
    };
    const confirmed = (settings.confirmed_ranges || []).includes(range);
    if (scan.tries_passwords || !confirmed) {
      button.disabled = false;
      _askFirst(scan, !confirmed);
    } else {
      await _requestScan(scan);
    }
  } catch (error) {
    button.disabled = false;
    _showScanError(error.message);
  }
}

function _askFirst(scan, askOwner) {
  _pendingScan = scan;
  document.getElementById('confirm-range').textContent = scan.network_range;
  _show('confirm-passwords', scan.tries_passwords);
  _show('confirm-no-passwords', !scan.tries_passwords);
  _show('confirm-cve', scan.looks_up_cves);
  _show('confirm-no-cve', !scan.looks_up_cves);
  _show('confirm-owner', askOwner);
  const box = document.getElementById('confirm-box');
  box.checked = false;
  box.required = askOwner;
  _show('scan-confirm', true);
  document.getElementById('scan-confirm').focus();
}

function cancelScan() {
  _pendingScan = null;
  _show('scan-confirm', false);
  document.getElementById('scan-btn').focus();
}

async function confirmScan(event) {
  event.preventDefault();
  const scan = _pendingScan;
  const box = document.getElementById('confirm-box');
  if (!scan || (box.required && !box.checked)) return;
  cancelScan();
  if (box.required) scan.confirmed_range = scan.network_range;
  try {
    await _requestScan(scan);
  } catch (error) {
    _showScanError(error.message);
  }
}

function _followScan() {
  document.getElementById('scan-btn').disabled = true;
  document.getElementById('progress-container').classList.remove('hidden');
  _connectSseStream();
}

// The page was opened while a scan was already running.
if (document.getElementById('content').dataset?.scanRunning !== undefined) {
  _followScan();
}

async function _requestScan(scan) {
  const reply = await _getJson('/api/scan/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(scan),
  });
  if (reply.needs_confirmation) {
    document.getElementById('scan-btn').disabled = false;
    _askFirst({ ...scan, network_range: reply.network_range }, true);
  } else {
    _followScan();
  }
}

// The first page shows which network would be scanned.
const _detected = document.getElementById('detected-network');
if (_detected) {
  _getJson('/api/settings')
    .then(async s => s.subnet || (await _getJson('/api/network/detect')).subnet)
    .catch(() => '')
    .then(range => { _detected.textContent = range || 'not detected.'; });
}

function _connectSseStream() {
  const evtSource = new EventSource('/api/scan/stream');

  evtSource.onmessage = function (e) {
    const data = JSON.parse(e.data);
    document.getElementById('progress-text').textContent = data.progress || 'Scanning...';
  };

  evtSource.addEventListener('scan_complete', function () {
    evtSource.close();
    document.getElementById('progress-container').classList.add('hidden');
    document.getElementById('scan-btn').disabled = false;
    window.location.reload();
  });

  evtSource.onerror = function () {
    evtSource.close();
    document.getElementById('progress-text').textContent =
      'The page lost contact with the scanner. The scan may still be running: ' +
      'refresh this page to check.';
    document.getElementById('scan-btn').disabled = false;
  };
}
