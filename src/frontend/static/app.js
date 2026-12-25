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
function _triesPasswords(depth, dryRun) {
  return (depth || 'full') === 'full' && !dryRun;
}

function _updatePasswordWarning() {
  const tries = _triesPasswords(
    document.getElementById('setting-depth').value,
    document.getElementById('setting-dryrun').checked,
  );
  document.getElementById('password-warning').classList.toggle('hidden', !tries);
}

['setting-depth', 'setting-dryrun'].forEach(id => {
  document.getElementById(id).addEventListener('change', _updatePasswordWarning);
});

// Until the saved settings are in the form, saving it would replace them with
// the page's own defaults.
let _settingsLoaded = false;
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
      document.getElementById('setting-dryrun').checked = !!s.dry_run;
      document.getElementById('setting-cve').checked = !!s.enable_cve_lookup;
      _updatePasswordWarning();
      _settingsLoaded = true;
      _showSettingsError('');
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
    dry_run: document.getElementById('setting-dryrun').checked,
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

function startScan() {
  fetch('/api/settings')
    .then(r => r.json())
    .then(settings => {
      if (_triesPasswords(settings.scan_depth, settings.dry_run) && !confirm(
        'This scan will try default passwords on every device it finds.\n\n' +
        'Only continue on a network you own or have permission to test. ' +
        'To scan without trying passwords, cancel and turn on Dry Run in Settings.'
      )) {
        return;
      }
      _requestScan({
        scan_type: settings.scan_depth || 'full',
        network_range: settings.subnet || null,
      });
    });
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

function _requestScan(body) {
  fetch('/api/scan/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
    .then(r => r.json())
    .then(data => {
      if (data.error) {
        alert(data.error);
        return;
      }
      _followScan();
    });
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
