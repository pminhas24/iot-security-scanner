"""
A failed settings save must not look like a successful one (#45).

Runs the real app.js against a minimal fake page.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "src" / "frontend"
NODE = shutil.which("node")

HARNESS = """
const fs = require('fs'), vm = require('vm');
const replies = JSON.parse(process.argv[2]);
const elements = {};
function element(id) {
  const classes = new Set(['hidden']);
  return elements[id] ??= {
    value: '', checked: false, textContent: '', attributes: {},
    addEventListener() {}, focus() {},
    setAttribute(name, value) { this.attributes[name] = value; },
    classList: {
      add: c => classes.add(c), remove: c => classes.delete(c),
      contains: c => classes.has(c),
      toggle(c, force) {
        (force === undefined ? !classes.has(c) : force)
          ? classes.add(c) : classes.delete(c);
      },
    },
  };
}
const context = {
  document: { getElementById: element, querySelectorAll: () => [] },
  window: {}, console,
  fetch: async (url, options) => {
    if (!options) return { ok: true, status: 200, json: async () => ({ subnet: 'x' }) };
    const reply = replies.shift();
    if (reply === null) throw new TypeError('Failed to fetch');
    return { ok: reply.status < 400, status: reply.status, json: async () => {
      if (reply.body === undefined) throw new SyntaxError('not JSON');
      return reply.body;
    } };
  },
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), context);
const settle = () => new Promise(resolve => setTimeout(resolve, 10));
(async () => {
  context.toggleSettings();
  await settle();
  const seen = [];
  while (replies.length) {
    context.saveSettings({ preventDefault() {} });
    await settle();
    const error = element('settings-error');
    seen.push({
      open: !element('settings-panel').classList.contains('hidden'),
      expanded: element('settings-btn').attributes['aria-expanded'],
      error: error.classList.contains('hidden') ? '' : error.textContent,
    });
  }
  console.log(JSON.stringify(seen));
})();
"""


def save(*replies: object) -> list[dict]:
    """What the page shows after each save, one per server reply."""
    result = subprocess.run(
        [NODE, "-e", HARNESS, "x", json.dumps(replies),
         str(STATIC / "static" / "app.js")],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


@needs_node
def test_a_successful_save_closes_the_panel():
    assert save({"status": 200, "body": {"status": "saved"}}) == [
        {"open": False, "expanded": "false", "error": ""}]


@needs_node
@pytest.mark.parametrize("reply, message", [
    ({"status": 500, "body": {"error": "disk full"}}, "disk full"),
    ({"status": 400, "body": {"error": "Custom ports: '0' is not"}}, "Custom ports"),
    ({"status": 502}, "502"),
    (None, "did not answer"),
])
def test_a_failed_save_stays_open_and_says_why(reply, message):
    shown, = save(reply)
    assert shown["open"] and shown["expanded"] == "true"
    assert "not saved" in shown["error"] and message in shown["error"]


@needs_node
def test_the_error_goes_away_after_a_good_save():
    first, second = save({"status": 500, "body": {"error": "x"}},
                         {"status": 200, "body": {}})
    assert first["error"] and not second["error"] and not second["open"]


def test_the_page_has_a_place_for_the_error():
    page = (STATIC / "templates" / "base.html").read_text(encoding="utf-8")
    assert '<p id="settings-error" role="alert"' in page
