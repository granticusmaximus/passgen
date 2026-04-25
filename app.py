import os
import string
import secrets
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

SAFE_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?/"  # avoids quotes/backticks/backslashes by default

HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Password Generator</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial; padding: 24px; max-width: 920px; margin: auto; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 16px; margin-top: 12px; }
    .row { display: flex; gap: 16px; flex-wrap: wrap; align-items: center; }
    label { display: inline-flex; gap: 8px; align-items: center; }
    input[type="number"] { width: 90px; padding: 6px; }
    textarea { width: 100%; min-height: 130px; padding: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    button { padding: 10px 14px; cursor: pointer; }
    .muted { color: #666; font-size: 0.95em; }
    .error { color: #b00020; font-weight: 600; }
    .ok { color: #0b6; font-weight: 600; }
    code { background: #f6f6f6; padding: 2px 6px; border-radius: 6px; }
  </style>
</head>
<body>
  <h1>Password Generator</h1>
  <p class="muted">
    Generates strong passwords using <code>secrets</code> (CSPRNG). No logging. Intended for copy/paste into a password manager.
  </p>

  <div class="card">
    <h3>Options</h3>
    <div class="row">
      <label>Length <input id="length" type="number" min="8" max="128" value="20"/></label>
      <label><input id="lower" type="checkbox" checked/> lowercase</label>
      <label><input id="upper" type="checkbox" checked/> uppercase</label>
      <label><input id="digits" type="checkbox" checked/> digits</label>
      <label><input id="symbols" type="checkbox" checked/> symbols</label>
      <label><input id="exclude_ambiguous" type="checkbox" checked/> exclude ambiguous (O0Il1)</label>
    </div>
    <div class="row" style="margin-top: 10px;">
      <button onclick="generate()">Generate</button>
      <button onclick="copyOut()">Copy</button>
      <button onclick="clearOut()">Clear</button>
    </div>
  </div>

  <div class="card">
    <h3>Result</h3>
    <textarea id="output" readonly placeholder="Your generated password will appear here..."></textarea>
    <div id="status" class="muted"></div>
  </div>

<script>
  function setStatus(msg, isError=false) {
    const el = document.getElementById('status');
    el.textContent = msg;
    el.className = isError ? 'error' : 'ok';
  }

  async function generate() {
    const payload = {
      length: parseInt(document.getElementById('length').value, 10),
      lower: document.getElementById('lower').checked,
      upper: document.getElementById('upper').checked,
      digits: document.getElementById('digits').checked,
      symbols: document.getElementById('symbols').checked,
      exclude_ambiguous: document.getElementById('exclude_ambiguous').checked,
    };

    const res = await fetch("/api/generate", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setStatus(data.error || "Failed.", true);
      return;
    }

    document.getElementById('output').value = data.password || "";
    setStatus("Generated.");
  }

  async function copyOut() {
    const text = document.getElementById('output').value;
    if (!text) { setStatus("Nothing to copy.", true); return; }
    await navigator.clipboard.writeText(text);
    setStatus("Copied to clipboard.");
  }

  function clearOut() {
    document.getElementById('output').value = "";
    document.getElementById('status').textContent = "";
  }
</script>

</body>
</html>
"""

def build_charset(lower: bool, upper: bool, digits: bool, symbols: bool, exclude_ambiguous: bool) -> str:
    chars = ""
    if lower:
        chars += string.ascii_lowercase
    if upper:
        chars += string.ascii_uppercase
    if digits:
        chars += string.digits
    if symbols:
        chars += SAFE_SYMBOLS

    if exclude_ambiguous:
        for ch in "O0Il1":
            chars = chars.replace(ch, "")

    # remove duplicates while preserving order
    seen = set()
    deduped = []
    for c in chars:
        if c not in seen:
            seen.add(c)
            deduped.append(c)
    return "".join(deduped)

def generate_password(length: int, lower: bool, upper: bool, digits: bool, symbols: bool, exclude_ambiguous: bool) -> str:
    if length < 8 or length > 128:
        raise ValueError("Length must be between 8 and 128.")

    # Ensure at least one class selected
    if not any([lower, upper, digits, symbols]):
        raise ValueError("Select at least one character set.")

    charset = build_charset(lower, upper, digits, symbols, exclude_ambiguous)
    if not charset:
        raise ValueError("Character set became empty. Change options.")

    # Enforce at least 1 char from each selected class (better than “random soup”)
    required = []
    if lower:
        required.append(secrets.choice(string.ascii_lowercase.replace("l", "") if exclude_ambiguous else string.ascii_lowercase))
    if upper:
        required.append(secrets.choice(string.ascii_uppercase.replace("I", "").replace("O", "") if exclude_ambiguous else string.ascii_uppercase))
    if digits:
        digits_set = string.digits.replace("0", "").replace("1", "") if exclude_ambiguous else string.digits
        required.append(secrets.choice(digits_set))
    if symbols:
        required.append(secrets.choice(SAFE_SYMBOLS))

    if len(required) > length:
        raise ValueError("Length too small for selected requirements.")

    remaining = [secrets.choice(charset) for _ in range(length - len(required))]
    combined = required + remaining
    secrets.SystemRandom().shuffle(combined)
    return "".join(combined)

@app.get("/")
def home():
    return render_template_string(HTML)

@app.post("/api/generate")
def api_generate():
    payload = request.get_json(force=True, silent=True) or {}
    try:
        length = int(payload.get("length", 20))
        lower = bool(payload.get("lower", True))
        upper = bool(payload.get("upper", True))
        digits = bool(payload.get("digits", True))
        symbols = bool(payload.get("symbols", True))
        exclude_ambiguous = bool(payload.get("exclude_ambiguous", True))

        pwd = generate_password(length, lower, upper, digits, symbols, exclude_ambiguous)
        return jsonify(password=pwd, length=len(pwd))
    except Exception as e:
        return jsonify(error=str(e)), 400

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))