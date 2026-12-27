(function () {
  "use strict";

  var $ = function (id) {
    try { return document.getElementById(id); } catch (e) { return null; }
  };
  var CHARS = {
    lower: "abcdefghijklmnopqrstuvwxyz",
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    numbers: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{};:,.?/~"
  };
  var BASE62 = CHARS.lower + CHARS.upper + CHARS.numbers;
  var CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  var CONSONANTS = "bcdfghjklmnpqrstvwxz";
  var VOWELS = "aeiou";
  var AMBIGUOUS = /[Il1O0o]/g;
  var KEYBOARD_WALKS = [
    "qwerty", "qwertz", "azerty", "asdfgh", "zxcvbn",
    "123456", "234567", "345678", "456789", "098765", "987654",
    "abcdef", "password", "welcome", "admin", "letmein"
  ];
  var mode = "password";
  var lastEntropy = 0;
  var lastBatch = [];

  function randomInt(max) {
    if (max <= 0) return 0;
    var limit = Math.floor(0xFFFFFFFF / max) * max;
    var arr = new Uint32Array(1);
    var value;
    do { crypto.getRandomValues(arr); value = arr[0]; } while (value >= limit);
    return value % max;
  }
  function pick(str) { return str.charAt(randomInt(str.length)); }
  function shuffle(arr) {
    for (var i = arr.length - 1; i > 0; i--) {
      var j = randomInt(i + 1);
      var tmp = arr[i]; arr[i] = arr[j]; arr[j] = tmp;
    }
    return arr;
  }

  function generatePassword() {
    var length = parseInt($("length").value, 10);
    var sets = [];
    if ($("opt-lower").checked) sets.push(CHARS.lower);
    if ($("opt-upper").checked) sets.push(CHARS.upper);
    if ($("opt-numbers").checked) sets.push(CHARS.numbers);
    if ($("opt-symbols").checked) sets.push(CHARS.symbols);
    var avoid = !$("opt-ambiguous").checked;
    if (avoid) sets = sets.map(function (s) { return s.replace(AMBIGUOUS, ""); }).filter(function (s) { return s.length > 0; });
    if (sets.length === 0) return { value: "", entropy: 0, error: "Select at least one character set." };
    var all = sets.join("");
    var chars = sets.map(function (s) { return pick(s); });
    while (chars.length < length) chars.push(pick(all));
    shuffle(chars);
    var pool = all.length;
    return { value: chars.join(""), entropy: length * Math.log2(pool) };
  }

  function generatePassphrase() {
    var words = (window.EFF_WORDS || []).slice();
    if (words.length === 0) return { value: "", entropy: 0, error: "Wordlist unavailable." };
    var count = parseInt($("words").value, 10);
    var sep = $("separator").value;
    var chosen = [];
    for (var i = 0; i < count; i++) {
      var w = words[randomInt(words.length)];
      if ($("opt-capitalize").checked) w = w.charAt(0).toUpperCase() + w.slice(1);
      chosen.push(w);
    }
    var value = chosen.join(sep);
    var bits = count * Math.log2(words.length);
    if ($("opt-number").checked) {
      var digit = String(randomInt(10)) + String(randomInt(10));
      value += digit;
      bits += Math.log2(100);
    }
    return { value: value, entropy: bits };
  }

  function generateToken() {
    var fmtEl = $("token-format");
    var fmt = fmtEl ? fmtEl.value : "apikey";
    if (fmt === "uuid4") {
      var bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      var hex = Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      return {
        value: hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20),
        entropy: 122
      };
    }
    if (fmt === "hex") {
      var b32 = new Uint8Array(32);
      crypto.getRandomValues(b32);
      return {
        value: Array.from(b32).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(""),
        entropy: 256
      };
    }
    if (fmt === "recovery") {
      var groups = [];
      for (var g = 0; g < 4; g++) {
        var chunk = "";
        for (var c = 0; c < 4; c++) chunk += pick(CROCKFORD);
        groups.push(chunk);
      }
      return { value: groups.join("-"), entropy: 80 };
    }
    if (fmt === "pronounceable") {
      var blocks = [];
      for (var k = 0; k < 4; k++) {
        blocks.push(pick(CONSONANTS) + pick(VOWELS) + pick(CONSONANTS) + pick(VOWELS));
      }
      var num = String(randomInt(10)) + String(randomInt(10));
      var bits = 8 * Math.log2(CONSONANTS.length) + 8 * Math.log2(VOWELS.length) + Math.log2(100);
      return { value: blocks.join("-") + "-" + num, entropy: bits };
    }
    var prefixEl = $("token-prefix");
    var prefix = (prefixEl && prefixEl.value) ? prefixEl.value.replace(/\s+/g, "") : "sk_live_";
    var body = "";
    for (var i = 0; i < 32; i++) body += pick(BASE62);
    return { value: prefix + body, entropy: 32 * Math.log2(BASE62.length) };
  }

  function formatDuration(seconds) {
    if (!isFinite(seconds)) return "practically forever";
    if (seconds < 1) return "less than a second";
    var units = [["year", 31557600], ["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];
    for (var i = 0; i < units.length; i++) {
      if (seconds >= units[i][1]) {
        var v = seconds / units[i][1];
        var n = v >= 1e6 ? v.toExponential(1) : Math.round(v).toLocaleString("en-US");
        return n + " " + units[i][0] + (v >= 2 ? "s" : "");
      }
    }
    return "less than a second";
  }

  function ratingFor(bits) {
    if (bits < 40) return { label: "Weak", color: "#ef4444" };
    if (bits < 60) return { label: "Fair", color: "#f59e0b" };
    if (bits < 80) return { label: "Strong", color: "#22c55e" };
    return { label: "Very strong", color: "#38bdf8" };
  }

  function showStrength(bits, prefix) {
    lastEntropy = bits;
    var r = ratingFor(bits);
    $("meter-bar").style.width = Math.min(100, Math.max(3, bits / 1.2)) + "%";
    $("meter-bar").style.background = r.color;
    $("entropy").textContent = (prefix || "") + Math.round(bits) + " bits of entropy";
    $("rating").textContent = r.label;
    $("crack").textContent = bits > 0 ? "offline crack: ~" + formatDuration(Math.pow(2, bits - 1) / 1e10) + " at 10B guesses/s" : "";

    var mxOnline = $("mx-online"), mxGpu = $("mx-gpu"), mxRig = $("mx-rig"), mxCluster = $("mx-cluster");
    if (mxOnline) mxOnline.textContent = bits > 0 ? formatDuration(Math.pow(2, bits - 1) / 1e2) : "-";
    if (mxGpu) mxGpu.textContent = bits > 0 ? formatDuration(Math.pow(2, bits - 1) / 1e10) : "-";
    if (mxRig) mxRig.textContent = bits > 0 ? formatDuration(Math.pow(2, bits - 1) / 1e12) : "-";
    if (mxCluster) mxCluster.textContent = bits > 0 ? formatDuration(Math.pow(2, bits - 1) / 1e14) : "-";
  }

  function generateCurrent() {
    if (mode === "passphrase") return generatePassphrase();
    if (mode === "token") return generateToken();
    return generatePassword();
  }

  function runGenerate() {
    var res = generateCurrent();
    if (res.error) {
      $("output").textContent = res.error;
      showStrength(0, "");
      return;
    }
    $("output").textContent = res.value;
    showStrength(res.entropy, "");
    $("breach-result").textContent = $("breach-toggle").checked ? "Click Check breach to test this password against HIBP." : "Breach check is off.";
  }

  function switchMode(next) {
    mode = next;
    $("tab-password").classList.toggle("active", mode === "password");
    $("tab-passphrase").classList.toggle("active", mode === "passphrase");
    $("tab-password").setAttribute("aria-selected", String(mode === "password"));
    $("tab-passphrase").setAttribute("aria-selected", String(mode === "passphrase"));
    if ($("tab-token")) {
      $("tab-token").classList.toggle("active", mode === "token");
      $("tab-token").setAttribute("aria-selected", String(mode === "token"));
    }
    $("password-options").hidden = mode !== "password";
    $("passphrase-options").hidden = mode !== "passphrase";
    if ($("token-options")) $("token-options").hidden = mode !== "token";
    runGenerate();
  }

  function applyProfile(name) {
    switchMode("password");
    if (name === "ad") {
      $("length").value = 14; $("opt-lower").checked = $("opt-upper").checked = $("opt-numbers").checked = $("opt-symbols").checked = true; $("opt-ambiguous").checked = false;
    } else if (name === "pin") {
      $("length").value = 8; $("opt-lower").checked = false; $("opt-upper").checked = false; $("opt-numbers").checked = true; $("opt-symbols").checked = false;
    } else {
      $("length").value = 20; $("opt-lower").checked = $("opt-upper").checked = $("opt-numbers").checked = $("opt-symbols").checked = true; $("opt-ambiguous").checked = true;
    }
    $("len-val").textContent = $("length").value;
    runGenerate();
  }

  async function sha1Hex(text) {
    var buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("").toUpperCase();
  }

  async function runHibpLookup(value, out) {
    if (!value) { out.textContent = "Enter or generate a password first."; return; }
    var sha1;
    try { sha1 = await sha1Hex(value); } catch (e) { out.textContent = "WebCrypto is unavailable in this browser."; return; }
    var prefix = sha1.slice(0, 5), suffix = sha1.slice(5);
    out.textContent = "Checking k-anonymity range " + prefix + "...";
    try {
      var res = await fetch("https://api.pwnedpasswords.com/range/" + prefix, { headers: { "Add-Padding": "true" } });
      if (!res.ok) throw new Error("HTTP " + res.status);
      var text = await res.text();
      var found = 0;
      text.split(/\r?\n/).forEach(function (line) {
        var parts = line.split(":");
        if (parts[0] && parts[0].trim().toUpperCase() === suffix) found = parseInt(parts[1], 10) || 0;
      });
      out.textContent = found > 0
        ? "Found in " + found.toLocaleString("en-US") + " known breaches - do not use this password."
        : "Not found in known breaches (only the 5-character hash prefix was sent).";
    } catch (e) {
      out.textContent = "Breach check failed (network or CORS unavailable). The password was still generated locally.";
    }
  }

  function normalizeLeet(str) {
    return str.toLowerCase().replace(/[@4]/g, "a").replace(/3/g, "e").replace(/[1!]/g, "i").replace(/0/g, "o").replace(/[$5]/g, "s").replace(/7/g, "t");
  }

  function rateExisting() {
    var value = $("health-input").value;
    var el = $("health-result");
    if (!value) { el.textContent = "Type a password first."; return; }
    var pool = 0;
    if (/[a-z]/.test(value)) pool += 26;
    if (/[A-Z]/.test(value)) pool += 26;
    if (/[0-9]/.test(value)) pool += 10;
    if (/[^A-Za-z0-9]/.test(value)) pool += 33;
    var rawBits = value.length * Math.log2(pool || 1);
    var tips = [];
    var low = value.toLowerCase();
    var leet = normalizeLeet(value);
    var penalty = 0;

    if (value.length < 14) tips.push("use at least 14 characters (20+ is better)");
    if (!/[A-Z]/.test(value) || !/[a-z]/.test(value)) tips.push("mix upper and lower case");
    if (!/[0-9]/.test(value)) tips.push("add numbers");
    if (!/[^A-Za-z0-9]/.test(value)) tips.push("add symbols or use a passphrase");
    for (var i = 0; i < KEYBOARD_WALKS.length; i++) {
      if (low.indexOf(KEYBOARD_WALKS[i]) !== -1 || leet.indexOf(KEYBOARD_WALKS[i]) !== -1) {
        tips.push("avoid common words and patterns");
        penalty += 20;
        break;
      }
    }
    if (/(.)\1{2,}/.test(value)) { tips.push("avoid 3+ repeated characters"); penalty += 12; }
    if (/(?:19[5-9]\d|20[0-3]\d)/.test(value)) { tips.push("avoid calendar years"); penalty += 10; }

    var bits = Math.max(0, rawBits - penalty);
    var r = ratingFor(bits);
    el.textContent = r.label + " - about " + Math.round(bits) + " bits of entropy (crack time ~" + formatDuration(Math.pow(2, bits - 1) / 1e10) + ")." + (tips.length ? " Tips: " + tips.join("; ") + "." : " Looks solid.");
  }

  function csvCell(val) {
    return '"' + String(val).replace(/"/g, '""') + '"';
  }

  function formatVaultCsv(items, format) {
    var lines = [];
    if (format === "bitwarden") {
      lines.push("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp");
      items.forEach(function (pw, idx) {
        lines.push(["", "", "login", "Generated Credential #" + (idx + 1), "Generated locally", "", "0", "", "", pw, ""].map(csvCell).join(","));
      });
    } else if (format === "1password") {
      lines.push("Title,Website,Username,Password,Notes");
      items.forEach(function (pw, idx) {
        lines.push(["Generated Credential #" + (idx + 1), "", "", pw, "Generated locally"].map(csvCell).join(","));
      });
    } else {
      lines.push("Account,Login Name,Password,Web Site,Comments");
      items.forEach(function (pw, idx) {
        lines.push(["Generated Credential #" + (idx + 1), "", pw, "", "Generated locally"].map(csvCell).join(","));
      });
    }
    return lines.join("\n") + "\n";
  }

  function ensureBatch() {
    if (lastBatch.length) return lastBatch;
    var countEl = $("batch-count");
    var n = countEl ? Math.max(1, Math.min(50, parseInt(countEl.value, 10) || 10)) : 10;
    lastBatch = [];
    for (var i = 0; i < n; i++) {
      var r = generateCurrent();
      if (r.value) lastBatch.push(r.value);
    }
    if ($("batch-output")) {
      $("batch-output").hidden = false;
      $("batch-output").textContent = lastBatch.join("\n");
    }
    return lastBatch;
  }

  function downloadFile(content, filename, mime) {
    if (typeof Blob === "undefined" || typeof URL === "undefined") return;
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  $("tab-password").addEventListener("click", function () { switchMode("password"); });
  $("tab-passphrase").addEventListener("click", function () { switchMode("passphrase"); });
  if ($("tab-token")) $("tab-token").addEventListener("click", function () { switchMode("token"); });
  document.querySelectorAll(".chip[data-profile]").forEach(function (btn) {
    btn.addEventListener("click", function () { applyProfile(btn.getAttribute("data-profile")); });
  });
  $("length").addEventListener("input", function () { $("len-val").textContent = $("length").value; runGenerate(); });
  $("words").addEventListener("input", function () { $("words-val").textContent = $("words").value; runGenerate(); });
  ["opt-lower", "opt-upper", "opt-numbers", "opt-symbols", "opt-ambiguous", "opt-number", "opt-capitalize", "separator", "token-format", "token-prefix"].forEach(function (id) {
    var el = $(id);
    if (el) el.addEventListener("change", runGenerate);
  });
  $("generate").addEventListener("click", runGenerate);
  $("copy").addEventListener("click", async function () {
    var value = $("output").textContent;
    if (!value) return;
    try { await navigator.clipboard.writeText(value); $("copy").textContent = "Copied!"; setTimeout(function () { $("copy").textContent = "Copy"; }, 1500); }
    catch (e) { $("copy").textContent = "Copy failed"; }
  });
  $("breach-toggle").addEventListener("change", function () {
    $("breach-check").disabled = !$("breach-toggle").checked;
    $("breach-result").textContent = $("breach-toggle").checked ? "Only a 5-character SHA-1 prefix is sent to api.pwnedpasswords.com." : "Breach check is off.";
  });
  $("breach-check").addEventListener("click", function () { void runHibpLookup($("output").textContent, $("breach-result")); });
  $("health-btn").addEventListener("click", rateExisting);
  $("health-input").addEventListener("input", rateExisting);
  if ($("health-breach-btn")) {
    $("health-breach-btn").addEventListener("click", function () { void runHibpLookup($("health-input").value, $("health-result")); });
  }
  if ($("batch-generate")) {
    $("batch-generate").addEventListener("click", function () { lastBatch = []; ensureBatch(); });
  }
  if ($("export-bitwarden")) $("export-bitwarden").addEventListener("click", function () { downloadFile(formatVaultCsv(ensureBatch(), "bitwarden"), "bitwarden-credentials.csv", "text/csv;charset=utf-8"); });
  if ($("export-1password")) $("export-1password").addEventListener("click", function () { downloadFile(formatVaultCsv(ensureBatch(), "1password"), "1password-credentials.csv", "text/csv;charset=utf-8"); });
  if ($("export-keepass")) $("export-keepass").addEventListener("click", function () { downloadFile(formatVaultCsv(ensureBatch(), "keepass"), "keepass-credentials.csv", "text/csv;charset=utf-8"); });
  if ($("export-json")) $("export-json").addEventListener("click", function () { downloadFile(JSON.stringify({ mode: mode, credentials: ensureBatch() }, null, 2), "credentials.json", "application/json"); });

  window.SPG_WEB = { formatVaultCsv: formatVaultCsv, generateToken: generateToken };

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("./sw.js", { scope: "./" }).catch(function () { /* offline shell is optional */ });
    });
  }
  runGenerate();
})();
