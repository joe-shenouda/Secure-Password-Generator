(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var CHARS = {
    lower: "abcdefghijklmnopqrstuvwxyz",
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    numbers: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{};:,.?/~"
  };
  var AMBIGUOUS = /[Il1O0o]/g;
  var mode = "password";
  var lastEntropy = 0;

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
  }

  function runGenerate() {
    var res = mode === "passphrase" ? generatePassphrase() : generatePassword();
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
    $("password-options").hidden = mode !== "password";
    $("passphrase-options").hidden = mode !== "passphrase";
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

  async function checkBreach() {
    var value = $("output").textContent;
    var out = $("breach-result");
    if (!value) return;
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
      out.textContent = found > 0 ? "Found in " + found.toLocaleString("en-US") + " known breaches - do not use this password." : "Not found in known breaches (only the 5-character hash prefix was sent).";
    } catch (e) {
      out.textContent = "Breach check failed (network or CORS unavailable). The password was still generated locally.";
    }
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
    var bits = value.length * Math.log2(pool || 1);
    var r = ratingFor(bits);
    var tips = [];
    if (value.length < 14) tips.push("use at least 14 characters (20+ is better)");
    if (!/[A-Z]/.test(value) || !/[a-z]/.test(value)) tips.push("mix upper and lower case");
    if (!/[0-9]/.test(value)) tips.push("add numbers");
    if (!/[^A-Za-z0-9]/.test(value)) tips.push("add symbols or use a passphrase");
    if (/^(password|qwerty|123456|welcome|admin)/i.test(value)) tips.push("avoid common words and patterns");
    el.textContent = r.label + " - about " + Math.round(bits) + " bits of entropy (crack time ~" + formatDuration(Math.pow(2, bits - 1) / 1e10) + ")." + (tips.length ? " Tips: " + tips.join("; ") + "." : " Looks solid.");
  }

  $("tab-password").addEventListener("click", function () { switchMode("password"); });
  $("tab-passphrase").addEventListener("click", function () { switchMode("passphrase"); });
  document.querySelectorAll(".chip[data-profile]").forEach(function (btn) {
    btn.addEventListener("click", function () { applyProfile(btn.getAttribute("data-profile")); });
  });
  $("length").addEventListener("input", function () { $("len-val").textContent = $("length").value; runGenerate(); });
  $("words").addEventListener("input", function () { $("words-val").textContent = $("words").value; runGenerate(); });
  ["opt-lower", "opt-upper", "opt-numbers", "opt-symbols", "opt-ambiguous", "opt-number", "opt-capitalize", "separator"].forEach(function (id) {
    $(id).addEventListener("change", runGenerate);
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
  $("breach-check").addEventListener("click", function () { void checkBreach(); });
  $("health-btn").addEventListener("click", rateExisting);
  $("health-input").addEventListener("input", rateExisting);

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("./sw.js", { scope: "./" }).catch(function () { /* offline shell is optional */ });
    });
  }
  runGenerate();
})();
