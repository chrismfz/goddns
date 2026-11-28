// goddns admin login: drives goauth's JSON endpoints from the server-rendered
// form (the only script the admin UI loads; CSP allows 'self' scripts on the
// login page alone). Step 1 posts the password; if the account has a second
// factor, step 2 asks for a TOTP or recovery code. Success goes to "/".
(function () {
  "use strict";
  var pw = document.getElementById("pw-form");
  var mfa = document.getElementById("mfa-form");
  var msg = document.getElementById("msg");

  function show(text) {
    msg.textContent = text || "";
    msg.style.display = text ? "block" : "none";
  }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        return { status: r.status, body: j, retry: r.headers.get("Retry-After") };
      });
    });
  }

  function failed(res) {
    if (res.status === 429) {
      show((res.body.error || "too many attempts") + (res.retry ? " (retry in " + res.retry + "s)" : ""));
    } else {
      show(res.body.error || ("sign-in failed (" + res.status + ")"));
    }
  }

  pw.addEventListener("submit", function (ev) {
    ev.preventDefault();
    show("");
    post("/auth/login", {
      username: pw.elements.user.value.trim(),
      password: pw.elements.pass.value
    }).then(function (res) {
      if (res.status !== 200) { failed(res); return; }
      if (res.body.mfa_required) {
        pw.style.display = "none";
        mfa.style.display = "block";
        mfa.elements.code.focus();
        return;
      }
      location.assign("/");
    }).catch(function () { show("network error — try again"); });
  });

  mfa.addEventListener("submit", function (ev) {
    ev.preventDefault();
    show("");
    var code = mfa.elements.code.value.replace(/\s+/g, "");
    // 6 digits = an authenticator code; anything else = a recovery code.
    var method = /^[0-9]{6}$/.test(code) ? "totp" : "recovery_code";
    post("/auth/login/mfa/verify", { method: method, code: code }).then(function (res) {
      if (res.status !== 200) { failed(res); return; }
      location.assign("/");
    }).catch(function () { show("network error — try again"); });
  });
})();
