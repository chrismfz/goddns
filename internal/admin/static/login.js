// goddns admin login: one form — user, password and the authenticator code —
// posted in ONE request, so the answer never says whether the password alone
// was right. The fields are shaped the way password managers (Bitwarden, the
// browser) recognise a login + TOTP form, so they fill all three. "use a
// recovery code instead" turns the 6-digit field into a free-text one. The
// only script on this page (CSP script-src 'self' here). Success goes to "/".
(function () {
  "use strict";
  var form = document.getElementById("pw-form");
  var msg = document.getElementById("msg");
  var code = document.getElementById("login-code");
  var toggle = document.getElementById("use-recovery");

  function show(text) {
    msg.textContent = text || "";
    msg.style.display = text ? "block" : "none";
  }

  if (toggle) {
    toggle.addEventListener("click", function (ev) {
      ev.preventDefault();
      code.removeAttribute("maxlength");
      code.removeAttribute("pattern");
      code.setAttribute("inputmode", "text");
      code.style.letterSpacing = "normal";
      code.value = "";
      document.getElementById("login-code-label").textContent = "recovery code";
      toggle.style.display = "none";
      code.focus();
    });
  }

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    show("");
    fetch("/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: form.elements.username.value.trim(),
        password: form.elements.password.value,
        code: code.value.replace(/\s+/g, "")
      })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 200) { location.assign("/"); return; }
        var retry = r.headers.get("Retry-After");
        show((j.error || ("sign-in failed (" + r.status + ")")) + (r.status === 429 && retry ? " (retry in " + retry + "s)" : ""));
        form.elements.password.value = "";
        code.value = "";
      });
    }).catch(function () { show("network error — try again"); });
  });
})();
