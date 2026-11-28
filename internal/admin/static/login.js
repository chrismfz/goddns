// goddns admin login: one form — user, password and the authenticator code
// (or a recovery code) — posted in ONE request, so the answer never says
// whether the password alone was right. The only script on this page (CSP
// script-src 'self' here). Success goes to "/".
(function () {
  "use strict";
  var form = document.getElementById("pw-form");
  var msg = document.getElementById("msg");

  function show(text) {
    msg.textContent = text || "";
    msg.style.display = text ? "block" : "none";
  }

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    show("");
    fetch("/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: form.elements.user.value.trim(),
        password: form.elements.pass.value,
        code: form.elements.code.value.replace(/\s+/g, "")
      })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 200) { location.assign("/"); return; }
        var retry = r.headers.get("Retry-After");
        show((j.error || ("sign-in failed (" + r.status + ")")) + (r.status === 429 && retry ? " (retry in " + retry + "s)" : ""));
        form.elements.pass.value = "";
        form.elements.code.value = "";
      });
    }).catch(function () { show("network error — try again"); });
  });
})();
