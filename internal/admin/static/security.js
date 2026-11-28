// goddns account page: second factors, through goauth's JSON endpoints under
// /me/security/ (each re-checks your password). TOTP enrolment shows a QR
// code rendered by the server; recovery codes are shown once. The only other
// script is login.js.
(function () {
  "use strict";
  var box = document.getElementById("sec");
  if (!box) { return; }
  var msg = document.getElementById("sec-msg");
  var pw = document.getElementById("sec-password");

  function show(text) {
    msg.textContent = text || "";
    msg.style.display = text ? "block" : "none";
  }
  function el(id) { return document.getElementById(id); }

  function post(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status !== 200) {
          throw new Error(j.error || ("request failed (" + r.status + ")"));
        }
        return j;
      });
    });
  }

  function needPassword() {
    if (!pw.value) { show("enter your current password first"); pw.focus(); return null; }
    return pw.value;
  }

  function showCodes(codes) {
    el("codes").textContent = (codes || []).join("\n");
    el("codes-box").style.display = "block";
  }

  // --- authenticator app (TOTP) ---------------------------------------
  var start = el("totp-start");
  if (start) {
    start.addEventListener("click", function () {
      show("");
      var p = needPassword();
      if (!p) { return; }
      post("/me/security/mfa/totp/enroll/start", { password: p }).then(function (j) {
        if (j.qr) { el("totp-qr").src = j.qr; }
        var m = /[?&]secret=([^&]+)/.exec(j.otpauth_uri || "");
        el("totp-secret").textContent = m ? decodeURIComponent(m[1]) : "";
        el("totp-enrol").style.display = "block";
        el("totp-code").focus();
      }).catch(function (e) { show(e.message); });
    });
    el("totp-confirm").addEventListener("click", function () {
      show("");
      var code = el("totp-code").value.replace(/\s+/g, "");
      post("/me/security/mfa/totp/enroll/confirm", { code: code }).then(function () {
        // A fresh set of recovery codes for the new factor (the confirmation
        // counts as recent proof, the password is passed too).
        return post("/me/security/recovery-codes/regenerate", { password: pw.value });
      }).then(function (j) {
        el("totp-enrol").style.display = "none";
        start.style.display = "none";
        showCodes(j.codes);
      }).catch(function (e) { show(e.message); });
    });
  }

  var regen = el("codes-regen");
  if (regen) {
    regen.addEventListener("click", function () {
      show("");
      var p = needPassword();
      if (!p) { return; }
      post("/me/security/recovery-codes/regenerate", { password: p })
        .then(function (j) { showCodes(j.codes); })
        .catch(function (e) { show(e.message); });
    });
  }

  var off = el("mfa-disable");
  if (off) {
    off.addEventListener("click", function () {
      show("");
      var p = needPassword();
      if (!p) { return; }
      if (!window.confirm("Turn off two-factor sign-in (authenticator and recovery codes)?")) { return; }
      post("/me/security/mfa/disable", { password: p })
        .then(function () { location.assign("/account"); })
        .catch(function (e) { show(e.message); });
    });
  }

})();
