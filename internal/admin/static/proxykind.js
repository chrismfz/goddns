// The proxy page's "New host" form: show the fields of the kind picked
// (proxy or redirect). Without this script both sets show, and the server
// reads only the picked kind's fields.
(function () {
  var form = document.getElementById("proxy-add");
  if (!form) return;
  function sync() {
    var k = form.querySelector('input[name="kind"]:checked');
    var kind = k ? k.value : "proxy";
    form.querySelectorAll("[data-kind]").forEach(function (el) {
      el.hidden = el.getAttribute("data-kind") !== kind;
    });
    var host = document.getElementById("px-host");
    if (host) host.placeholder = kind === "redirect" ? "parked-shop.example" : "grafana.internal.example.com";
  }
  form.querySelectorAll('input[name="kind"]').forEach(function (r) { r.addEventListener("change", sync); });
  sync();
})();
