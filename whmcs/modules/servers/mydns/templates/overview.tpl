<div class="card">
  <div class="card-body">
    <h3 class="card-title">DNS: {$mydnsZone|escape:'html'}</h3>
    <p>Your zone is managed on our DNS panel. Sign in with the login below and the password you received when the service was activated.</p>
    <table class="table table-sm">
      <tr><th style="width:30%">Zone</th><td><code>{$mydnsZone|escape:'html'}</code></td></tr>
      <tr><th>Login</th><td><code>{$mydnsLogin|escape:'html'}</code></td></tr>
      <tr><th>Nameservers</th><td><code>ns1.myip.gr</code>, <code>ns2.myip.gr</code>, <code>ns3.myip.gr</code></td></tr>
    </table>
    <a class="btn btn-primary" href="{$mydnsZoneUrl|escape:'html'}" target="_blank" rel="noopener">Manage DNS records</a>
    <a class="btn btn-default btn-secondary" href="{$mydnsInsightsUrl|escape:'html'}" target="_blank" rel="noopener">DNS &amp; certificate check</a>
  </div>
</div>
