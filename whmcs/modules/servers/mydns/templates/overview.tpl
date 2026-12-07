{if $mydnsPanel}
<div class="card">
  <div class="card-body">
    <h3 class="card-title">DNS: {$mydnsZone|escape:'html'}</h3>
    <p>Your zone is managed on our DNS panel: <b>Log in to the DNS panel</b> below takes you there signed in. You can also sign in there yourself with these details.</p>
    <table class="table table-sm">
      <tr><th style="width:30%">Zone</th><td><code>{$mydnsZone|escape:'html'}</code></td></tr>
      <tr><th>Panel</th><td><a href="{$mydnsLoginUrl|escape:'html'}" target="_blank" rel="noopener">{$mydnsLoginUrl|escape:'html'}</a></td></tr>
      <tr><th>Username</th><td><code>{$mydnsLogin|escape:'html'}</code></td></tr>
      <tr><th>Password</th><td>{if $mydnsPassword !== ''}<details><summary>Show</summary><code>{$mydnsPassword|escape:'html'}</code></details><small class="text-muted">The one set when the service was activated. If you changed it on the panel, use your new one.</small>{elseif $mydnsReused}<small class="text-muted">The same as for your first DNS service with us (this login was already yours).</small>{else}<small class="text-muted">The password you already use on the panel.</small>{/if}</td></tr>
      <tr><th>Nameservers</th><td>{foreach $mydnsNS as $ns}<code>{$ns|escape:'html'}</code>{if !$ns@last}, {/if}{/foreach}</td></tr>
    </table>
    <a class="btn btn-primary" href="{$mydnsSSOUrl|escape:'html'}">Log in to the DNS panel</a>
    <a class="btn btn-default btn-secondary" href="{$mydnsInsightsUrl|escape:'html'}" target="_blank" rel="noopener">DNS &amp; certificate check</a>
  </div>
</div>
{/if}
