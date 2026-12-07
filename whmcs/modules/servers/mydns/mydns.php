<?php

/**
 * mydns — WHMCS server module for goddns (DNS hosting).
 *
 * One thing only: when an order is accepted, make the customer's goddns login
 * (once per WHMCS client) and the zone of the ordered domain, given to that
 * login — POST /api/v1/provision. Everything else stays with staff on
 * goddns: there is deliberately no Suspend, Unsuspend, Terminate,
 * ChangePackage or ChangePassword here, so WHMCS can never delete, rename or
 * switch off a zone (an unpaid invoice must not take a site's DNS down).
 *
 * goddns refuses (409) a login or zone that exists and isn't this client's:
 * a login is never adopted, a zone never taken over. A retried order that
 * finds both already in place is a success.
 *
 * Like the ngm module, this is a THIN consumer: map $params → a JSON body,
 * POST it, classify the reply. The token (Server "Access Hash") carries only
 * the goddns `provision` scope.
 */

if (!defined('WHMCS')) {
    die('This file cannot be accessed directly');
}

use WHMCS\Database\Capsule;

require_once __DIR__ . '/lib/Api.php';

use MyDNS\WHMCS\Api;
use MyDNS\WHMCS\ApiError;

function mydns_MetaData()
{
    return array(
        'DisplayName' => 'mydns (goddns DNS hosting)',
        'APIVersion' => '1.1',
        'RequiresServer' => true,
        'DefaultNonSSLPort' => '80',
        'DefaultSSLPort' => '443',
        // the client-area button (mydns_ServiceSingleSignOn)
        'ServiceSingleSignOnLabel' => 'Log in to the DNS panel',
    );
}

/**
 * One product option: the nameservers the customer is told to use (what
 * goddns puts in new zones, zone_ns). Display only.
 */
function mydns_ConfigOptions(array $params = array())
{
    return array(
        'Nameservers' => array(
            'Type' => 'text',
            'Size' => '60',
            'Default' => 'ns1.myip.gr ns2.myip.gr ns3.myip.gr',
            'Description' => 'shown to the customer (space-separated); must match goddns zone_ns',
        ),
    );
}

function mydns_host(array $params)
{
    $h = isset($params['serverhostname']) ? trim((string) $params['serverhostname']) : '';
    if ($h === '' && isset($params['serverip'])) {
        $h = trim((string) $params['serverip']);
    }
    return $h;
}

/**
 * The goddns admin UI, where the customer manages the zone: the server's
 * host on https's own port. The Server hostname carries the API's port
 * (sdns.example.com:8245), which serves the API and DDNS, not the UI.
 */
function mydns_panel_url(array $params)
{
    $p = parse_url(Api::origin(mydns_host($params)));
    if ($p === false || empty($p['host'])) {
        return '';
    }
    $host = strpos($p['host'], ':') !== false && $p['host'][0] !== '[' ? '[' . $p['host'] . ']' : $p['host'];
    return 'https://' . $host;
}

function mydns_client(array $params, $timeout = 30)
{
    $token = '';
    if (!empty($params['serveraccesshash'])) {
        $token = $params['serveraccesshash'];
    } elseif (!empty($params['serverpassword'])) {
        $token = $params['serverpassword'];
    }
    return new Api(mydns_host($params), $token, $timeout);
}

function mydns_param(array $params, $key)
{
    return isset($params[$key]) ? trim((string) $params[$key]) : '';
}

function mydns_error(array $data, $fallback)
{
    if (isset($data['error']) && $data['error'] !== '') {
        return 'mydns: ' . $data['error'];
    }
    return 'mydns: ' . $fallback;
}

/** logModuleCall with the token and passwords masked. */
function mydns_log(array $params, $action, $request, $response, $trace = '')
{
    $secrets = array();
    foreach (array('serveraccesshash', 'serverpassword', 'password') as $k) {
        if (!empty($params[$k])) {
            $secrets[] = $params[$k];
        }
    }
    logModuleCall('mydns', $action, $request, $response, $trace, $secrets);
}

/**
 * goddns login names: ^[a-z0-9][a-z0-9._-]{0,31}$. WHMCS usernames are often
 * domain-derived and mixed-case: clean them before the create.
 */
function mydns_sanitize_login($raw)
{
    $u = strtolower((string) $raw);
    $u = preg_replace('/[^a-z0-9._-]/', '', $u);
    $u = ltrim($u, '._-');
    if ($u === '') {
        $u = 'u';
    }
    return substr($u, 0, 32);
}

/**
 * The login of this client's other live mydns service, if any: one goddns
 * login per WHMCS client, so a second domain lands next to the first.
 */
function mydns_client_login(array $params)
{
    $clientId = isset($params['userid']) ? (int) $params['userid'] : 0;
    if ($clientId <= 0) {
        return '';
    }
    try {
        $row = Capsule::table('tblhosting')
            ->join('tblproducts', 'tblproducts.id', '=', 'tblhosting.packageid')
            ->where('tblproducts.servertype', 'mydns')
            ->where('tblhosting.userid', $clientId)
            ->where('tblhosting.id', '!=', (int) $params['serviceid'])
            ->whereIn('tblhosting.domainstatus', array('Active', 'Suspended'))
            ->where('tblhosting.username', '!=', '')
            ->orderBy('tblhosting.id')
            ->first(array('tblhosting.username'));
        return $row ? (string) $row->username : '';
    } catch (\Throwable $e) {
        mydns_log($params, 'ClientLogin', $clientId, $e->getMessage());
        return '';
    }
}

/**
 * The domain in ASCII (an IDN as xn--…, as goddns and the DNS want it),
 * lower case; '' when empty, false when it can't be converted.
 */
function mydns_ascii_domain($d)
{
    $d = strtolower(trim((string) $d));
    if ($d === '' || !preg_match('/[^\x20-\x7e]/', $d)) {
        return $d;
    }
    if (!function_exists('idn_to_ascii')) {
        return false;
    }
    $a = idn_to_ascii($d, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46);
    return ($a === false || $a === '') ? false : strtolower($a);
}

/**
 * Whether this service's login was made by an EARLIER mydns service of the
 * same client (a second domain): then this service's password was never
 * the login's, and the client area mustn't show it.
 */
function mydns_login_reused(array $params)
{
    $login = mydns_param($params, 'username');
    $clientId = isset($params['userid']) ? (int) $params['userid'] : 0;
    if ($login === '' || $clientId <= 0) {
        return false;
    }
    try {
        return Capsule::table('tblhosting')
            ->join('tblproducts', 'tblproducts.id', '=', 'tblhosting.packageid')
            ->where('tblproducts.servertype', 'mydns')
            ->where('tblhosting.userid', $clientId)
            ->where('tblhosting.id', '<', (int) $params['serviceid'])
            ->where('tblhosting.username', $login)
            ->exists();
    } catch (\Throwable $e) {
        mydns_log($params, 'LoginReused', $login, $e->getMessage());
        return true; // unsure: don't show a password that may be wrong
    }
}

/** Store the login on the service (after a success only). */
function mydns_store_login(array $params, $login)
{
    if ($login === mydns_param($params, 'username') || empty($params['serviceid'])) {
        return true;
    }
    try {
        Capsule::table('tblhosting')->where('id', (int) $params['serviceid'])->update(array('username' => $login));
        return true;
    } catch (\Throwable $e) {
        mydns_log($params, 'StoreLogin', $login, $e->getMessage());
        return false;
    }
}

/**
 * Test Connection: GET /me — the host answers, the token is valid, and it
 * carries the provision scope (and, ideally, nothing more).
 */
function mydns_TestConnection(array $params)
{
    try {
        list($status, $data) = mydns_client($params, 15)->get('/me');
        if ($status === 401) {
            return array('success' => false, 'error' => 'mydns: token rejected (401) — check the Access Hash');
        }
        if ($status !== 200) {
            return array('success' => false, 'error' => mydns_error($data, 'GET /me failed (HTTP ' . $status . ')'));
        }
        $scopes = isset($data['scopes']) && is_array($data['scopes']) ? $data['scopes'] : array();
        if (!in_array('provision', $scopes, true)) {
            return array('success' => false, 'error' => 'mydns: the token lacks the provision scope');
        }
        return array('success' => true, 'error' => '');
    } catch (\Throwable $e) {
        mydns_log($params, 'TestConnection', '', $e->getMessage(), $e->getTraceAsString());
        return array('success' => false, 'error' => $e->getMessage());
    }
}

/**
 * CreateAccount: POST /provision {login, password, client, domain}.
 * 201: made (login and/or zone). 200: a retry, both already this client's.
 * 409: the login or the zone belongs to someone else — never adopted.
 */
function mydns_CreateAccount(array $params)
{
    try {
        $domain = mydns_ascii_domain(mydns_param($params, 'domain'));
        if ($domain === '') {
            return 'mydns: the service has no domain — the product must require one';
        }
        if ($domain === false) {
            return 'mydns: the domain is not ASCII and could not be converted (PHP intl / idn_to_ascii missing?)';
        }
        $login = mydns_client_login($params);
        $reused = $login !== '';
        if (!$reused) {
            if (mydns_param($params, 'username') === '') {
                return 'mydns: the service has no username — set one on the service';
            }
            $login = mydns_sanitize_login($params['username']);
        }
        $body = array(
            'login' => $login,
            'password' => $reused ? '' : (string) $params['password'],
            'client' => 'whmcs:' . (int) $params['userid'],
            'domain' => $domain,
        );
        list($status, $data) = mydns_client($params)->post('/provision', $body);
        mydns_log($params, 'CreateAccount', array('login' => $login, 'domain' => $domain, 'client' => $body['client']), array('status' => $status, 'data' => $data));

        if ($status === 201 || $status === 200) {
            if (!mydns_store_login($params, $login)) {
                return 'mydns: done on goddns, but the login could not be stored on the service — set the service username to "' . $login . '" and its status to Active by hand (do not run Create again)';
            }
            return 'success';
        }
        if ($status === 409) {
            return mydns_error($data, 'conflict (HTTP 409)') . ' — nothing was changed on goddns.';
        }
        if ($status === 400 && isset($data['error']) && stripos((string) $data['error'], 'password') !== false) {
            return mydns_error($data, 'bad password') . ' — set a password that meets the goddns policy on the service, then run Create again.';
        }
        return mydns_error($data, 'create failed (HTTP ' . $status . ')');
    } catch (ApiError $e) {
        return $e->getMessage();
    } catch (\Throwable $e) {
        mydns_log($params, 'CreateAccount', '', $e->getMessage(), $e->getTraceAsString());
        return $e->getMessage();
    }
}

/**
 * Client area: the zone, the login and a link to manage it on goddns. No
 * API call: nothing here can fail or leak.
 */
function mydns_ClientArea(array $params)
{
    $active = in_array(mydns_param($params, 'status'), array('Active', 'Suspended'), true);
    if (!$active) {
        return array();
    }
    $panel = mydns_panel_url($params);
    $domain = mydns_ascii_domain(mydns_param($params, 'domain'));
    if ($domain === false) {
        $domain = strtolower(mydns_param($params, 'domain'));
    }
    return array(
        'tabOverviewReplacementTemplate' => 'templates/overview.tpl',
        'templateVariables' => array(
            'mydnsZone' => $domain,
            'mydnsLogin' => mydns_param($params, 'username'),
            'mydnsLoginUrl' => $panel . '/login',
            // WHMCS's own single sign-on route: it calls mydns_ServiceSingleSignOn
            // and sends the browser to the one-time link (no password)
            'mydnsSSOUrl' => 'clientarea.php?action=productdetails&id=' . (int) $params['serviceid'] . '&dosinglesignon=1',
            // the service password is the login's only on the service that made it
            'mydnsReused' => ($reused = mydns_login_reused($params)),
            'mydnsPassword' => $reused ? '' : (string) (isset($params['password']) ? $params['password'] : ''),
            'mydnsNS' => preg_split('/[\s,]+/', mydns_param($params, 'configoption1') !== '' ? mydns_param($params, 'configoption1') : 'ns1.myip.gr ns2.myip.gr ns3.myip.gr', -1, PREG_SPLIT_NO_EMPTY),
            'mydnsPanel' => $panel,
            'mydnsZoneUrl' => $panel . '/zone?name=' . rawurlencode($domain),
            'mydnsInsightsUrl' => $panel . '/insights?d=' . rawurlencode($domain),
        ),
    );
}

/**
 * ServiceSingleSignOn: the client-area "Log in to the DNS panel" button.
 * goddns gives a one-time link (a minute, once) for this customer's login
 * — never an admin's, never another customer's — and WHMCS sends the
 * browser there. Only for a live service.
 */
function mydns_ServiceSingleSignOn(array $params)
{
    try {
        if (!in_array(mydns_param($params, 'status'), array('Active', 'Suspended'), true)) {
            return array('success' => false, 'errorMsg' => 'The service is not active.');
        }
        $login = mydns_param($params, 'username');
        if ($login === '') {
            return array('success' => false, 'errorMsg' => 'The service has no login yet.');
        }
        list($status, $data) = mydns_client($params, 15)->post('/sso', array(
            'login' => $login,
            'client' => 'whmcs:' . (int) $params['userid'],
        ));
        if ($status === 200 && !empty($data['path']) && strpos((string) $data['path'], '/sso?t=') === 0) {
            $panel = mydns_panel_url($params);
            if ($panel === '') {
                return array('success' => false, 'errorMsg' => 'The DNS panel address is not configured.');
            }
            return array('success' => true, 'redirectTo' => $panel . $data['path']);
        }
        mydns_log($params, 'ServiceSingleSignOn', array('login' => $login), array('status' => $status, 'data' => $data));
        if ($status === 400 && isset($data['error']) && stripos((string) $data['error'], 'two-factor') !== false) {
            return array('success' => false, 'errorMsg' => 'Your DNS panel login uses two-factor sign-in: please sign in on the panel with your code.');
        }
        return array('success' => false, 'errorMsg' => 'The DNS panel sign-on is not available right now. Please sign in with your username and password.');
    } catch (\Throwable $e) {
        mydns_log($params, 'ServiceSingleSignOn', '', $e->getMessage(), $e->getTraceAsString());
        return array('success' => false, 'errorMsg' => 'The DNS panel sign-on is not available right now. Please sign in with your username and password.');
    }
}
