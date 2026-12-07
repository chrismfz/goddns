<?php

/**
 * Thin bearer/JSON client over goddns' `/api/v1`.
 *
 * The ONLY place the module talks HTTP (curl + json_decode, no framework).
 * Every goddns error is `{"error": "..."}`, so callers read `$data['error']`
 * on a non-2xx. Modelled on the ngm module's client.
 */

namespace MyDNS\WHMCS;

class ApiError extends \RuntimeException
{
}

class Api
{
    /** @var string base URL, e.g. https://sdns.example.com/api/v1 */
    private $base;

    /** @var string raw bearer token */
    private $token;

    /** @var int seconds */
    private $timeout;

    /**
     * @param string $hostname the goddns host (its admin UI / API name). May
     *               carry https:// and a :port; https is assumed otherwise —
     *               a bearer token never rides cleartext.
     * @param string $token    the API token (WHMCS Server "Access Hash"),
     *               with the `provision` scope only.
     */
    public function __construct($hostname, $token, $timeout = 30)
    {
        $origin = self::origin($hostname);
        if ($origin === '') {
            throw new ApiError('mydns: server hostname is not configured');
        }
        if (stripos($origin, 'https://') !== 0) {
            throw new ApiError('mydns: the goddns API must be reached over https');
        }
        $token = trim((string) $token);
        if ($token === '') {
            throw new ApiError('mydns: API token (Server "Access Hash") is not configured');
        }
        $this->base = $origin . '/api/v1';
        $this->token = $token;
        $this->timeout = (int) $timeout;
    }

    /** scheme://host[:port] for a server hostname; '' when empty. */
    public static function origin($hostname)
    {
        $hostname = trim((string) $hostname);
        if ($hostname === '') {
            return '';
        }
        if (stripos($hostname, 'http://') === 0 || stripos($hostname, 'https://') === 0) {
            return rtrim($hostname, '/');
        }
        return 'https://' . rtrim($hostname, '/');
    }

    public function get($path)
    {
        return $this->request('GET', $path, null);
    }

    public function post($path, ?array $body = null)
    {
        return $this->request('POST', $path, $body);
    }

    /**
     * @return array{0:int,1:array} [httpStatus, decodedBody]
     * @throws ApiError on a transport failure (a non-2xx comes back as a
     *         status + `{"error": ...}` to classify).
     */
    private function request($method, $path, ?array $body = null)
    {
        $url = $this->base . '/' . ltrim($path, '/');
        $headers = array(
            'Authorization: Bearer ' . $this->token,
            'Accept: application/json',
        );
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeout);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $this->timeout);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, 1);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        if ($body !== null) {
            $json = ($body === array()) ? '{}' : json_encode($body);
            $headers[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, $json);
        }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new ApiError('mydns: request to ' . $url . ' failed: ' . $err);
        }
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        $data = array();
        $raw = trim((string) $raw);
        if ($raw !== '') {
            $decoded = json_decode($raw, true);
            if (json_last_error() !== JSON_ERROR_NONE) {
                $data = array('error' => 'non-JSON response (HTTP ' . $status . '): ' . self::snippet($raw));
            } elseif (is_array($decoded)) {
                $data = $decoded;
            } else {
                $data = array('value' => $decoded);
            }
        }
        return array($status, $data);
    }

    private static function snippet($s)
    {
        $s = preg_replace('/\s+/', ' ', $s);
        return strlen($s) > 200 ? substr($s, 0, 200) . '…' : $s;
    }
}
