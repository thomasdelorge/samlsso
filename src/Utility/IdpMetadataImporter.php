<?php
declare(strict_types=1);
/**
 *  ------------------------------------------------------------------------
 *  samlSSO
 *
 *  samlSSO was inspired by the initial work of Derrick Smith's
 *  PhpSaml. This project's intend is to address some structural issues
 *  caused by the gradual development of GLPI and the broad amount of
 *  wishes expressed by the community.
 *
 *  Copyright (C) 2024 by Chris Gralike
 *  ------------------------------------------------------------------------
 *
 * LICENSE
 *
 * This file is part of samlSSO plugin for GLPI.
 *
 * samlSSO plugin is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * samlSSO is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with samlSSO. If not, see <http://www.gnu.org/licenses/> or
 * https://choosealicense.com/licenses/gpl-3.0/
 *
 * ------------------------------------------------------------------------
 *
 *  @package    samlSSO
 *  @version    1.4.0
 *  @author     Denis Ollier
 *  @copyright  Copyright (c) 2025 by Denis Ollier
 *  @license    GPLv3+
 *  @see        https://github.com/DonutsNL/samlSSO/readme.md
 *  @link       https://github.com/DonutsNL/samlSSO
 *  @since      1.2.0
 * ------------------------------------------------------------------------
 **/

declare(strict_types=1);

namespace GlpiPlugin\Samlsso\Utility;

use DOMDocument;
use DOMElement;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use GlpiPlugin\Samlsso\Config;
use GlpiPlugin\Samlsso\Config\ConfigEntity;

/**
 * Imports IdP trust settings (entity ID, SSO/SLO URLs, signing certificates) from SAML metadata.
 *
 * php-saml's IdPMetadataParser::parseRemoteXML() is not used on purpose: it disables TLS
 * verification and has no timeout or size limit.
 */
final class IdpMetadataImporter
{
    public const MAX_BYTES       = 1048576;
    public const CONNECT_TIMEOUT = 5;
    public const TOTAL_TIMEOUT   = 15;
    public const MAX_REDIRECTS   = 3;

    /** Test seam: replaces the HTTP call, receives the URL and returns ['code' => int, 'body' => string]. */
    public static ?\Closure $transport = null;

    /**
     * Download metadata over HTTPS. Any host and port is allowed: only administrators set the URL.
     *
     * @param string $url Metadata URL.
     * @return array{xml:string}|array{error:string}
     */
    public static function fetch(string $url): array
    {
        $parts = parse_url($url);
        if (
            !is_array($parts) ||
            strtolower((string) ($parts['scheme'] ?? '')) !== 'https' ||
            empty($parts['host']) ||
            isset($parts['user']) || isset($parts['pass'])
        ) {
            return ['error' => __('⭕ Invalid metadata URL, use https://host[:port]/path without credentials.', PLUGIN_NAME)];
        }

        $response = self::$transport !== null ? (self::$transport)($url) : self::httpGet($url);

        if (strlen($response['body']) > self::MAX_BYTES) {
            return ['error' => __('⭕ Metadata is larger than 1 MiB.', PLUGIN_NAME)];
        }
        if ($response['code'] !== 200 || $response['body'] === '') {
            // The response body is never echoed back.
            return ['error' => sprintf(
                __('⭕ Unable to download metadata (HTTP %d). %s', PLUGIN_NAME),
                $response['code'],
                $response['error'] ?? ''
            )];
        }

        return ['xml' => $response['body']];
    }

    /**
     * @param string $url Validated HTTPS URL.
     * @return array{code:int, body:string, error:string}
     */
    private static function httpGet(string $url): array
    {
        $body = '';
        $handle = curl_init($url);
        curl_setopt_array($handle, [
            CURLOPT_PROTOCOLS       => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION  => true,
            CURLOPT_MAXREDIRS       => self::MAX_REDIRECTS,
            CURLOPT_SSL_VERIFYPEER  => true,
            CURLOPT_SSL_VERIFYHOST  => 2,
            CURLOPT_CONNECTTIMEOUT  => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT         => self::TOTAL_TIMEOUT,
            // Returning less than the chunk length aborts the transfer.
            CURLOPT_WRITEFUNCTION   => static function ($ch, string $chunk) use (&$body): int {
                $body .= $chunk;
                return strlen($body) > self::MAX_BYTES ? 0 : strlen($chunk);
            },
        ] + self::proxyOptions());

        curl_exec($handle);

        return [
            'code'  => (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE),
            'body'  => $body,
            'error' => curl_error($handle),
        ];
    }

    /** GLPI outbound proxy settings, as Toolbox::callCurl() applies them. */
    private static function proxyOptions(): array
    {
        global $CFG_GLPI;

        if (empty($CFG_GLPI['proxy_name'])) {
            return [];
        }
        $options = [
            CURLOPT_PROXY     => $CFG_GLPI['proxy_name'],
            CURLOPT_PROXYPORT => $CFG_GLPI['proxy_port'],
            CURLOPT_PROXYTYPE => CURLPROXY_HTTP,
        ];
        if (!empty($CFG_GLPI['proxy_user'])) {
            $options[CURLOPT_PROXYAUTH] = CURLAUTH_BASIC;
            $options[CURLOPT_PROXYUSERPWD] = $CFG_GLPI['proxy_user'] . ':' . (new \GLPIKey())->decrypt($CFG_GLPI['proxy_passwd']);
        }

        return $options;
    }

    /**
     * Extract the IdP settings from metadata XML.
     *
     * @param string $xml Metadata document.
     * @param string $expectedEntityId Picks the IdP when the document describes several.
     * @return array{entity_id:string, sso_url:string, slo_url:string, certificates:list<array<string,string>>, warnings:list<string>}|array{error:string}
     */
    public static function parse(string $xml, string $expectedEntityId = ''): array
    {
        $invalid = ['error' => __('⭕ Invalid metadata XML.', PLUGIN_NAME)];
        if ($xml === '' || strlen($xml) > self::MAX_BYTES) {
            return $invalid;
        }

        try {
            $dom = new DOMDocument();
            // Refuses DOCTYPE (XXE). libxml warnings are silenced, the return value is checked.
            if (!@Utils::loadXML($dom, $xml)) {
                return $invalid;
            }
        } catch (\Exception $e) {
            return $invalid;
        }

        $entity = self::selectEntity($dom, $expectedEntityId);
        if (is_string($entity)) {
            return ['error' => $entity];
        }
        $idp = Utils::query($dom, './md:IDPSSODescriptor', $entity)->item(0);

        $warnings = [];
        $sso = self::redirectUrl($dom, $idp, 'SingleSignOnService', $warnings);
        $slo = self::redirectUrl($dom, $idp, 'SingleLogoutService', $warnings);
        $certificates = self::signingCertificates($dom, $idp, $warnings);
        if (empty($certificates)) {
            return ['error' => __('⭕ No readable signing certificate in the metadata.', PLUGIN_NAME)];
        }

        return [
            'entity_id'    => $entity->getAttribute('entityID'),
            'sso_url'      => $sso,
            'slo_url'      => $slo,
            'certificates' => $certificates,
            'warnings'     => $warnings,
        ];
    }

    /** @return DOMElement|string The IdP EntityDescriptor, or an error message. */
    private static function selectEntity(DOMDocument $dom, string $expectedEntityId): DOMElement|string
    {
        $entities = iterator_to_array(Utils::query($dom, '//md:EntityDescriptor[md:IDPSSODescriptor]'));
        if (count($entities) === 1) {
            return $entities[0];
        }
        foreach ($entities as $entity) {
            if ($entity->getAttribute('entityID') === $expectedEntityId) {
                return $entity;
            }
        }

        return empty($entities)
            ? __('⭕ The metadata does not describe an Identity Provider.', PLUGIN_NAME)
            : __('⭕ The metadata describes several Identity Providers: fill in and save the entity ID of the wanted one first.', PLUGIN_NAME);
    }

    /** Only HTTP-Redirect is supported for SSO and SLO. */
    private static function redirectUrl(DOMDocument $dom, DOMElement $idp, string $service, array &$warnings): string
    {
        $node = Utils::query($dom, './md:' . $service . '[@Binding="' . Constants::BINDING_HTTP_REDIRECT . '"]', $idp)->item(0);
        if ($node !== null) {
            return $node->getAttribute('Location');
        }
        if (Utils::query($dom, './md:' . $service, $idp)->length > 0) {
            $warnings[] = sprintf(__('⚠️ %s has no HTTP-Redirect binding, the field is left unchanged.', PLUGIN_NAME), $service);
        }

        return '';
    }

    /**
     * Signing certificates (a KeyDescriptor without "use" counts), expired ones skipped
     * unless nothing else is left.
     */
    private static function signingCertificates(DOMDocument $dom, DOMElement $idp, array &$warnings): array
    {
        $nodes = Utils::query($dom, './md:KeyDescriptor[not(@use) or @use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate', $idp);
        $current = [];
        $expired = [];
        foreach ($nodes as $node) {
            $pem = trim((string) Utils::formatCert($node->textContent, true));
            $parsed = $pem === '' ? false : openssl_x509_parse($pem);
            if ($parsed === false) {
                continue;
            }
            $certificate = [
                'pem'      => $pem,
                'sha256'   => self::thumbprint($pem),
                'subject'  => (string) ($parsed['subject']['CN'] ?? ''),
                'valid_to' => date('Y-m-d', (int) $parsed['validTo_time_t']),
            ];
            if ((int) $parsed['validTo_time_t'] < time()) {
                $expired[$certificate['sha256']] = $certificate;
            } else {
                $current[$certificate['sha256']] = $certificate;
            }
        }
        if ($current && $expired) {
            $warnings[] = sprintf(__('⚠️ %d expired signing certificate(s) ignored.', PLUGIN_NAME), count($expired));
        }

        return array_values($current ?: $expired);
    }

    public static function thumbprint(string $pem): string
    {
        return strtoupper(implode(':', str_split((string) openssl_x509_fingerprint($pem, 'sha256'), 2)));
    }

    /**
     * Refresh a saved IdP from its metadata URL. Writes only when something changed and every
     * new value passes the form validators. The entity ID is never changed.
     *
     * @param int $configId IdP configuration ID.
     * @param string $actor Who asked, for the audit log.
     * @return array{success:bool, changed:bool, message:string}
     */
    public static function refresh(int $configId, string $actor): array
    {
        global $DB;

        $config = new Config();
        if ($configId <= 0 || !$config->getFromDB($configId) || !empty($config->fields[ConfigEntity::IS_DELETED])) {
            return self::result($configId, false, __('⭕ Save the configuration first.', PLUGIN_NAME));
        }
        $stored = $config->fields;

        $fetched = self::fetch((string) ($stored[ConfigEntity::IDP_METADATA_URL] ?? ''));
        if (isset($fetched['error'])) {
            return self::result($configId, false, $fetched['error']);
        }
        $entityId = (string) $stored[ConfigEntity::IDP_ENTITY_ID];
        $parsed = self::parse($fetched['xml'], $entityId);
        if (isset($parsed['error'])) {
            return self::result($configId, false, $parsed['error']);
        }
        if ($parsed['entity_id'] !== $entityId) {
            return self::result($configId, false, __('⭕ Metadata entity ID differs from the configured one, nothing changed.', PLUGIN_NAME));
        }

        $changes = [];
        foreach ([ConfigEntity::IDP_SSO_URL => 'sso_url', ConfigEntity::IDP_SLO_URL => 'slo_url'] as $field => $key) {
            // A value missing from the metadata never blanks a field.
            if ($parsed[$key] !== '' && $parsed[$key] !== (string) $stored[$field]) {
                $changes[$field] = $parsed[$key];
            }
        }
        $old = self::thumbprints(ConfigEntity::splitCertificates((string) $stored[ConfigEntity::IDP_CERTIFICATE]));
        $new = self::thumbprints(array_column($parsed['certificates'], 'pem'));
        if ($old !== $new) {
            $changes[ConfigEntity::IDP_CERTIFICATE] = implode("\n", array_column($parsed['certificates'], 'pem'));
        }
        if (empty($changes)) {
            return self::result($configId, true, __('Already up to date.', PLUGIN_NAME));
        }

        $validation = new ConfigEntity(-1, ['template' => 'post', 'postData' => new \ArrayIterator($changes)]);
        if (!$validation->isValid()) {
            return self::result($configId, false, __('⭕ Metadata values were rejected by validation, nothing changed.', PLUGIN_NAME));
        }
        if (!$DB->update(Config::getTable(), $changes, [ConfigEntity::ID => $configId])) {
            return self::result($configId, false, __('⭕ Failed to save the refreshed settings.', PLUGIN_NAME));
        }
        ConfigEntity::clearCache();
        Config::clearCache();

        \Toolbox::logInFile(
            PLUGIN_NAME . PLUGIN_SAMLSSO_LOGEVENTS,
            sprintf(
                "IdP #%d refreshed from metadata by %s: %s; certificates %s -> %s\n",
                $configId,
                $actor,
                implode(', ', array_keys($changes)),
                implode(' ', $old),
                implode(' ', $new)
            )
        );

        return ['success' => true, 'changed' => true, 'message' => __('Identity Provider settings updated from metadata.', PLUGIN_NAME)];
    }

    /** @return list<string> Sorted thumbprints, so certificate order does not matter. */
    private static function thumbprints(array $pems): array
    {
        $prints = array_map([self::class, 'thumbprint'], $pems);
        sort($prints);

        return $prints;
    }

    /** Unchanged outcome; failures are logged so a broken daily refresh is visible. */
    private static function result(int $configId, bool $success, string $message): array
    {
        if (!$success) {
            \Toolbox::logInFile(
                PLUGIN_NAME . PLUGIN_SAMLSSO_LOGEVENTS,
                sprintf("IdP #%d metadata refresh failed: %s\n", $configId, $message)
            );
        }

        return ['success' => $success, 'changed' => false, 'message' => $message];
    }
}
