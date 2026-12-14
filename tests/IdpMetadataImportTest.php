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

/**
 * IdpMetadataImportTest.php
 *
 * IdP metadata parsing, fetch guards, multiple signing certificates and refresh (#206).
 */

namespace GlpiPlugin\Samlsso\Tests {

    // Load the real php-saml XML helpers before the shims and harness declare their mocks.
    require_once __DIR__ . '/../vendor/autoload.php';
    class_exists(\OneLogin\Saml2\Utils::class);
    class_exists(\OneLogin\Saml2\Constants::class);
    require_once __DIR__ . '/Shims.php';
    // Real classes, declared before the harness aliases its mocks over them.
    require_once __DIR__ . '/../src/Config/ConfigItem.php';
    require_once __DIR__ . '/../src/Config/ConfigEntity.php';
    require_once __DIR__ . '/../src/Config.php';
    require_once __DIR__ . '/TestHarness.php';

    use GlpiPlugin\Samlsso\Config;
    use GlpiPlugin\Samlsso\Config\ConfigEntity;
    use GlpiPlugin\Samlsso\Config\ConfigItem;
    use GlpiPlugin\Samlsso\Utility\IdpMetadataImporter as Importer;

    function check(bool $ok, string $what): void
    {
        if (!$ok) {
            throw new \Exception($what);
        }
        echo "✅ $what\n";
    }

    function makeCert(string $cn, int $days = 365): string
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
        openssl_x509_export(openssl_csr_sign($csr, null, $key, $days, ['digest_alg' => 'sha256']), $pem);
        return trim($pem);
    }

    function keyDescriptor(string $pem, string $use): string
    {
        $body = str_replace(['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----'], '', $pem);
        return "<md:KeyDescriptor use=\"$use\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>$body</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>";
    }

    function entity(string $id, string $keys, string $binding = 'HTTP-Redirect'): string
    {
        $bind = "urn:oasis:names:tc:SAML:2.0:bindings:$binding";
        return "<md:EntityDescriptor entityID=\"$id\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">$keys"
            . "<md:SingleLogoutService Binding=\"$bind\" Location=\"https://idp.test/slo\"/>"
            . "<md:SingleSignOnService Binding=\"$bind\" Location=\"https://idp.test/sso\"/>"
            . '</md:IDPSSODescriptor></md:EntityDescriptor>';
    }

    function metadata(string $inner): string
    {
        return '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' . $inner . '</md:EntitiesDescriptor>';
    }

    try {
        $first  = makeCert('first');
        $second = makeCert('second');
        $crypt  = makeCert('crypt');
        $keys   = keyDescriptor($first, 'signing') . keyDescriptor($second, 'signing') . keyDescriptor($crypt, 'encryption');
        $xml    = metadata(entity('https://idp.test', $keys));

        // Parsing
        $parsed = Importer::parse($xml);
        check($parsed['entity_id'] === 'https://idp.test' && $parsed['sso_url'] === 'https://idp.test/sso' && $parsed['slo_url'] === 'https://idp.test/slo', 'endpoints and entity ID are read');
        check(array_column($parsed['certificates'], 'subject') === ['first', 'second'], 'every signing certificate is kept, encryption one ignored');
        check(!str_contains($parsed['certificates'][0]['pem'], "\r") && $parsed['certificates'][0]['sha256'] === Importer::thumbprint($first), 'PEM has no CR and the thumbprint matches');

        $post = Importer::parse(metadata(entity('https://idp.test', $keys, 'HTTP-POST')));
        check($post['sso_url'] === '' && $post['slo_url'] === '' && count($post['warnings']) === 2, 'HTTP-POST only endpoints are not imported');

        $two = metadata(entity('https://a.test', $keys) . entity('https://b.test', $keys));
        check(isset(Importer::parse($two)['error']), 'several IdPs without a known entity ID is refused');
        check(Importer::parse($two, 'https://b.test')['entity_id'] === 'https://b.test', 'the configured entity ID picks the IdP');

        $xxe = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>' . $xml;
        foreach (['XXE' => $xxe, 'truncated' => substr($xml, 0, 80), 'SP only' => metadata(''), 'no certificate' => metadata(entity('x', ''))] as $case => $bad) {
            check(str_starts_with(Importer::parse($bad)['error'] ?? '', '⭕'), "$case metadata is refused");
        }

        // Fetch guards
        $calls = 0;
        Importer::$transport = function () use (&$calls, $xml): array {
            $calls++;
            return ['code' => 200, 'body' => $xml];
        };
        foreach (['http://idp.test/x', 'file:///etc/passwd', 'gopher://idp.test', 'https://u:p@idp.test/x', ''] as $url) {
            check(isset(Importer::fetch($url)['error']), "URL '$url' is refused");
        }
        check($calls === 0, 'refused URLs are never requested');
        check(Importer::fetch('https://10.0.0.1:8443/descriptor')['xml'] === $xml, 'private IP with a port is allowed');
        Importer::$transport = fn (): array => ['code' => 200, 'body' => str_repeat('a', Importer::MAX_BYTES + 1)];
        check(isset(Importer::fetch('https://idp.test')['error']), 'oversized metadata is refused');
        Importer::$transport = fn (): array => ['code' => 404, 'body' => 'secret page'];
        check(!str_contains(Importer::fetch('https://idp.test')['error'], 'secret'), 'error does not echo the response body');

        // Validators and multi certificate storage
        $validate = function (string $field, string $value): array {
            $method = new \ReflectionMethod(ConfigItem::class, $field);
            return $method->invoke(new ConfigEntity(), $value);
        };
        check($validate('idp_metadata_url', '')['eval'] === ConfigItem::VALID, 'metadata URL is optional');
        check($validate('idp_metadata_url', 'http://idp.test/x')['eval'] === ConfigItem::INVALID, 'HTTP metadata URL is invalid');
        check(ConfigItem::splitCertificates("$first\r\n$second\n") === [$first, $second], 'bundle is split into PEM blocks');
        check($validate('idp_certificate', "$first\n$second")['eval'] === ConfigItem::VALID, 'two certificates are valid');
        check($validate('idp_certificate', "$first\n" . substr($second, 0, 200))['eval'] === ConfigItem::INVALID, 'a truncated second block is rejected');
        check($validate('idp_certificate', "$first\nnot a certificate")['eval'] === ConfigItem::VALID, 'text around blocks is ignored');

        // Refresh
        global $DB;
        $DB = new MockDB();
        $table = Config::getTable();
        $row = [
            'id' => 7, 'is_deleted' => 0,
            'idp_entity_id' => 'https://idp.test',
            'idp_single_sign_on_service' => 'https://idp.test/sso',
            'idp_single_logout_service' => 'https://idp.test/slo',
            'idp_certificate' => "$second\n$first",
            'idp_metadata_url' => 'https://idp.test/descriptor',
        ];
        $refresh = function (array $override, string $body) use ($DB, $table, $row): array {
            $DB->setResponse($table, [array_merge($row, $override)]);
            $DB->updatedRows = [];
            Importer::$transport = fn (): array => ['code' => 200, 'body' => $body];
            return Importer::refresh(7, 'test');
        };

        $result = $refresh([], $xml);
        check($result['success'] && !$result['changed'] && $DB->updatedRows === [], 'same settings, any certificate order: no write');

        $result = $refresh(['idp_certificate' => $first], $xml);
        check($result['changed'] && array_keys($DB->updatedRows[0]['data']) === ['idp_certificate'], 'rotation writes the certificate bundle only');
        check(ConfigItem::splitCertificates($DB->updatedRows[0]['data']['idp_certificate']) === ConfigItem::splitCertificates("$first\n$second"), 'bundle holds both signing certificates');

        $result = $refresh(['idp_entity_id' => 'https://other.test'], $xml);
        check(!$result['success'] && $DB->updatedRows === [], 'entity ID mismatch: no write');
        $result = $refresh([], 'garbage');
        check(!$result['success'] && $DB->updatedRows === [], 'unreadable metadata: no write');
        $result = $refresh(['idp_certificate' => $first], metadata(entity('https://idp.test', $keys, 'HTTP-POST')));
        check(array_keys($DB->updatedRows[0]['data']) === ['idp_certificate'], 'missing endpoints never blank a field');

        echo "\nAll IdP metadata tests passed.\n";
        exit(0);
    } catch (\Throwable $e) {
        echo '❌ Test Failed: ' . $e->getMessage() . ' @ ' . basename($e->getFile()) . ':' . $e->getLine() . "\n";
        exit(1);
    }
}
