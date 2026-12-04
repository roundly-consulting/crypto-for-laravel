<?php

declare(strict_types=1);

namespace RoundlyConsulting\Crypto\Tests\Contract;

use Closure;
use RoundlyConsulting\Crypto\Aead\Aes256Gcm;
use RoundlyConsulting\Crypto\Asn1\DerDecoder;
use RoundlyConsulting\Crypto\Asn1\DerElement;
use RoundlyConsulting\Crypto\Codec\Base32;
use RoundlyConsulting\Crypto\Codec\Base64;
use RoundlyConsulting\Crypto\Codec\Base64Url;
use RoundlyConsulting\Crypto\Codec\Hex;
use RoundlyConsulting\Crypto\Cose\AuthenticatorData;
use RoundlyConsulting\Crypto\Cose\CborDecoder;
use RoundlyConsulting\Crypto\Cose\CoseKey;
use RoundlyConsulting\Crypto\Exceptions\CryptoException;
use RoundlyConsulting\Crypto\Hash\ConstantTime;
use RoundlyConsulting\Crypto\Hash\Digest;
use RoundlyConsulting\Crypto\Hash\HashAlgorithm;
use RoundlyConsulting\Crypto\Hash\Hkdf;
use RoundlyConsulting\Crypto\Hash\Hmac;
use RoundlyConsulting\Crypto\Jose\Claims;
use RoundlyConsulting\Crypto\Jose\Jwk;
use RoundlyConsulting\Crypto\Jose\Jws;
use RoundlyConsulting\Crypto\Otp\Hotp;
use RoundlyConsulting\Crypto\Otp\OtpAlgorithm;
use RoundlyConsulting\Crypto\Otp\ProvisioningUri;
use RoundlyConsulting\Crypto\Otp\Totp;
use RoundlyConsulting\Crypto\Random\Bytes;
use RoundlyConsulting\Crypto\Random\Csprng;
use RoundlyConsulting\Crypto\Random\Secret;
use RoundlyConsulting\Crypto\Random\Token;
use RoundlyConsulting\Crypto\Signature\Algorithm;
use RoundlyConsulting\Crypto\Signature\Ec\Der;
use RoundlyConsulting\Crypto\Signature\EdDSA;
use RoundlyConsulting\Crypto\Signature\Es;
use RoundlyConsulting\Crypto\Signature\Hs;
use RoundlyConsulting\Crypto\Signature\Key\EcKey;
use RoundlyConsulting\Crypto\Signature\Key\HmacSecret;
use RoundlyConsulting\Crypto\Signature\Key\OkpKey;
use RoundlyConsulting\Crypto\Signature\Key\RsaKey;
use RoundlyConsulting\Crypto\Signature\KeyVerifier;
use RoundlyConsulting\Crypto\Signature\Rs;
use RoundlyConsulting\Crypto\Testing\TestCertificates;
use RoundlyConsulting\Crypto\Testing\TestLeafOptions;
use RoundlyConsulting\Crypto\X509\Certificate;
use RoundlyConsulting\Crypto\X509\Chain;
use RuntimeException;

/**
 * The wire contracts the Rust twin (`crypto-for-rust-laravel`) is held to, generated here
 * because PHP is the reference. Each fixture is built from the package's own API.
 *
 * A builder receives the committed fixture (or null when regenerating). The random parts —
 * keys, ECDSA signatures, sealed boxes, minted certificates — are taken from it, every other
 * value is recomputed, so `build($committed) === $committed` proves the file still says what
 * PHP does today, and the random values still verify. `CRYPTO_REGENERATE_CONTRACT=1` rewrites
 * the files from scratch.
 */
final class ContractFixtures
{
    public const string DIRECTORY = __DIR__.'/../Fixtures/contract';

    /** A fixed message every signature fixture signs. */
    private const string MESSAGE = 'crypto-for-laravel contract message: héllo/wörld';

    /**
     * Fixture name → builder, in generation order (later builders read earlier fixtures).
     *
     * @return array<string, Closure(array<string, mixed>|null): array<string, mixed>>
     */
    public static function builders(): array
    {
        return [
            'codecs' => self::codecs(...),
            'hashing' => self::hashing(...),
            'aead' => self::aead(...),
            'otp' => self::otp(...),
            'keys' => self::keys(...),
            'signatures' => self::signatures(...),
            'jose' => self::jose(...),
            'asn1-cbor' => self::asn1Cbor(...),
            'x509' => self::x509(...),
        ];
    }

    public static function path(string $name): string
    {
        return self::DIRECTORY.'/'.$name.'.json';
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function committed(string $name): ?array
    {
        $path = self::path($name);

        if (! is_file($path)) {
            return null;
        }

        /** @var array<string, mixed> */
        return json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * @param  array<string, mixed>  $fixture
     */
    public static function encode(array $fixture): string
    {
        return json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)."\n";
    }

    // ── codecs ──────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function codecs(?array $previous): array
    {
        $vectors = ['', '00', 'ff', '66', '666f', '666f6f', '666f6f62', '666f6f6261', '666f6f626172',
            'fbff', 'fbffbf', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
            'deadbeefcafebabe00ff7f80', str_repeat('a5', 61)];

        $encode = [];

        foreach ($vectors as $hex) {
            $bytes = (string) hex2bin($hex);
            $encode[] = [
                'bytes' => $hex,
                'base64url' => Base64Url::encode($bytes),
                'base64' => Base64::encode($bytes),
                'base32' => Base32::encode($bytes),
                'hex' => Hex::encode($bytes),
            ];
        }

        $decode = [
            'base64url' => self::decodeCases(Base64Url::decode(...), ['Zg', 'Zm8', 'Zm9v', 'Zm9vYg', '-_8', 'AAEC',
                '', 'Zg==', 'Zm9v+', 'Zm9v/', 'Z', 'QR', 'QQ', 'Zm9vY', 'Zh', ' Zg', 'Zg ', 'Zm9v.', "Zg\n", 'é']),
            'base64' => self::decodeCases(Base64::decode(...), ['Zg==', 'Zm8=', 'Zm9v', '+/8=', 'AAEC',
                '', 'Zg', 'Zg=', 'Zh==', 'Zm9=', 'Zm9v====', '-_8=', 'Zm 9v', "Zm9v\n", 'Z===', '=Zm9', 'Zm=v']),
            'base32' => self::decodeCases(Base32::decode(...), ['', 'MY======', 'MZXQ====', 'MZXW6===', 'MZXW6YQ=',
                'MZXW6YTB', 'MZXW6YTBOI======', 'mzxw6ytboi', 'MZXW6YTBOI', 'ABCDEFGHIJKLMNOP', 'MZXW6YTB01',
                'MZXW 6YTB', 'MZ==XW6Y', 'MZXW6YTBOI==', 'MZXW6YTBOJ', 'MZXW6YTBO', '======', 'M', 'MZ=', 'MZXW6YT!']),
            'hex' => self::decodeCases(Hex::decode(...), ['', '00', 'ff', 'FF', 'deadBEEF', '0', 'abc', 'zz',
                '0x00', ' 00', 'éé']),
        ];

        $random = [];
        $csprng = new Csprng;

        foreach ([
            'bytes.zero' => static fn (): mixed => $csprng->bytes(0),
            'bytes.huge' => static fn (): mixed => $csprng->bytes(Bytes::MAXIMUM_LENGTH + 1),
            'token.short' => static fn (): mixed => $csprng->token(Token::MINIMUM_LENGTH - 1),
            'token.long' => static fn (): mixed => $csprng->token(Token::MAXIMUM_LENGTH + 1),
            'numeric.zero' => static fn (): mixed => $csprng->numeric(0),
            'alphanumeric.long' => static fn (): mixed => $csprng->alphanumeric(Token::MAXIMUM_LENGTH + 1),
            'alphabet.empty' => static fn (): mixed => $csprng->fromAlphabet('', 8),
            'alphabet.zero' => static fn (): mixed => $csprng->fromAlphabet('ab', 0),
            'secret.zero' => static fn (): mixed => $csprng->secret(0),
            'secret.long' => static fn (): mixed => $csprng->secret(Secret::MAXIMUM_CHARS + 1),
        ] as $call => $run) {
            $random[] = ['call' => $call, 'error' => self::error($run)];
        }

        return ['encode' => $encode, 'decode' => $decode, 'random' => $random];
    }

    /**
     * @param  Closure(string): string  $decode
     * @param  list<string>  $inputs
     * @return list<array<string, string>>
     */
    private static function decodeCases(Closure $decode, array $inputs): array
    {
        return array_map(static function (string $text) use ($decode): array {
            try {
                return ['text' => $text, 'bytes' => bin2hex($decode($text))];
            } catch (CryptoException $e) {
                return ['text' => $text, 'error' => $e->getMessage()];
            }
        }, $inputs);
    }

    // ── hashing ─────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function hashing(?array $previous): array
    {
        $messages = ['', '61', bin2hex('The quick brown fox jumps over the lazy dog'), bin2hex(str_repeat("\x00\xff", 100))];
        $digests = [];
        $peppers = [];
        $hmacs = [];
        $hkdf = [];
        $streams = [];

        foreach (HashAlgorithm::cases() as $algorithm) {
            $digest = new Digest($algorithm);

            foreach ($messages as $message) {
                $data = (string) hex2bin($message);
                $digests[] = ['algorithm' => $algorithm->value, 'data' => $message, 'raw' => bin2hex($digest->raw($data)), 'hex' => $digest->hex($data)];

                foreach ([null, '', ' ', 'pepper', str_repeat('k', 200)] as $pepper) {
                    $peppers[] = ['algorithm' => $algorithm->value, 'data' => $message, 'pepper' => $pepper, 'hex' => $digest->withPepper($data, $pepper)];
                    $stream = fopen('php://memory', 'w+b');

                    if ($stream === false) {
                        throw new RuntimeException('php://memory is unavailable.');
                    }

                    fwrite($stream, 'header:'.$data);
                    fseek($stream, 7);
                    $streams[] = ['algorithm' => $algorithm->value, 'data' => $message, 'pepper' => $pepper, 'hex' => $digest->stream($stream, $pepper)];
                    fclose($stream);
                }
            }

            $hmac = new Hmac($algorithm);

            foreach ([['', '6b6579'], ['61', '6b6579'], [$messages[2], bin2hex('key')], [$messages[3], bin2hex(str_repeat("\x0b", 200))]] as [$message, $key]) {
                $hmacs[] = [
                    'algorithm' => $algorithm->value,
                    'message' => $message,
                    'key' => $key,
                    'mac' => bin2hex($hmac->sign((string) hex2bin($message), (string) hex2bin($key))),
                    'macHex' => $hmac->signHex((string) hex2bin($message), (string) hex2bin($key)),
                ];
            }

            $derive = new Hkdf($algorithm);

            foreach ([[1, '', ''], [32, 'purpose', ''], [42, 'info', '000102030405060708090a0b0c'], [255 * strlen(hash($algorithm->value, '', true)), 'max', 'ff'], [0, '', ''], [255 * strlen(hash($algorithm->value, '', true)) + 1, '', '']] as [$length, $info, $salt]) {
                $case = ['algorithm' => $algorithm->value, 'ikm' => '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 'length' => $length, 'info' => $info, 'salt' => $salt];

                try {
                    $case['okm'] = bin2hex($derive->derive((string) hex2bin($case['ikm']), $length, $info, (string) hex2bin($salt)));
                } catch (CryptoException $e) {
                    $case['error'] = $e->getMessage();
                }

                $hkdf[] = $case;
            }
        }

        $errors = [];

        foreach ([
            'hmac.sign' => static fn (): string => (new Hmac)->sign('m', ''),
            'hkdf.empty' => static fn (): string => (new Hkdf)->derive('', 32),
        ] as $call => $run) {
            $errors[] = ['call' => $call, 'error' => self::error($run)];
        }

        $constantTime = [];

        foreach ([['a', 'a'], ['a', 'b'], ['', ''], ['', 'x'], ['abc', 'ab'], ['secret', 'secret']] as [$known, $user]) {
            $constantTime[] = ['known' => $known, 'user' => $user, 'equals' => ConstantTime::equals($known, $user)];
        }

        return [
            'digest' => $digests,
            'pepper' => $peppers,
            'stream' => $streams,
            'hmac' => $hmacs,
            'hmacVerifyEmptyKey' => (new Hmac)->verify('m', '', ''),
            'hkdf' => $hkdf,
            'errors' => $errors,
            'constantTime' => $constantTime,
        ];
    }

    // ── AEAD ────────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function aead(?array $previous): array
    {
        $aead = new Aes256Gcm;
        $key = str_repeat("\x42", 32);
        $encrypt = [];

        foreach ([['', '', ''], ['68656c6c6f', '', '696e766f696365733a3432'], [bin2hex(str_repeat('x', 100)), '000000000000000000000001', '']] as $index => [$plaintext, $nonce, $aad]) {
            $nonce = $nonce === '' ? bin2hex(str_repeat(chr($index), 12)) : $nonce;
            $encrypt[] = [
                'key' => bin2hex($key),
                'nonce' => $nonce,
                'plaintext' => $plaintext,
                'aad' => $aad,
                'ciphertext' => bin2hex($aead->encrypt($key, (string) hex2bin($nonce), (string) hex2bin($plaintext), (string) hex2bin($aad))),
            ];
        }

        /** @var list<array{key: string, plaintext: string, aad: string, sealed: string}> $sealed */
        $sealed = $previous['sealed'] ?? array_map(static function (array $case) use ($aead): array {
            $key = random_bytes(32);

            return [
                'key' => bin2hex($key),
                'plaintext' => $case[0],
                'aad' => $case[1],
                'sealed' => bin2hex($aead->seal($key, (string) hex2bin($case[0]), (string) hex2bin($case[1]))),
            ];
        }, [['', ''], ['7365637265742076616c7565', ''], ['7365637265742076616c7565', '7573657273']]);

        foreach ($sealed as $case) {
            if ($aead->open((string) hex2bin($case['key']), (string) hex2bin($case['sealed']), (string) hex2bin($case['aad'])) !== hex2bin($case['plaintext'])) {
                throw new RuntimeException('A committed sealed box no longer opens.');
            }
        }

        $first = $sealed[2];
        $flip = static function (string $hex, int $at): string {
            $bytes = (string) hex2bin($hex);
            $bytes[$at] = chr(ord($bytes[$at]) ^ 0x01);

            return bin2hex($bytes);
        };
        $rejects = [];

        foreach ([
            ['key' => $first['key'], 'sealed' => $first['sealed'], 'aad' => ''],
            ['key' => $first['key'], 'sealed' => $first['sealed'], 'aad' => bin2hex('other')],
            ['key' => $flip($first['key'], 0), 'sealed' => $first['sealed'], 'aad' => $first['aad']],
            ['key' => $first['key'], 'sealed' => $flip($first['sealed'], 0), 'aad' => $first['aad']],
            ['key' => $first['key'], 'sealed' => $flip($first['sealed'], 13), 'aad' => $first['aad']],
            ['key' => $first['key'], 'sealed' => $flip($first['sealed'], intdiv(strlen($first['sealed']), 2) - 1), 'aad' => $first['aad']],
            ['key' => $first['key'], 'sealed' => substr($first['sealed'], 0, 54), 'aad' => $first['aad']],
            ['key' => $first['key'], 'sealed' => substr($first['sealed'], 0, 56), 'aad' => $first['aad']],
            ['key' => '00', 'sealed' => $first['sealed'], 'aad' => ''],
        ] as $case) {
            $case['error'] = self::error(static fn (): string => $aead->open((string) hex2bin($case['key']), (string) hex2bin($case['sealed']), (string) hex2bin($case['aad'])));
            $rejects[] = $case;
        }

        $parameters = [];

        foreach ([[31, 12], [33, 12], [32, 11], [32, 13], [0, 12]] as [$keyLength, $nonceLength]) {
            $parameters[] = [
                'keyLength' => $keyLength,
                'nonceLength' => $nonceLength,
                'error' => self::error(static fn (): string => $aead->encrypt(str_repeat("\x01", $keyLength), str_repeat("\x02", $nonceLength), 'p')),
            ];
        }

        return ['encrypt' => $encrypt, 'sealed' => $sealed, 'reject' => $rejects, 'parameters' => $parameters];
    }

    // ── OTP ─────────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function otp(?array $previous): array
    {
        $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        $hotp = [];

        foreach (OtpAlgorithm::cases() as $algorithm) {
            foreach ([6, 7, 8, 9, 10] as $digits) {
                foreach ([0, 1, 9, 1234567890, PHP_INT_MAX, -1] as $counter) {
                    $hotp[] = ['algorithm' => $algorithm->value, 'digits' => $digits, 'secret' => $secret, 'counter' => $counter, 'code' => (new Hotp($algorithm, $digits))->at($secret, $counter)];
                }
            }
        }

        $totp = [];

        foreach ([[OtpAlgorithm::Sha1, 6, 30], [OtpAlgorithm::Sha256, 8, 30], [OtpAlgorithm::Sha512, 8, 60], [OtpAlgorithm::Sha1, 10, 1]] as [$algorithm, $digits, $period]) {
            $generator = new Totp($algorithm, $digits, $period);

            foreach ([0, 59, 1111111109, 1234567890, 2000000000, 20000000000, -31] as $timestamp) {
                $totp[] = [
                    'algorithm' => $algorithm->value,
                    'digits' => $digits,
                    'period' => $period,
                    'secret' => 'ABCDEFGHIJKLMNOP',
                    'timestamp' => $timestamp,
                    'timestep' => $generator->timestepAt($timestamp),
                    'code' => $generator->codeAt('ABCDEFGHIJKLMNOP', $timestamp),
                ];
            }
        }

        $verify = [];
        $default = new Totp;
        $now = 1700000000;

        foreach ([[0, 0], [-30, 1], [30, 1], [-60, 1], [-60, 2], [300, 10], [330, 10]] as [$offset, $window]) {
            $code = $default->codeAt($secret, $now + $offset);
            $verify[] = ['secret' => $secret, 'code' => $code, 'window' => $window, 'timestamp' => $now, 'matched' => $default->verify($secret, $code, $window, $now)];
        }

        foreach (['', '12345', '1234567', '12345a', ' 12345'] as $code) {
            $verify[] = ['secret' => $secret, 'code' => $code, 'window' => 1, 'timestamp' => $now, 'matched' => $default->verify($secret, $code, 1, $now)];
        }

        $uris = [];

        foreach ([
            [$secret, 'alice@example.com', 'Acme', OtpAlgorithm::Sha1, 6, 30],
            ['gezdgnbvgy3tqojq', 'Jána Nováková', 'Roundly & Co/Ltd', OtpAlgorithm::Sha256, 8, 60],
            ['MZXW6YTBOI======', 'a:b?c=d#e', 'x+y z~_.-', OtpAlgorithm::Sha512, 10, 1],
        ] as [$s, $label, $issuer, $algorithm, $digits, $period]) {
            $uris[] = ['secret' => $s, 'label' => $label, 'issuer' => $issuer, 'algorithm' => $algorithm->value, 'digits' => $digits, 'period' => $period, 'uri' => ProvisioningUri::totp($s, $label, $issuer, $algorithm, $digits, $period)];
        }

        $errors = [];

        foreach ([
            'hotp.digits5' => static fn (): mixed => new Hotp(OtpAlgorithm::Sha1, 5),
            'hotp.digits11' => static fn (): mixed => new Hotp(OtpAlgorithm::Sha1, 11),
            'totp.period0' => static fn (): mixed => new Totp(OtpAlgorithm::Sha1, 6, 0),
            'totp.window11' => static fn (): mixed => (new Totp)->verify($secret, '123456', 11, 0),
            'totp.windowNegative' => static fn (): mixed => (new Totp)->verify($secret, '123456', -1, 0),
            'hotp.emptySecret' => static fn (): mixed => (new Hotp)->at('', 0),
            'hotp.shortSecret' => static fn (): mixed => (new Hotp)->at('MZXW6YTBOI', 0),
            'hotp.zeroSecret' => static fn (): mixed => (new Hotp)->at('AAAAAAAAAAAAAAAA', 0),
            'hotp.badBase32' => static fn (): mixed => (new Hotp)->at('GEZDGNBVGY3TQOJ1', 0),
            'uri.digits' => static fn (): mixed => ProvisioningUri::totp($secret, 'a', 'b', digits: 5),
            'uri.period' => static fn (): mixed => ProvisioningUri::totp($secret, 'a', 'b', period: 0),
            'uri.emptySecret' => static fn (): mixed => ProvisioningUri::totp('', 'a', 'b'),
        ] as $call => $run) {
            $errors[] = ['call' => $call, 'error' => self::error($run)];
        }

        return ['hotp' => $hotp, 'totp' => $totp, 'verify' => $verify, 'uri' => $uris, 'errors' => $errors];
    }

    // ── keys ────────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function keys(?array $previous): array
    {
        /** @var array<string, mixed> $previousRsa */
        $previousRsa = $previous['rsa'] ?? [];
        $rsaPrivate = is_string($previousRsa['private'] ?? null) ? $previousRsa['private'] : RsaKey::generate(2048)->privatePem();
        $rsa = RsaKey::private($rsaPrivate);
        $rsaPublic = RsaKey::public($rsa->publicPem());
        $pkcs1 = self::pem('RSA PRIVATE KEY', self::pkcs8Inner($rsaPrivate));
        $pkcs1Public = self::pem('RSA PUBLIC KEY', self::derSequence(self::derInteger($rsa->modulus()).self::derInteger($rsa->exponent())));

        foreach ([$pkcs1 => 'private', $pkcs1Public => 'public'] as $pem => $kind) {
            $loaded = $kind === 'private' ? RsaKey::private($pem) : RsaKey::public($pem);

            if ($loaded->publicPem() !== $rsa->publicPem()) {
                throw new RuntimeException('A PKCS#1 form does not load to the same key.');
            }
        }

        $ec = [];

        foreach (['P-256', 'P-384', 'P-521'] as $curve) {
            /** @var array<string, mixed> $previousEc */
            $previousEc = $previous['ec'][$curve] ?? [];
            $private = is_string($previousEc['private'] ?? null) ? $previousEc['private'] : EcKey::generate($curve)->privatePem();
            $key = EcKey::private($private);
            $coordinates = $key->coordinates();
            $ec[$curve] = [
                'private' => $private,
                'public' => $key->publicPem(),
                'x' => Base64Url::encode($coordinates->x),
                'y' => Base64Url::encode($coordinates->y),
                'jwk' => Jwk::fromPublicKey($key)->toArray(),
                'thumbprint' => Jwk::fromPublicKey($key)->thumbprint(),
            ];
        }

        $sec1 = (string) file_get_contents(__DIR__.'/../Fixtures/keys/ec-private.pem');
        $sec1Key = EcKey::private($sec1);

        /** @var array<string, mixed> $previousEd */
        $previousEd = $previous['ed25519'] ?? [];
        $edSecret = is_string($previousEd['secret'] ?? null) ? (string) hex2bin($previousEd['secret']) : (string) OkpKey::generate()->secretKey;
        $ed = OkpKey::fromSecretKey($edSecret);

        $acme = [];

        foreach (['acme-account-rsa', 'acme-account-ec', 'rsa-private'] as $name) {
            $pem = (string) file_get_contents(__DIR__.'/../Fixtures/keys/'.$name.'.pem');
            $key = str_contains($name, 'ec') ? EcKey::private($pem) : RsaKey::private($pem);
            $acme[$name] = ['private' => $pem, 'public' => $key->publicPem(), 'jwk' => Jwk::fromPublicKey($key)->toArray(), 'thumbprint' => Jwk::fromPublicKey($key)->thumbprint()];
        }

        $weak = (string) file_get_contents(__DIR__.'/../Fixtures/keys/weak-1024-public.pem');
        $huge = (string) file_get_contents(__DIR__.'/../Fixtures/keys/rsa-9216-public.pem');
        $errors = [];

        foreach ([
            'rsa.public.weak' => static fn (): mixed => RsaKey::public($weak),
            'rsa.public.huge' => static fn (): mixed => RsaKey::public($huge),
            'rsa.public.ec' => static fn (): mixed => RsaKey::public($ec['P-256']['public']),
            'rsa.public.garbage' => static fn (): mixed => RsaKey::public('-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----'),
            'rsa.public.file' => static fn (): mixed => RsaKey::public('file:///etc/hosts -----BEGIN '),
            'rsa.public.private' => static fn (): mixed => RsaKey::public($rsaPrivate),
            'rsa.private.public' => static fn (): mixed => RsaKey::private($rsa->publicPem()),
            'rsa.private.ec' => static fn (): mixed => RsaKey::private($ec['P-256']['private']),
            'rsa.modulus.empty' => static fn (): mixed => RsaKey::fromModulusExponent('', "\x01\x00\x01"),
            'rsa.modulus.huge' => static fn (): mixed => RsaKey::fromModulusExponent("\x00".str_repeat("\xff", 1025), "\x01\x00\x01"),
            'rsa.exponent.even' => static fn (): mixed => RsaKey::fromModulusExponent($rsa->modulus(), "\x01\x00\x00"),
            'rsa.exponent.one' => static fn (): mixed => RsaKey::fromModulusExponent($rsa->modulus(), "\x00\x01"),
            'rsa.generate.small' => static fn (): mixed => RsaKey::generate(1024),
            'rsa.generate.huge' => static fn (): mixed => RsaKey::generate(8193),
            'rsa.privatePem.public' => static fn (): mixed => $rsaPublic->privatePem(),
            'ec.public.rsa' => static fn (): mixed => EcKey::public($rsa->publicPem()),
            'ec.private.rsa' => static fn (): mixed => EcKey::private($rsaPrivate),
            'ec.coordinates.short' => static fn (): mixed => EcKey::fromCoordinates(str_repeat("\x01", 31), str_repeat("\x01", 32)),
            'ec.coordinates.curve' => static fn (): mixed => EcKey::fromCoordinates(str_repeat("\x01", 32), str_repeat("\x01", 32), 'P-192'),
            'ec.generate.curve' => static fn (): mixed => EcKey::generate('secp256k1'),
            'ec.privatePem.public' => static fn (): mixed => EcKey::public($ec['P-256']['public'])->privatePem(),
            'okp.public.short' => static fn (): mixed => OkpKey::ed25519(str_repeat("\x01", 31)),
            'okp.secret.short' => static fn (): mixed => OkpKey::fromSecretKey(str_repeat("\x01", 63)),
            'okp.secret.mismatch' => static fn (): mixed => OkpKey::fromSecretKey(substr($edSecret, 0, 32).str_repeat("\x01", 32)),
            'hmac.empty' => static fn (): mixed => HmacSecret::fromString(''),
            'hmac.short' => static fn (): mixed => HmacSecret::fromString(str_repeat('ab', 15)),
            'hmac.repeated' => static fn (): mixed => HmacSecret::fromString(str_repeat('a', 64)),
            'hmac.pem' => static fn (): mixed => HmacSecret::fromString($rsa->publicPem()),
            'hmac.pemBom' => static fn (): mixed => HmacSecret::fromString("\xEF\xBB\xBF  ".$rsa->publicPem()),
            'hmac.der' => static fn (): mixed => HmacSecret::fromString(Base64::decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $rsa->publicPem()))),
            'hmac.generate.short' => static fn (): mixed => HmacSecret::generate(31),
            'hmac.generate.long' => static fn (): mixed => HmacSecret::generate(1025),
            'hs.short384' => static fn (): mixed => new Hs(HmacSecret::fromString(str_repeat('0123456789abcdef', 2)), Algorithm::HS384),
            'hs.rs256' => static fn (): mixed => new Hs(HmacSecret::fromString(str_repeat('0123456789abcdef', 4)), Algorithm::RS256),
            'rs.hs256' => static fn (): mixed => new Rs($rsa, Algorithm::HS256),
            'rs.sign.public' => static fn (): mixed => (new Rs($rsaPublic))->sign('m'),
            'es.sign.public' => static fn (): mixed => (new Es(EcKey::public($ec['P-256']['public'])))->sign('m'),
            'eddsa.sign.public' => static fn (): mixed => (new EdDSA(OkpKey::ed25519($ed->publicKey)))->sign('m'),
        ] as $call => $run) {
            $errors[] = ['call' => $call, 'error' => self::error($run)];
        }

        $hmacAccepted = [];

        foreach ([str_repeat('0123456789abcdef', 2), str_repeat('0123456789abcdef', 4), 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab', '-----BEGIX-----'.str_repeat('x', 20)] as $secret) {
            $hmacAccepted[] = bin2hex(HmacSecret::fromString($secret)->value);
        }

        return [
            'rsa' => [
                'private' => $rsaPrivate,
                'privatePkcs1' => $pkcs1,
                'public' => $rsa->publicPem(),
                'publicPkcs1' => $pkcs1Public,
                'modulus' => Base64Url::encode($rsa->modulus()),
                'exponent' => Base64Url::encode($rsa->exponent()),
                'jwk' => Jwk::fromPublicKey($rsa)->toArray(),
                'thumbprint' => Jwk::fromPublicKey($rsa)->thumbprint(),
                'thumbprintSha1' => Jwk::fromPublicKey($rsa)->thumbprint(HashAlgorithm::Sha1),
                'thumbprintSha384' => Jwk::fromPublicKey($rsa)->thumbprint(HashAlgorithm::Sha384),
                'thumbprintSha512' => Jwk::fromPublicKey($rsa)->thumbprint(HashAlgorithm::Sha512),
            ],
            'ec' => $ec,
            'ecSec1' => ['private' => $sec1, 'public' => $sec1Key->publicPem(), 'jwk' => Jwk::fromPublicKey($sec1Key)->toArray()],
            'ed25519' => [
                'secret' => bin2hex($edSecret),
                'public' => bin2hex($ed->publicKey),
                'publicPem' => $ed->publicPem(),
                'jwk' => Jwk::fromPublicKey($ed)->toArray(),
                'thumbprint' => Jwk::fromPublicKey($ed)->thumbprint(),
            ],
            'fixtures' => $acme,
            'hmacAccepted' => $hmacAccepted,
            'errors' => $errors,
        ];
    }

    // ── signatures ──────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function signatures(?array $previous): array
    {
        $keys = self::committed('keys') ?? throw new RuntimeException('keys.json must exist first.');
        /** @var array{rsa: array{private: string}, ec: array<string, array{private: string, public: string}>, ed25519: array{secret: string}} $keys */
        $hmacSecret = HmacSecret::fromString(str_repeat('0123456789abcdef', 4));
        $rsa = RsaKey::private($keys['rsa']['private']);
        $ed = OkpKey::fromSecretKey((string) hex2bin($keys['ed25519']['secret']));
        $messages = ['', self::MESSAGE, str_repeat("\x00\x01\xfe\xff", 64)];
        $deterministic = [];

        foreach ($messages as $message) {
            foreach ([
                'HS256' => new Hs($hmacSecret, Algorithm::HS256),
                'HS384' => new Hs($hmacSecret, Algorithm::HS384),
                'HS512' => new Hs($hmacSecret, Algorithm::HS512),
                'RS256' => new Rs($rsa, Algorithm::RS256),
                'RS384' => new Rs($rsa, Algorithm::RS384),
                'RS512' => new Rs($rsa, Algorithm::RS512),
                'EdDSA' => new EdDSA($ed),
            ] as $alg => $signer) {
                $deterministic[] = ['alg' => $alg, 'message' => bin2hex($message), 'signature' => bin2hex($signer->sign($message))];
            }
        }

        /** @var list<array{curve: string, message: string, signature: string}> $ecdsa */
        $ecdsa = $previous['ecdsa'] ?? [];

        if ($ecdsa === []) {
            foreach ($keys['ec'] as $curve => $pair) {
                foreach ($messages as $message) {
                    $ecdsa[] = ['curve' => $curve, 'message' => bin2hex($message), 'signature' => bin2hex((new Es(EcKey::private($pair['private'])))->sign($message))];
                }
            }
        }

        $verifier = new KeyVerifier;

        foreach ($ecdsa as $index => $case) {
            $public = EcKey::public($keys['ec'][$case['curve']]['public']);
            $raw = (string) hex2bin($case['signature']);
            $message = (string) hex2bin($case['message']);

            if (! (new Es($public))->verify($message, $raw) || ! $verifier->verify($public, $message, Der::fromRaw($raw, $public->coordinateBytes()))) {
                throw new RuntimeException('A committed ECDSA signature no longer verifies.');
            }

            $ecdsa[$index]['der'] = bin2hex(Der::fromRaw($raw, $public->coordinateBytes()));
        }

        $der = [];

        foreach (['3006020101020101', '30060201000201ff', '3007020200ff020101', '300602017f020180', '3008020200800202007f',
            '3006020101020101ff', '310602010102010100', '30070201010281010100', '3006020100020100', '3005020101020101',
            '308106020101020101', '30060201010201', '3007020101020200017f', '300602ff00020101'] as $hex) {
            $bytes = (string) hex2bin($hex);
            $case = ['der' => $hex, 'valid' => Der::isValid($bytes)];

            try {
                $case['raw'] = bin2hex(Der::toRaw($bytes, 32));
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $der[] = $case;
        }

        $fromRaw = [];

        foreach ([[str_repeat('00', 32).str_repeat('00', 32), 32], [str_repeat('80', 32).str_repeat('01', 32), 32], ['00'.str_repeat('7f', 47).str_repeat('ff', 48), 48], [str_repeat('01', 66).str_repeat('02', 66), 66], [str_repeat('01', 63), 32]] as [$raw, $coordinates]) {
            $case = ['raw' => $raw, 'coordinateBytes' => $coordinates];

            try {
                $case['der'] = bin2hex(Der::fromRaw((string) hex2bin($raw), $coordinates));
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $fromRaw[] = $case;
        }

        $rejected = [];
        $edPublic = OkpKey::ed25519($ed->publicKey);

        foreach ([
            'RS256 empty' => (new Rs(RsaKey::public($rsa->publicPem())))->verify(self::MESSAGE, ''),
            'RS256 other message' => (new Rs(RsaKey::public($rsa->publicPem())))->verify('x', (new Rs($rsa))->sign(self::MESSAGE)),
            'HS256 truncated' => (new Hs($hmacSecret))->verify(self::MESSAGE, substr((new Hs($hmacSecret))->sign(self::MESSAGE), 0, 31)),
            'EdDSA 63 bytes' => (new EdDSA($edPublic))->verify(self::MESSAGE, str_repeat("\x00", 63)),
            'EdDSA zero' => (new EdDSA($edPublic))->verify(self::MESSAGE, str_repeat("\x00", 64)),
            'ES256 wrong length' => (new Es(EcKey::public($keys['ec']['P-256']['public'])))->verify(self::MESSAGE, str_repeat("\x01", 63)),
            'ES256 zero' => (new Es(EcKey::public($keys['ec']['P-256']['public'])))->verify(self::MESSAGE, str_repeat("\x00", 64)),
        ] as $case => $result) {
            $rejected[] = ['case' => $case, 'verified' => $result];
        }

        return [
            'hmacSecret' => bin2hex($hmacSecret->value),
            'deterministic' => $deterministic,
            'ecdsa' => $ecdsa,
            'derToRaw' => $der,
            'derFromRaw' => $fromRaw,
            'rejected' => $rejected,
        ];
    }

    // ── JOSE ────────────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function jose(?array $previous): array
    {
        $keys = self::committed('keys') ?? throw new RuntimeException('keys.json must exist first.');
        /** @var array{rsa: array{private: string, public: string}, ec: array<string, array{private: string, public: string}>, ed25519: array{secret: string, public: string}} $keys */
        $jws = new Jws;
        $hmacSecret = HmacSecret::fromString(str_repeat('0123456789abcdef', 4));
        $rsa = RsaKey::private($keys['rsa']['private']);
        $ed = OkpKey::fromSecretKey((string) hex2bin($keys['ed25519']['secret']));
        $signers = [
            'HS256' => new Hs($hmacSecret, Algorithm::HS256),
            'HS512' => new Hs($hmacSecret, Algorithm::HS512),
            'RS256' => new Rs($rsa, Algorithm::RS256),
            'RS384' => new Rs($rsa, Algorithm::RS384),
            'EdDSA' => new EdDSA($ed),
        ];
        $payloads = [
            [],
            ['sub' => 'alice', 'exp' => 1700000000, 'iat' => 1690000000],
            ['iss' => 'https://example.com/a/b', 'name' => 'Jána Nováková 😀', 'ctl' => "tab\there\nnew\x01\x1f\x7f", 'html' => '<a href="x">&\'</a>', 'back' => 'c:\\path'],
            ['f' => [1.0, 0.1, 1e25, 1e-7, 1.5e300, 123456789012345678.0, 1e15, 1e16, 1e17, 0.00001, 0.0001, -0.0, 3.0e-5, 1e22, -2.5, 100.0], 'i' => [0, -1, PHP_INT_MAX, PHP_INT_MIN]],
            ['nested' => ['b' => 1, 'a' => [true, false, null], 'empty' => [], 'obj' => ['z' => 'last', 'y' => 'first']], 'list' => ['x', 'y']],
            ['0' => 'zero', '1' => 'one'],
        ];
        $headers = [[], ['kid' => 'k1'], ['typ' => 'at+jwt', 'kid' => 'key/1', 'alg' => 'none', 'x5t#S256' => 'abc'], ['cty' => 'JWT', 'jku' => 'https://example.com/.well-known/jwks.json']];
        $compact = [];

        foreach ($signers as $alg => $signer) {
            foreach ($payloads as $index => $payload) {
                $header = $headers[$index % count($headers)];
                $token = $jws->sign($header, $payload, $signer);
                $compact[] = [
                    'alg' => $alg,
                    'header' => self::phpJson($header),
                    'payload' => self::phpJson((object) $payload),
                    'token' => $token,
                ];
                $jws->verify($token, $signer, Algorithm::from($alg));
            }
        }

        /** @var list<array{curve: string, token: string}> $ecdsaTokens */
        $ecdsaTokens = $previous['ecdsaTokens'] ?? [];

        if ($ecdsaTokens === []) {
            foreach ($keys['ec'] as $curve => $pair) {
                $ecdsaTokens[] = ['curve' => $curve, 'token' => $jws->sign(['kid' => $curve], $payloads[1], new Es(EcKey::private($pair['private'])))];
            }
        }

        foreach ($ecdsaTokens as $case) {
            $public = EcKey::public($keys['ec'][$case['curve']]['public']);
            $jws->verify($case['token'], new Es($public), $public->algorithm());
        }

        $flattened = [];
        $acmeJwk = Jwk::fromPublicKey($rsa)->toArray();

        foreach ([
            ['protected' => ['nonce' => 'abc', 'url' => 'https://acme.example/new-order', 'jwk' => $acmeJwk], 'payload' => '{"identifiers":[{"type":"dns","value":"example.com"}]}', 'alg' => 'RS256'],
            ['protected' => ['kid' => 'https://acme.example/acct/1', 'nonce' => 'n', 'url' => 'https://acme.example/order/1', 'alg' => 'HS256'], 'payload' => '', 'alg' => 'EdDSA'],
            ['protected' => [], 'payload' => "bin\x00ary", 'alg' => 'HS256'],
        ] as $case) {
            $flattened[] = [
                'alg' => $case['alg'],
                'protected' => self::phpJson($case['protected']),
                'payload' => bin2hex($case['payload']),
                'jws' => $jws->flattened($case['protected'], $case['payload'], $signers[$case['alg']])->jsonSerialize(),
            ];
        }

        $hs = $signers['HS256'];
        $valid = $jws->sign(['kid' => 'k'], ['sub' => 'a'], $hs);
        [$h, $p, $s] = explode('.', $valid);
        $verifyErrors = [];

        foreach ([
            ['token' => $valid, 'alg' => 'HS512'],
            ['token' => str_repeat('a', 8193), 'alg' => 'HS256'],
            ['token' => $h.'.'.$p, 'alg' => 'HS256'],
            ['token' => $valid.'.x', 'alg' => 'HS256'],
            ['token' => '!!.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('not json').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('[1]').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('{"alg":"HS256","crit":["b64"]}').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('{"alg":"none"}').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('{"alg":"hs256"}').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => Base64Url::encode('{"alg":["HS256"]}').'.'.$p.'.'.$s, 'alg' => 'HS256'],
            ['token' => $h.'.'.Base64Url::encode('"string"').'.'.$s, 'alg' => 'HS256'],
            ['token' => $h.'.'.Base64Url::encode(' []').'.'.$s, 'alg' => 'HS256'],
            ['token' => $h.'.'.$p.'.'.Base64Url::encode('forged'), 'alg' => 'HS256'],
            ['token' => $h.'.'.$p.'.', 'alg' => 'HS256'],
        ] as $case) {
            $case['error'] = self::error(static fn (): mixed => $jws->verify($case['token'], $hs, Algorithm::from($case['alg'])));
            $verifyErrors[] = $case;
        }

        $claims = [];

        foreach ([
            '{"n":5}', '{"n":5.0}', '{"n":5.5}', '{"n":"5"}', '{"n":1e19}', '{"n":-9223372036854775808}', '{"n":9223372036854775807}',
            '{"n":9223372036854775808}', '{"n":-1e300}', '{"n":true}', '{"n":null}', '{}', '{"n":["a","b"]}', '{"n":["a",1]}',
            '{"n":{"a":"b"}}', '{"n":[]}', '{"n":"text"}',
        ] as $json) {
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            $bag = new Claims($decoded);
            $claims[] = [
                'claims' => $json,
                'has' => $bag->has('n'),
                'string' => self::attempt(static fn (): string => $bag->string('n')),
                'int' => self::attempt(static fn (): int => $bag->int('n')),
                'list' => self::attempt(static fn (): array => $bag->list('n')),
            ];
        }

        $temporal = [];
        $now = 1700000000;

        foreach ([
            ['exp' => $now + 1], ['exp' => $now], ['exp' => $now - 5], ['exp' => $now + 10, 'nbf' => $now + 1], ['exp' => $now + 10, 'nbf' => $now + 5],
            ['exp' => $now + 10, 'iat' => $now + 1], ['exp' => $now + 10, 'iat' => $now + 6], [], ['exp' => '1'], ['exp' => $now + 10, 'nbf' => 'soon'],
        ] as $payload) {
            foreach ([0, 5] as $leeway) {
                $temporal[] = [
                    'claims' => self::phpJson((object) $payload),
                    'now' => $now,
                    'leeway' => $leeway,
                    'error' => self::temporalError(new Claims($payload), $leeway, $now),
                ];
            }
        }

        $jwkAccept = [];
        $rfc7638 = (string) file_get_contents(__DIR__.'/../Fixtures/rfc7638-a1.json');
        $documents = [
            $rfc7638,
            (string) json_encode(Jwk::fromPublicKey(EcKey::public($keys['ec']['P-256']['public']))->withKid('ec-1')->withUse('sig')->withAlg(Algorithm::ES256), JSON_THROW_ON_ERROR),
            (string) json_encode(Jwk::fromPublicKey(EcKey::public($keys['ec']['P-384']['public'])), JSON_THROW_ON_ERROR),
            (string) json_encode(Jwk::fromPublicKey(EcKey::public($keys['ec']['P-521']['public'])), JSON_THROW_ON_ERROR),
            '{"kty":"OKP","crv":"Ed25519","x":"'.Base64Url::encode((string) hex2bin($keys['ed25519']['public'])).'"}',
            '{"kty":"RSA","n":"'.Base64Url::encode($rsa->modulus()).'","e":"AQAB","alg":"RS512"}',
            '{"kty":"RSA","n":"'.Base64Url::encode($rsa->modulus()).'","e":"AQAB","kid":"a","kid":"b"}',
        ];

        foreach ($documents as $document) {
            $jwk = Jwk::fromJson($document);
            $public = $jwk->publicKey();
            $jwkAccept[] = [
                'json' => $document,
                'members' => $jwk->toArray(),
                'required' => $jwk->requiredMembers(),
                'algorithm' => $jwk->algorithm()->value,
                'thumbprint' => $jwk->thumbprint(),
                'thumbprintSha512' => $jwk->thumbprint(HashAlgorithm::Sha512),
                'keyJwk' => Jwk::fromPublicKey($public)->toArray(),
            ];
        }

        $n = Base64Url::encode($rsa->modulus());
        $x = Base64Url::encode(str_repeat("\x01", 32));
        $jwkReject = [];

        foreach ([
            '', '[]', '5', '"x"', '{', '{"kty":"RSA"', '{"a":{"b":{"c":{"d":1}}}}', '{"kty":"oct","k":"AAAA"}', '{"kty":"ec","crv":"P-256","x":"'.$x.'","y":"'.$x.'"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","d":"AAAA"}', '{"kty":"EC","crv":"P-256","x":"'.$x.'","y":"'.$x.'","d":"AA","p":"AA"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","x5c":["AAAA"]}', '{"kty":"RSA","n":"'.$n.'"}', '{"kty":"RSA","n":"'.$n.'","e":65537}',
            '{"kty":"RSA","n":"AAEC","e":"AQAB"}', '{"kty":"RSA","n":"'.$n.'","e":"AQAB+"}', '{"kty":"RSA","n":"'.$n.'","e":"AQAB","alg":"ES256"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","use":"enc"}', '{"kty":"RSA","n":"'.$n.'","e":"AQAB","kid":""}',
            '{"kty":"EC","crv":"P-384","x":"'.$x.'","y":"'.$x.'"}', '{"kty":"EC","crv":"secp256k1","x":"'.$x.'","y":"'.$x.'"}',
            '{"kty":"OKP","crv":"X25519","x":"'.$x.'"}', '{"kty":"OKP","crv":"Ed25519","x":"AAEC"}', '{"kty":"EC","crv":"P-256","x":"'.$x.'","y":"'.$x.'","alg":"ES384"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","kid":7}', '{"kty":1}', '{"kty":true}', '{"kty":null}', '{"kty":["RSA"]}', '{"kty":"RSA","n":"'.str_repeat('A', 8193).'","e":"AQAB"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","n2":"x"}', '{"0":"RSA"}', '{"kty":"EC","crv":"P-256","x":"'.$x.'","y":"'.Base64Url::encode(str_repeat("\x01", 33)).'"}',
            '{"kty":"RSA","n":"'.Base64Url::encode(str_repeat("\x01", 128)).'","e":"AQAB"}',
            '{"kty":"EC","crv":"P-256","x":"'.$x.'","y":"'.$x.'"}',
            '{"kty":"RSA","n":"'.$n.'","e":"AQAB","alg":"RS1"}',
            str_repeat(' ', 16385),
            "{\"kty\":\"RSA\x01\"}", '{"kty":"\ud800"}', '{"kty":"\ud83d\ude00\u00e9\n\/"}', '{"kty":1.5e3}', '{"kty":-0}', '{"kty":"RSA","kty":"EC"}',
            '{"kty":"RSA",}', '{"kty":"RSA"} x', "\t{ \"kty\" : [ true , false , null , { } ] }\r\n", '{"kty":"\x"}', '{"kty":01}', '{"kty":1.}', '{"kty":.5}', '{"kty":1e}',
            '{"kty":tru}', '{"kty":"RSA"', '{"kty"}', '{"kty":"a\u12"}', '{"a":[[[1]]]}',
        ] as $json) {
            // PHP 8.6 appends " near location L:C" to json_last_error_msg(); the contract pins the
            // part every supported PHP version shares.
            $error = self::error(static fn (): mixed => Jwk::fromJson($json)->publicKey());
            $jwkReject[] = ['json' => $json, 'error' => (string) preg_replace('/ near location \d+:\d+\.$/', '.', $error)];
        }

        $jwkErrors = [];
        $base = Jwk::fromPublicKey($rsa);

        foreach ([
            'withKid.empty' => static fn (): mixed => $base->withKid(''),
            'withUse.enc' => static fn (): mixed => $base->withUse('enc'),
            'withAlg.ES256' => static fn (): mixed => $base->withAlg(Algorithm::ES256),
            'withAlg.ec.ES384' => static fn (): mixed => Jwk::fromPublicKey(EcKey::public($keys['ec']['P-256']['public']))->withAlg(Algorithm::ES384),
            'withAlg.okp.RS256' => static fn (): mixed => Jwk::fromPublicKey($ed)->withAlg(Algorithm::RS256),
        ] as $call => $run) {
            $jwkErrors[] = ['call' => $call, 'error' => self::error($run)];
        }

        return [
            'hmacSecret' => bin2hex($hmacSecret->value),
            'compact' => $compact,
            'ecdsaTokens' => $ecdsaTokens,
            'flattened' => $flattened,
            'verifyErrors' => $verifyErrors,
            'claims' => $claims,
            'temporal' => $temporal,
            'jwkAccept' => $jwkAccept,
            'jwkReject' => $jwkReject,
            'jwkErrors' => $jwkErrors,
            'jwkWith' => $base->withKid('k1')->withAlg(Algorithm::RS384)->withUse('sig')->withKid(null)->toArray(),
        ];
    }

    // ── ASN.1 + CBOR ────────────────────────────────────────────────────────

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function asn1Cbor(?array $previous): array
    {
        $decoder = new DerDecoder;
        $der = [];

        foreach ([
            '0500', '010100', '0101ff', '020100', '02017f', '020180', '0202ff7f', '0209008000000000000000', '02088000000000000000', '0403010203', '0603550403',
            '06092a864886f70d01010b', '0603883703', '300a06035504030c03616263', '3100', 'a003020102', '9f8a3e0100', 'bf8a3e03020101', '1f81000100', '300d06092a864886f70d0101010500',
            '0501', '010101', '0102ffff', '020200ff', '0202ff80', '02 00', '0200', '0300', '0380', '04810100', '0481', '3080', '30ff', '3003020101ff', '2003020101',
            '230100', '0603800103', '060181', '06028001', '1f1e00', '1f800100', '1f8080808001', '0489'.str_repeat('00', 9), '3002', '30', '',
            str_repeat('30', 17).str_repeat('00', 0),
        ] as $hex) {
            $hex = str_replace(' ', '', $hex);
            $case = ['der' => $hex];

            try {
                $case['element'] = self::derDump($decoder->decode((string) hex2bin($hex)));
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $der[] = $case;
        }

        $nested = self::derNest(17);
        $der[] = ['der' => bin2hex($nested), 'error' => self::error(static fn (): mixed => $decoder->decode($nested))];
        $flat = "\x30\x82\x30\x00".str_repeat("\x05\x00", 6144);
        $der[] = ['der' => bin2hex($flat), 'error' => self::error(static fn (): mixed => $decoder->decode($flat))];

        $first = $decoder->decodeFirst((string) hex2bin('0500020101ff'));

        $cbor = new CborDecoder;
        $cborCases = [];

        foreach ([
            '00', '17', '1818', '1903e8', '1a000f4240', '1b000000e8d4a51000', '20', '3863', '3903e7', '40', '4401020304', '60', '6449455446', '62c3bc', '80', '83010203',
            '8301820203820405', 'a0', 'a201020304', 'a26161016162820203', 'f4', 'f5', 'f6', 'a1200a', 'a1613a01',
            '1817', '190017', '1a0000ffff', '1b00000000ffffffff', '1c', '1f', '5f', '9f', 'bf', 'c0', 'f7', 'f9', 'fa47c35000', 'fb3ff0000000000000', 'e0', 'f818',
            '62c3', '4201', '820102ff', 'a10102', 'a2010101', 'a1613101', 'a1622d3101', 'a163303130', 'a181a0', 'a1f601', '1bffffffffffffffff', '3bffffffffffffffff',
            '0000', '', '9a00ffffff', 'ba00ffffff', '78', '7a00000001',
            str_repeat('81', 17).'00',
        ] as $hex) {
            $case = ['cbor' => $hex];

            try {
                $case['value'] = self::cborDump($cbor->decode((string) hex2bin($hex)));
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $cborCases[] = $case;
        }

        $vectors = (array) require __DIR__.'/../Fixtures/crypto-vectors.php';
        $coseInputs = [];

        foreach ($vectors as $vector) {
            if (is_array($vector) && is_string($vector['cose'] ?? null)) {
                $coseInputs[] = $vector['cose'];
            }
        }

        $keys = self::committed('keys') ?? throw new RuntimeException('keys.json must exist first.');
        /** @var array{ec: array<string, array{x: string, y: string}>, ed25519: array{public: string}, rsa: array{modulus: string, exponent: string}} $keys */
        $coseInputs[] = self::cbor([1 => 2, 3 => -35, -1 => 2, -2 => ['b', Base64Url::decode($keys['ec']['P-384']['x'])], -3 => ['b', Base64Url::decode($keys['ec']['P-384']['y'])]]);
        $coseInputs[] = self::cbor([1 => 2, 3 => -36, -1 => 3, -2 => ['b', Base64Url::decode($keys['ec']['P-521']['x'])], -3 => ['b', Base64Url::decode($keys['ec']['P-521']['y'])]]);
        $coseInputs[] = self::cbor([1 => 1, 3 => -8, -1 => 6, -2 => ['b', (string) hex2bin($keys['ed25519']['public'])]]);
        $coseInputs[] = self::cbor([1 => 3, 3 => -257, -1 => ['b', Base64Url::decode($keys['rsa']['modulus'])], -2 => ['b', Base64Url::decode($keys['rsa']['exponent'])]]);
        $p256x = Base64Url::decode($keys['ec']['P-256']['x']);
        $p256y = Base64Url::decode($keys['ec']['P-256']['y']);

        foreach ([
            [1 => 2, 3 => -7, -1 => 1, -2 => ['t', 'x'], -3 => ['b', $p256y]],
            [1 => 2, 3 => -7, -1 => 1, -2 => ['b', $p256x]],
            [1 => 2, 3 => -35, -1 => 1, -2 => ['b', $p256x], -3 => ['b', $p256y]],
            [1 => 2, 3 => -7, -1 => 4, -2 => ['b', $p256x], -3 => ['b', $p256y]],
            [1 => 4, 3 => -7],
            [1 => 2, 3 => -9],
            [1 => 2],
            [1 => ['t', '2'], 3 => -7],
            [1 => 1, 3 => -8, -1 => 4, -2 => ['b', $p256x]],
            [1 => 1, 3 => -7, -1 => 6, -2 => ['b', $p256x]],
            [1 => 3, 3 => -7, -1 => ['b', 'n'], -2 => ['b', 'e']],
            [1 => 2, 3 => -7, -1 => 1, -2 => ['b', ''], -3 => ['b', $p256y]],
        ] as $map) {
            $coseInputs[] = self::cbor($map);
        }

        $coseInputs[] = '80';
        $coseInputs[] = 'a1'.'00';
        $cose = [];

        foreach ($coseInputs as $hex) {
            $case = ['cose' => $hex];

            try {
                $case['jwk'] = Jwk::fromPublicKey(CoseKey::fromCbor((string) hex2bin($hex)))->toArray();
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $cose[] = $case;
        }

        $rpIdHash = hash('sha256', 'example.com', true);
        $coseKey = (string) hex2bin($coseInputs[0]);
        $authenticator = [];

        foreach ([
            $rpIdHash."\x05\x00\x00\x00\x2a",
            $rpIdHash."\x1d\xff\xff\xff\xff",
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x04abcd".$coseKey,
            $rpIdHash."\xc5\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x04abcd".$coseKey."\xa1\x63ext\xf5",
            $rpIdHash."\x85\x00\x00\x00\x01"."\xa0",
            $rpIdHash."\x85\x00\x00\x00\x01",
            $rpIdHash."\x05\x00\x00\x00\x01\x00",
            $rpIdHash."\x85\x00\x00\x00\x01\xa0\x00",
            $rpIdHash."\x85\x00\x00\x00\x01\x80",
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00",
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x00".$coseKey,
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x09abcd",
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x04abcd\x80",
            $rpIdHash."\x45\x00\x00\x00\x01".str_repeat("\xaa", 16)."\x00\x04abcd".$coseKey."\x00",
            str_repeat("\x00", 36),
        ] as $bytes) {
            $case = ['bytes' => bin2hex($bytes)];

            try {
                $parsed = AuthenticatorData::parse($bytes);
                $case['parsed'] = [
                    'rpIdHash' => bin2hex($parsed->rpIdHash),
                    'flags' => (array) $parsed->flags,
                    'signCount' => $parsed->signCount,
                    'aaguid' => $parsed->aaguid === null ? null : bin2hex($parsed->aaguid),
                    'credentialId' => $parsed->credentialId === null ? null : bin2hex($parsed->credentialId),
                    'coseKeyBytes' => $parsed->coseKeyBytes === null ? null : bin2hex($parsed->coseKeyBytes),
                    'coseKey' => $parsed->coseKey === null ? null : Jwk::fromPublicKey($parsed->coseKey)->toArray(),
                ];
            } catch (CryptoException $e) {
                $case['error'] = $e->getMessage();
            }

            $authenticator[] = $case;
        }

        return [
            'der' => $der,
            'derFirst' => ['der' => '0500020101ff', 'bytesRead' => $first->bytesRead, 'element' => self::derDump($first->element)],
            'cbor' => $cborCases,
            'cose' => $cose,
            'authenticatorData' => $authenticator,
        ];
    }

    // ── X.509 ───────────────────────────────────────────────────────────────

    /**
     * Self-signed certificates, one per signature algorithm the verifier must agree on.
     */
    private const array ALGORITHM_FIXTURES = ['alg-rsa-sha1', 'alg-rsa-sha384', 'alg-rsa-sha512', 'alg-rsa-pss-sha256', 'alg-rsa-pss-sha512', 'alg-ec-p256-sha384', 'alg-ec-p384-sha256', 'alg-ec-p384-sha384'];

    /**
     * @param  array<string, mixed>|null  $previous
     * @return array<string, mixed>
     */
    public static function x509(?array $previous): array
    {
        /** @var array<string, string> $minted */
        $minted = $previous['minted'] ?? [];

        if ($minted === []) {
            $chain = TestCertificates::chain(length: 3, leafKeyType: 'RSA', dnsNames: ['leaf.example', '*.leaf.example']);
            $options = new TestLeafOptions(
                rawExtensions: ['1.2.840.113635.100.8.2' => (string) hex2bin('3024a1220420'.str_repeat('ab', 32))],
                criticalRawExtensions: true,
                extendedKeyUsageOids: ['2.23.133.8.3'],
                directoryNameSan: ['2.23.133.2.1' => 'id:FFFFF1D0', '2.23.133.2.2' => 'Model X'],
                emptySubject: true,
            );
            $tpm = TestCertificates::chain(length: 2, leafOptions: $options);
            $ou = TestCertificates::selfSigned(dnsNames: ['ou.example'], keyType: 'EC', options: new TestLeafOptions(subjectOrganizationalUnit: 'Unit 7'));
            $minted = [
                'leaf' => $chain->leaf()->pem(),
                'intermediate' => $chain->chain->get(1)->pem(),
                'root' => $chain->root()->pem(),
                'tpmLeaf' => $tpm->leaf()->pem(),
                'tpmRoot' => $tpm->root()->pem(),
                'selfSigned' => $ou->leaf()->pem(),
            ];
        }

        $inputs = $minted;

        foreach (['ed25519', 'multi-cn', 'unknown-key-algorithm', 'v1', 'weak-1024', ...self::ALGORITHM_FIXTURES, 'names-bmp', 'names-t61', 'time-generalized'] as $name) {
            $inputs['fixture:'.$name] = (string) file_get_contents(__DIR__.'/../Fixtures/x509/'.$name.'.pem');
        }

        $certificates = [];
        $parsed = [];

        foreach ($inputs as $name => $pem) {
            $certificate = Certificate::fromPem($pem);
            $parsed[$name] = $certificate;
            $extensions = [];

            foreach ($certificate->extensions() as $oid => $extension) {
                $extensions[] = ['oid' => $oid, 'critical' => $extension->critical, 'der' => bin2hex($extension->der)];
            }

            $certificates[$name] = [
                'input' => $pem,
                'pem' => $certificate->pem(),
                'der' => $certificate->base64(),
                'fingerprintSha256' => $certificate->fingerprint(),
                'fingerprintSha1' => $certificate->fingerprint(HashAlgorithm::Sha1),
                'subject' => (array) $certificate->subject(),
                'subjectString' => $certificate->subject()->toString(),
                'issuer' => (array) $certificate->issuer(),
                'commonName' => $certificate->commonName(),
                'dnsNames' => $certificate->dnsNames(),
                'extensions' => $extensions,
                'version' => $certificate->version(),
                'subjectIsEmpty' => $certificate->subjectIsEmpty(),
                'serialNumber' => $certificate->serialNumber(),
                'signatureAlgorithm' => $certificate->signatureAlgorithm(),
                'notBefore' => $certificate->notBefore()->getTimestamp(),
                'notAfter' => $certificate->notAfter()->getTimestamp(),
                'selfSigned' => $certificate->isSelfSigned(),
                'publicKey' => self::attempt(static fn (): array => Jwk::fromPublicKey($certificate->publicKey())->toArray()),
            ];
        }

        $signedBy = [];

        foreach ([['leaf', 'intermediate'], ['intermediate', 'root'], ['leaf', 'root'], ['root', 'root'], ['tpmLeaf', 'tpmRoot'], ['tpmLeaf', 'root'], ['fixture:weak-1024', 'fixture:weak-1024'], ['fixture:ed25519', 'fixture:ed25519'], ['fixture:v1', 'fixture:v1'], ...array_map(static fn (string $name): array => ['fixture:'.$name, 'fixture:'.$name], self::ALGORITHM_FIXTURES), ['fixture:alg-rsa-sha384', 'fixture:alg-rsa-sha512']] as [$subject, $issuer]) {
            $signedBy[] = ['certificate' => $subject, 'issuer' => $issuer, 'signed' => $parsed[$subject]->isSignedBy($parsed[$issuer])];
        }

        $linked = new Chain([$parsed['leaf'], $parsed['intermediate'], $parsed['root']]);
        $broken = new Chain([$parsed['leaf'], $parsed['root']]);
        $bundle = "preamble\n".$minted['leaf']."junk\n".$minted['intermediate'].$minted['root'];
        $leafDer = $parsed['leaf']->der();
        $errors = [];

        foreach ([
            'pem.garbage' => static fn (): mixed => Certificate::fromPem('not a certificate'),
            'pem.file' => static fn (): mixed => Certificate::fromPem('file:///etc/hosts -----BEGIN CERTIFICATE-----'),
            'pem.key' => static fn (): mixed => Certificate::fromPem((string) file_get_contents(__DIR__.'/../Fixtures/keys/rsa-public.pem')),
            'der.trailing' => static fn (): mixed => Certificate::fromDer($leafDer."\x00"),
            'der.truncated' => static fn (): mixed => Certificate::fromDer(substr($leafDer, 0, 100)),
            'der.notCertificate' => static fn (): mixed => Certificate::fromDer("\x30\x03\x02\x01\x01"),
            'der.huge' => static fn (): mixed => Certificate::fromDer(str_repeat("\x00", 65537)),
            'base64.url' => static fn (): mixed => Certificate::fromBase64(Base64Url::encode($leafDer)),
            'base64.huge' => static fn (): mixed => Certificate::fromBase64(str_repeat('A', 87386)),
            'chain.empty' => static fn (): mixed => Chain::fromPems([]),
            'chain.long' => static fn (): mixed => Chain::fromPems(array_fill(0, 11, $minted['leaf'])),
            'chain.bundleEmpty' => static fn (): mixed => Chain::fromPemBundle('nothing here'),
            'chain.outOfRange' => static fn (): mixed => $linked->get(3),
            'validity.negative' => static fn (): mixed => $parsed['leaf']->isValidAt(null, -1),
        ] as $call => $run) {
            $errors[] = ['call' => $call, 'error' => self::error($run)];
        }

        return [
            'minted' => $minted,
            'certificates' => $certificates,
            'signedBy' => $signedBy,
            'chain' => [
                'linked' => $linked->isLinked(),
                'broken' => $broken->isLinked(),
                'fingerprints' => $linked->fingerprints(),
                'fingerprintsSha1' => $linked->fingerprints(HashAlgorithm::Sha1),
                'pemBundle' => $linked->pemBundle(),
                'bundle' => $bundle,
                'bundleCount' => Chain::fromPemBundle($bundle)->count(),
                'x5c' => array_map(static fn (Certificate $certificate): string => $certificate->base64(), $linked->certificates()),
            ],
            'errors' => $errors,
        ];
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    /**
     * The message of the CryptoException the call throws.
     *
     * @param  Closure(): mixed  $run
     */
    private static function error(Closure $run): string
    {
        try {
            $run();
        } catch (CryptoException $e) {
            return $e->getMessage();
        }

        throw new RuntimeException('Expected a CryptoException.');
    }

    /**
     * `{"value": …}` or `{"error": "<message>"}`.
     *
     * @param  Closure(): mixed  $run
     * @return array<string, mixed>
     */
    private static function attempt(Closure $run): array
    {
        try {
            return ['value' => $run()];
        } catch (CryptoException $e) {
            return ['error' => $e->getMessage()];
        }
    }

    private static function temporalError(Claims $claims, int $leeway, int $now): ?string
    {
        \Carbon\CarbonImmutable::setTestNow(\Carbon\CarbonImmutable::createFromTimestampUTC($now));

        try {
            $claims->assertTemporal($leeway);

            return null;
        } catch (CryptoException $e) {
            return $e->getMessage();
        } finally {
            \Carbon\CarbonImmutable::setTestNow();
        }
    }

    /**
     * PHP's own JSON for a value, exactly as `Jws` encodes it.
     */
    private static function phpJson(mixed $value): string
    {
        return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /**
     * @return array<string, mixed>
     */
    private static function derDump(DerElement $element): array
    {
        $dump = [
            'class' => $element->class->value,
            'tag' => $element->tag,
            'constructed' => $element->constructed,
            'contents' => bin2hex($element->contents),
        ];

        if ($element->constructed) {
            $dump['children'] = array_map(self::derDump(...), $element->children());
        }

        foreach (['oid' => static fn (): string => $element->oid(), 'integer' => static fn (): int|string => $element->integer(), 'boolean' => static fn (): bool => $element->boolean(), 'octetString' => static fn (): string => bin2hex($element->octetString())] as $reader => $read) {
            try {
                $value = $read();
                $dump[$reader] = $reader === 'integer' && is_string($value) ? ['bytes' => bin2hex($value)] : $value;
            } catch (CryptoException) {
                // Not this type.
            }
        }

        $dump['isNull'] = $element->isNull();

        return $dump;
    }

    private static function derNest(int $depth): string
    {
        $der = "\x05\x00";

        for ($i = 0; $i < $depth; $i++) {
            $der = "\x30".chr(strlen($der)).$der;
        }

        return $der;
    }

    private static function cborDump(mixed $value): mixed
    {
        if (is_string($value)) {
            return ['string' => bin2hex($value)];
        }

        if (is_array($value)) {
            if (array_is_list($value)) {
                return array_map(self::cborDump(...), $value);
            }

            $entries = [];

            foreach ($value as $key => $item) {
                $entries[] = [is_string($key) ? ['string' => bin2hex($key)] : $key, self::cborDump($item)];
            }

            return ['map' => $entries];
        }

        return $value;
    }

    /**
     * A minimal canonical CBOR encoder for the COSE fixtures: ints, ['b', bytes], ['t', text].
     *
     * @param  array<int, mixed>  $map
     */
    private static function cbor(array $map): string
    {
        $out = self::cborHead(5, count($map));

        foreach ($map as $key => $value) {
            $out .= self::cborItem($key).self::cborItem($value);
        }

        return bin2hex($out);
    }

    private static function cborItem(mixed $value): string
    {
        if (is_int($value)) {
            return $value >= 0 ? self::cborHead(0, $value) : self::cborHead(1, -1 - $value);
        }

        if (is_array($value) && is_string($value[1] ?? null)) {
            return self::cborHead($value[0] === 'b' ? 2 : 3, strlen($value[1])).$value[1];
        }

        throw new RuntimeException('Unsupported CBOR fixture value.');
    }

    private static function cborHead(int $major, int $argument): string
    {
        return match (true) {
            $argument < 24 => chr(($major << 5) | $argument),
            $argument < 0x100 => chr(($major << 5) | 24).chr($argument),
            $argument < 0x10000 => chr(($major << 5) | 25).pack('n', $argument),
            default => chr(($major << 5) | 26).pack('N', $argument),
        };
    }

    private static function pkcs8Inner(string $pem): string
    {
        $der = Base64::decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem));
        $children = (new DerDecoder)->decode($der)->children();

        return ($children[2] ?? throw new RuntimeException('Not PKCS#8.'))->octetString();
    }

    private static function pem(string $label, string $der): string
    {
        return "-----BEGIN {$label}-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END {$label}-----\n";
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");

        if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
            $bytes = "\x00".$bytes;
        }

        return "\x02".self::derLength(strlen($bytes)).$bytes;
    }

    private static function derSequence(string $content): string
    {
        return "\x30".self::derLength(strlen($content)).$content;
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = ltrim(pack('N', $length), "\x00");

        return chr(0x80 | strlen($bytes)).$bytes;
    }
}
