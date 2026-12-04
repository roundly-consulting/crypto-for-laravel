<?php

declare(strict_types=1);

use RoundlyConsulting\Crypto\Tests\Contract\ContractFixtures;

/*
 * The wire contracts the Rust twin (crypto-for-rust-laravel) copies byte for byte from
 * tests/Fixtures/contract/ (./parity.sh --rust crypto). PHP is the reference: every value is
 * built here from the package's own API. Deterministic values are recomputed and must equal
 * the committed file; random ones (keys, ECDSA signatures, sealed boxes, minted certificates)
 * are read back from it and must still verify, open and parse to the same facts.
 *
 * CRYPTO_REGENERATE_CONTRACT=1 rewrites every file from scratch (new keys included).
 */

it('keeps every contract fixture identical to what PHP produces', function (string $name): void {
    $builder = ContractFixtures::builders()[$name];

    if (getenv('CRYPTO_REGENERATE_CONTRACT') === '1') {
        @mkdir(ContractFixtures::DIRECTORY, 0755, true);
        file_put_contents(ContractFixtures::path($name), ContractFixtures::encode($builder(null)));
    }

    $committed = ContractFixtures::committed($name);

    expect($committed)->not->toBeNull()
        ->and(ContractFixtures::encode($builder($committed)))->toBe(file_get_contents(ContractFixtures::path($name)));
})->with(array_keys(ContractFixtures::builders()));
