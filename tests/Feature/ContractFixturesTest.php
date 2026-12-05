<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use GuzzleHttp\Psr7\Request as PsrRequest;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Http\Request;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Validator;
use Psr\Http\Message\RequestInterface;
use RoundlyConsulting\Sentinel\Actions\CheckInstallationAction;
use RoundlyConsulting\Sentinel\Canonical\Jcs;
use RoundlyConsulting\Sentinel\Canonical\JcsNumber;
use RoundlyConsulting\Sentinel\Canonical\Normalizer;
use RoundlyConsulting\Sentinel\Concerns\HasSeals;
use RoundlyConsulting\Sentinel\Contracts\Sealable;
use RoundlyConsulting\Sentinel\DataTransferObjects\HealthCheck;
use RoundlyConsulting\Sentinel\DataTransferObjects\HealthReport;
use RoundlyConsulting\Sentinel\DataTransferObjects\IdempotentRequest;
use RoundlyConsulting\Sentinel\DataTransferObjects\ResealReport;
use RoundlyConsulting\Sentinel\DataTransferObjects\SigningOptions;
use RoundlyConsulting\Sentinel\Definition\SealBuilder;
use RoundlyConsulting\Sentinel\Definition\SealType;
use RoundlyConsulting\Sentinel\Enums\Algorithm;
use RoundlyConsulting\Sentinel\Enums\DigestAlgorithm;
use RoundlyConsulting\Sentinel\Enums\HealthStatus;
use RoundlyConsulting\Sentinel\Enums\SignatureRejection;
use RoundlyConsulting\Sentinel\Exceptions\CanonicalizationException;
use RoundlyConsulting\Sentinel\Exceptions\HttpSignatureException;
use RoundlyConsulting\Sentinel\Exceptions\IdempotencyKeyMissingException;
use RoundlyConsulting\Sentinel\Exceptions\IdempotencyKeyReusedException;
use RoundlyConsulting\Sentinel\Exceptions\IdempotencyRequestInProgressException;
use RoundlyConsulting\Sentinel\Exceptions\IdempotentResponseUnavailableException;
use RoundlyConsulting\Sentinel\Exceptions\InvalidIdempotencyKeyException;
use RoundlyConsulting\Sentinel\Exceptions\NonceRejectedException;
use RoundlyConsulting\Sentinel\Exceptions\TamperedModelException;
use RoundlyConsulting\Sentinel\Facades\Sentinel;
use RoundlyConsulting\Sentinel\Http\Messages\PsrRequestView;
use RoundlyConsulting\Sentinel\Http\Signatures\SignatureBase;
use RoundlyConsulting\Sentinel\Http\Signatures\SignatureVerifier;
use RoundlyConsulting\Sentinel\Http\StructuredFields\Parser;
use RoundlyConsulting\Sentinel\Http\StructuredFields\Serializer;
use RoundlyConsulting\Sentinel\Idempotency\RequestFingerprint;
use RoundlyConsulting\Sentinel\Idempotency\ResponseSnapshot;
use RoundlyConsulting\Sentinel\Idempotency\ResponseVault;
use RoundlyConsulting\Sentinel\Idempotency\Stores\CacheIdempotencyStore;
use RoundlyConsulting\Sentinel\Keys\EnvelopeData;
use RoundlyConsulting\Sentinel\Keys\KeyEnvelope;
use RoundlyConsulting\Sentinel\Keys\KeyStoreManager;
use RoundlyConsulting\Sentinel\Keys\StorageCipher;
use RoundlyConsulting\Sentinel\Models\Key;
use RoundlyConsulting\Sentinel\Models\LedgerEntry;
use RoundlyConsulting\Sentinel\Nonces\NonceDigest;
use RoundlyConsulting\Sentinel\Nonces\Stores\CacheNonceStore;
use RoundlyConsulting\Sentinel\Rules\IntactSeal;
use RoundlyConsulting\Sentinel\Tests\Fixtures\Models\Invoice;

/*
 * The contract fixtures the Rust twin (sentinel-for-rust-laravel) copies byte-identical: the
 * package tables' SQLite schema, the frozen canonical vectors, RFC 9421 signatures and verdicts,
 * structured-field serialisations, key envelopes, idempotency digests and stored responses, nonce
 * digests and problem bodies. Run with SENTINEL_WRITE_CONTRACT=1 to rewrite them.
 */

const CONTRACT_ED25519 = 'base64:dtsKmWUtkGj1rvqFb9rJiPKxTYjcu/gwVJLANBx1pMUSoQXeLm7Blwu1t2tkWmnT89Mm7UUZAjkgXF6Q3pqnBQ==';

function sentinelContract(string $name, string $actual): void
{
    $path = __DIR__.'/../Fixtures/contract/'.$name;

    if (getenv('SENTINEL_WRITE_CONTRACT') === '1') {
        if (! is_dir(dirname($path))) {
            mkdir(dirname($path), 0755, true);
        }

        file_put_contents($path, $actual);
    }

    expect($actual)->toBe((string) file_get_contents($path), "contract fixture [{$name}]");
}

function sentinelContractWriting(): bool
{
    return getenv('SENTINEL_WRITE_CONTRACT') === '1';
}

/** @return array<string, mixed> */
function sentinelContractStored(string $name): array
{
    return json_decode((string) file_get_contents(__DIR__.'/../Fixtures/contract/'.$name), true, 512, JSON_THROW_ON_ERROR);
}

/** @param array{method: string, url: string, headers: list<array{0: string, 1: string}>, body: string} $stored */
function sentinelContractPsr(array $stored): RequestInterface
{
    $headers = [];

    foreach ($stored['headers'] as [$name, $value]) {
        $headers[$name][] = $value;
    }

    return new PsrRequest($stored['method'], $stored['url'], $headers, $stored['body']);
}

/** @param array<mixed> $value */
function sentinelContractJson(array $value): string
{
    return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
}

/** @return array{method: string, url: string, headers: list<array{0: string, 1: string}>, body: string} */
function sentinelContractRequest(RequestInterface $request): array
{
    $headers = [];

    foreach ($request->getHeaders() as $name => $values) {
        foreach ($values as $value) {
            $headers[] = [strtolower((string) $name), $value];
        }
    }

    return ['method' => $request->getMethod(), 'url' => (string) $request->getUri(), 'headers' => $headers, 'body' => (string) $request->getBody()];
}

function sentinelContractVerdict(RequestInterface $request): string
{
    try {
        Sentinel::signatures()->verify(received($request));

        return 'accepted';
    } catch (HttpSignatureException $exception) {
        return $exception->reason()->value;
    }
}

it('matches the schema contract fixture', function (): void {
    if (DB::connection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('The schema fixture is the SQLite dump.');
    }

    $tables = [];

    foreach (['sentinel_keys', 'sentinel_checkpoints', 'sentinel_ledger', 'sentinel_seals', 'sentinel_idempotency_keys', 'sentinel_nonces'] as $table) {
        $indexes = array_map(static fn (array $index): array => [
            'name' => $index['name'],
            'columns' => $index['columns'],
            'unique' => (bool) $index['unique'],
            'primary' => (bool) $index['primary'],
        ], Schema::getIndexes($table));
        usort($indexes, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

        $foreignKeys = array_map(static fn (array $key): array => [
            'columns' => $key['columns'],
            'foreign_table' => $key['foreign_table'],
            'foreign_columns' => $key['foreign_columns'],
            'on_update' => strtolower((string) $key['on_update']),
            'on_delete' => strtolower((string) $key['on_delete']),
        ], Schema::getForeignKeys($table));
        usort($foreignKeys, static fn (array $a, array $b): int => strcmp(implode(',', $a['columns']), implode(',', $b['columns'])));

        $tables[$table] = [
            'columns' => array_map(static fn (array $column): array => [
                'name' => $column['name'],
                'type' => strtolower((string) $column['type']),
                'nullable' => (bool) $column['nullable'],
                'default' => $column['default'],
                'auto_increment' => (bool) $column['auto_increment'],
            ], Schema::getColumns($table)),
            'indexes' => $indexes,
            'foreign_keys' => $foreignKeys,
        ];
    }

    sentinelContract('schema.sqlite.json', sentinelContractJson($tables));
});

it('keeps the frozen vectors in the contract folder', function (): void {
    $copies = [
        'vectors/format-v1.json' => 'format-v1.json',
        'rfc9421/appendix-b2.json' => 'rfc9421-appendix-b2.json',
        'rfc9421/appendix-b1-keys.json' => 'rfc9421-appendix-b1-keys.json',
        'mac-vector.json' => 'mac-vector.json',
        'macs-vectors.json' => 'macs-vectors.json',
        'legacy-key-v1.json' => 'legacy-key-v1.json',
    ];

    foreach ($copies as $from => $to) {
        sentinelContract($to, (string) file_get_contents(__DIR__.'/../Fixtures/'.$from));
    }
});

it('matches the outbound signatures contract fixture', function (): void {
    Carbon::setTestNow(Carbon::createFromTimestampUTC(1_800_000_000));

    $cases = [
        ['hmac', 'post', new PsrRequest('POST', 'https://api.example.com/events?b=2&a=1', ['Content-Type' => 'application/json'], '{"event":"paid"}'), new SigningOptions(nonce: false)],
        ['hmac', 'get-all-options', new PsrRequest('GET', 'https://api.example.com/status'), new SigningOptions(expiresIn: 60, tag: 'app', includeAlg: true, nonce: false)],
        ['hmac', 'sha-512-digest', new PsrRequest('PATCH', 'https://api.example.com/items/7', ['Content-Type' => 'text/plain'], 'hello'), new SigningOptions(digest: DigestAlgorithm::Sha512, nonce: false)],
        ['hmac', 'port-and-encoding', new PsrRequest('PUT', 'http://API.example.com:8080/a%20b/c?x=%20y&z', ['Content-Type' => 'text/plain'], 'body'), new SigningOptions(nonce: false)],
        ['hmac', 'default-port', new PsrRequest('DELETE', 'https://api.example.com:443/x', ['Host' => 'api.example.com:443']), new SigningOptions(nonce: false)],
        ['hmac', 'keeps-other-signatures', new PsrRequest('GET', 'https://api.example.com/', ['Signature-Input' => 'sig0=();created=1;keyid="other"', 'Signature' => 'sig0=:AAAA:']), new SigningOptions(label: 'sig2', nonce: false)],
        ['hmac', 'custom-components', new PsrRequest('POST', 'https://api.example.com/hooks', ['X-Trace' => ' a  b ', 'Content-Type' => 'application/json'], '{}'), new SigningOptions(components: ['@method', '@target-uri', '@scheme', 'x-trace', 'content-digest'], nonce: false)],
        ['ed25519', 'post', new PsrRequest('POST', 'https://api.example.com/events?b=2&a=1', ['Content-Type' => 'application/json'], '{"event":"paid"}'), new SigningOptions(nonce: false)],
        ['ed25519', 'with-alg', new PsrRequest('GET', 'https://api.example.com/status?q'), new SigningOptions(includeAlg: true, nonce: false)],
    ];

    $outbound = [];

    foreach ($cases as [$key, $name, $request, $options]) {
        $key === 'hmac' ? partnerRing() : partnerRing('partner-ed', Algorithm::Ed25519, CONTRACT_ED25519);
        $signed = Sentinel::signatures()->sign($request, $key === 'hmac' ? 'partner' : 'partner-ed', $options);
        $label = $options->label ?? 'sig1';
        $input = Parser::dictionary($signed->getHeaderLine('Signature-Input'))[$label];

        $outbound[] = [
            'key' => $key,
            'name' => $name,
            'options' => array_filter([
                'components' => $options->components,
                'label' => $options->label,
                'expires_in' => $options->expiresIn,
                'tag' => $options->tag,
                'include_alg' => $options->includeAlg,
                'digest' => $options->digest?->value,
            ], static fn (mixed $value): bool => $value !== null),
            'request' => sentinelContractRequest($request),
            'signed' => sentinelContractRequest($signed),
            'base' => SignatureBase::build(new PsrRequestView($signed), $input),
        ];
    }

    Carbon::setTestNow();

    sentinelContract('signatures-outbound.json', sentinelContractJson([
        'note' => 'PHP-signed requests: created 1800000000, no nonce. hmac = the "partner" key (PARTNER_SECRET), ed25519 = the format-v1 Ed25519 key as "partner-ed".',
        'created' => 1_800_000_000,
        'keys' => [
            'hmac' => ['kid' => 'partner', 'algorithm' => 'hmac-sha256', 'material' => PARTNER_SECRET],
            'ed25519' => ['kid' => 'partner-ed', 'algorithm' => 'ed25519', 'material' => CONTRACT_ED25519],
        ],
        'cases' => $outbound,
    ]));
});

it('reproduces the inbound verdicts of the contract fixture', function (): void {
    if (sentinelContractWriting()) {
        $this->markTestSkipped('Writing the fixture.');
    }

    partnerRing();
    $profile = config('sentinel.signatures.profiles.default');

    foreach (sentinelContractStored('signatures-inbound.json')['cases'] as $case) {
        foreach ($case['config'] as $key => $value) {
            config()->set("sentinel.{$key}", $value);
        }

        app(KeyStoreManager::class)->flush();
        Carbon::setTestNow(Carbon::createFromTimestampUTC($case['now']));
        $request = sentinelContractPsr($case['request']);
        $verdicts = [];

        foreach ($case['verdicts'] as $ignored) {
            $verdicts[] = sentinelContractVerdict($request);
        }

        expect($verdicts)->toBe($case['verdicts'], "inbound case [{$case['name']}]");
        partnerRing();
        config()->set('sentinel.signatures.profiles.default', $profile);
    }

    Carbon::setTestNow();
});

it('writes the inbound verdicts contract fixture', function (): void {
    if (! sentinelContractWriting()) {
        $this->markTestSkipped('The signed requests carry random nonces: the stored ones are replayed instead.');
    }

    $created = 1_800_000_000;
    $cases = [];

    $record = static function (string $name, RequestInterface $request, int $now, array $config = [], int $repeat = 1) use (&$cases, $created): void {
        foreach ($config as $key => $value) {
            config()->set("sentinel.{$key}", $value);
        }

        app(KeyStoreManager::class)->flush();
        Carbon::setTestNow(Carbon::createFromTimestampUTC($now));

        $verdicts = [];

        for ($i = 0; $i < $repeat; $i++) {
            $verdicts[] = sentinelContractVerdict($request);
        }

        $cases[] = ['name' => $name, 'now' => $now, 'config' => (object) $config, 'request' => sentinelContractRequest($request), 'verdicts' => $verdicts];
        partnerRing();
        config()->set('sentinel.signatures.profiles.default', config('sentinel-contract.profile'));
        // The next case's request is signed before its own clock is set: sign it at `created`.
        Carbon::setTestNow(Carbon::createFromTimestampUTC($created));
    };

    partnerRing();
    config()->set('sentinel-contract.profile', config('sentinel.signatures.profiles.default'));
    Carbon::setTestNow(Carbon::createFromTimestampUTC($created));

    $signed = signedPartnerRequest();
    $input = $signed->getHeaderLine('Signature-Input');
    $withAlg = signedPartnerRequest(new SigningOptions(includeAlg: true));
    $expiring = signedPartnerRequest(new SigningOptions(expiresIn: 60));
    $tagged = signedPartnerRequest(new SigningOptions(label: 'sig2', tag: 'app'), headers: ['Content-Type' => 'application/json', 'Signature-Input' => 'sig1=();created=1;keyid="x"', 'Signature' => 'sig1=:AAAA:']);
    $other = signedPartnerRequest(new SigningOptions(tag: 'other'));
    $trace = signedPartnerRequest(new SigningOptions(components: ['@method', '@authority', '@path', '@query', 'content-digest', 'x-trace']), headers: ['X-Trace' => 't']);

    $record('accepted', $signed, $created);
    $record('replayed', signedPartnerRequest(), $created, repeat: 2);
    $record('no signature', new PsrRequest('POST', 'https://api.example.com/events'), $created);
    $record('an unparsable input', $signed->withHeader('Signature-Input', 'sig1=(('), $created);
    $record('a signature that is not bytes', $signed->withHeader('Signature', 'sig1="abc"'), $created);
    $record('a label without a signature', $signed->withHeader('Signature', 'sig2=:AAAA:'), $created);
    $record('two labels', signedPartnerRequest(new SigningOptions(label: 'sig2'), headers: ['Content-Type' => 'application/json', 'Signature-Input' => 'sig1=();created=1;keyid="x"', 'Signature' => 'sig1=:AAAA:']), $created);
    $record('no keyid', $signed->withHeader('Signature-Input', 'sig1=("@method");created=1800000000;nonce="n"'), $created);
    $record('no created', $signed->withHeader('Signature-Input', 'sig1=("@method");keyid="partner";nonce="n"'), $created);
    $record('no nonce', signedPartnerRequest(new SigningOptions(nonce: false)), $created);
    $record('created as a string', $signed->withHeader('Signature-Input', 'sig1=("@method");created="1800000000";keyid="partner";nonce="n"'), $created);
    $record('an over-long nonce', $signed->withHeader('Signature-Input', 'sig1=("@method");created=1800000000;keyid="partner";nonce="'.str_repeat('n', 257).'"'), $created);
    $record('a duplicate component', $signed->withHeader('Signature-Input', 'sig1=("@method" "@method");created=1800000000;keyid="partner";nonce="n"'), $created);
    $record('an uppercase component', $signed->withHeader('Signature-Input', 'sig1=("Content-Type");created=1800000000;keyid="partner";nonce="n"'), $created);
    $record('a component parameter', $signed->withHeader('Signature-Input', 'sig1=("content-type";sf);created=1800000000;keyid="partner";nonce="n"'), $created);
    $record('@request-target', $signed->withHeader('Signature-Input', 'sig1=("@request-target");created=1800000000;keyid="partner";nonce="n"'), $created);
    $record('an unknown derived component', $signed->withHeader('Signature-Input', 'sig1=("@everything");created=1800000000;keyid="partner";nonce="n"'), $created);
    $record('a required component not covered', signedPartnerRequest(new SigningOptions(components: ['@authority', '@path', '@query', 'content-digest'])), $created);
    $record('the query not covered', signedPartnerRequest(new SigningOptions(components: ['@method', '@authority', '@path', 'content-digest'])), $created);
    $record('the body not covered', signedPartnerRequest(new SigningOptions(components: ['@method', '@authority', '@path', '@query'])), $created);
    $record('a covered header that is gone', $trace->withoutHeader('X-Trace'), $created);
    $record('a covered header that is present', $trace, $created);
    $record('an unknown key', $signed->withHeader('Signature-Input', str_replace('keyid="partner"', 'keyid="stranger"', $input)), $created);
    $record('an unsupported alg', $signed->withHeader('Signature-Input', str_replace(';keyid=', ';alg="rsa-pss-sha512";keyid=', $input)), $created);
    $record('another alg', $withAlg->withHeader('Signature-Input', str_replace('alg="hmac-sha256"', 'alg="ed25519"', $withAlg->getHeaderLine('Signature-Input'))), $created);
    $record('the right alg', $withAlg, $created);
    $record('a tampered body', $signed->withBody(Utils::streamFor('{"event":"refunded"}')), $created);
    $record('a deprecated digest only', signedPartnerRequest(new SigningOptions(components: ['@method', '@authority', '@path', '@query', 'content-digest']))->withHeader('Content-Digest', 'md5=:Sd/dVLAcvNLSq16eXua5uQ==:'), $created);
    $record('a tampered covered header', $signed->withHeader('Content-Type', 'text/plain'), $created);
    $record('a re-sorted query', $signed->withUri(new Uri('https://api.example.com/events?a=1&b=2'), true), $created);
    $record('the clock skew edge', signedPartnerRequest(), $created - 30);
    $record('not yet valid', signedPartnerRequest(), $created - 31);
    $record('the max age edge', signedPartnerRequest(), $created + 330);
    $record('too old', signedPartnerRequest(), $created + 331);
    $record('the expiry edge', $expiring, $created + 90);
    $record('expired', $expiring, $created + 91);
    $record('an algorithm the profile refuses', signedPartnerRequest(), $created, ['signatures.profiles.default.algorithms' => ['ed25519']]);
    $record('a tag mismatch', $other, $created, ['signatures.profiles.default.tag' => 'app']);
    $record('the tagged label', $tagged, $created, ['signatures.profiles.default.tag' => 'app']);
    $record('no label with the tag', $tagged->withHeader('Signature-Input', str_replace('tag="app"', 'tag="nope"', $tagged->getHeaderLine('Signature-Input'))), $created, ['signatures.profiles.default.tag' => 'app']);
    $record('the configured label wins', $tagged, $created, ['signatures.profiles.default.label' => 'sig1']);
    $record('a revoked key', signedPartnerRequest(), $created, ['keys.revoked' => 'http:partner']);
    $record('the signing ring refused inbound', signedPartnerRequest(), $created, ['signatures.profiles.default.ring' => 'partner']);
    $record('the signing ring accepted inbound', signedPartnerRequest(), $created, ['signatures.profiles.default.ring' => 'partner', 'signatures.profiles.default.accept_signing_keys' => true]);
    $record('a method override', signedPartnerRequest()->withHeader('X-HTTP-Method-Override', 'DELETE'), $created);

    Carbon::setTestNow();

    sentinelContract('signatures-inbound.json', sentinelContractJson([
        'note' => 'Requests verified by PHP\'s default profile against the "partner" key (PARTNER_SECRET) in the http ring (config driver, previous). `config` overrides sentinel.* keys for the case; each verdict is one verify() of the same request, nonces remembered across them.',
        'secret' => PARTNER_SECRET,
        'cases' => $cases,
    ]));
});

it('matches the structured fields contract fixture', function (): void {
    $cases = [];

    foreach (glob(__DIR__.'/../Fixtures/structured-field-tests/*.json') ?: [] as $file) {
        foreach (json_decode((string) file_get_contents($file), true, 512, JSON_THROW_ON_ERROR) as $case) {
            $raw = $case['raw'];

            try {
                $parsed = match ($case['header_type']) {
                    'item' => Serializer::item(Parser::item($raw)),
                    'list' => Serializer::list(Parser::list($raw)),
                    'dictionary' => Serializer::dictionary(Parser::dictionary($raw)),
                };
            } catch (Throwable) {
                $parsed = null;
            }

            $cases[] = ['file' => basename($file), 'name' => $case['name'], 'header_type' => $case['header_type'], 'raw' => $raw, 'serialized' => $parsed];
        }
    }

    sentinelContract('structured-fields.json', sentinelContractJson([
        'note' => 'Each httpwg case parsed and re-serialised by PHP; serialized null = refused.',
        'cases' => $cases,
    ]));
});

it('matches the envelopes contract fixture', function (): void {
    config()->set('app.key', 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=');
    config()->set('app.previous_keys', []);

    $rows = [];

    foreach ([
        ['default', 'default-20261002-abc123', 'hmac-sha256', 'base64:Q9vPH0I3/H2UEjPQ+nvTPvntEm5CGtphO3tWL7Ev8/Y=', null, 'active', null, null, null, null],
        ['http', 'partner-ed', 'ed25519', CONTRACT_ED25519, 'base64:EqEF3i5uwZcLtbdrZFpp0/PTJu1FGQI5IFxekN6apwU=', 'verify_only', '2026-11-01 10:00:00.000000', '2026-12-01 10:00:00.000000', 'App\\Models\\Partner:7', 'Acme partner'],
        ['logs', 'revoked-key', 'hmac-sha512', 'base64:'.base64_encode(str_repeat("\x42", 64)), null, 'revoked', null, '2026-12-02 03:04:05.678901', null, null],
    ] as [$ring, $kid, $alg, $material, $public, $status, $signsUntil, $revokedAt, $owner, $label]) {
        $row = new Key;
        app(KeyEnvelope::class)->apply($row, new EnvelopeData(
            $ring, $kid, $alg, $material, $public, $status, new CarbonImmutable('2026-10-02 18:30:00.123456', 'UTC'),
            $signsUntil === null ? null : new CarbonImmutable($signsUntil, 'UTC'), null,
            $revokedAt === null ? null : new CarbonImmutable($revokedAt, 'UTC'), $owner, $label,
        ));

        $index = count($rows);

        if (! sentinelContractWriting()) {
            // AES-GCM nonces are random: open the stored envelope instead of comparing a new one.
            $row->envelope = sentinelContractStored('envelopes.json')['rows'][$index]['envelope'];
        }

        $rows[] = [
            'ring' => $row->ring, 'kid' => $row->kid, 'algorithm' => $row->algorithm, 'status' => $row->status,
            'activates_at' => '2026-10-02 18:30:00.123456', 'signs_until' => $signsUntil, 'verifies_until' => null,
            'revoked_at' => $revokedAt, 'owner_type' => $row->owner_type, 'owner_id' => $row->owner_id, 'label' => $row->label,
            'material' => $material, 'public' => $public,
            'associated_data' => KeyEnvelope::associatedData($row),
            'plaintext' => KeyEnvelope::encode(app(KeyEnvelope::class)->open($row)),
            'envelope' => $row->envelope,
        ];
    }

    $cipher = app(StorageCipher::class);
    $storage = [
        ['purpose' => StorageCipher::KEY_ENVELOPE, 'plaintext' => 'hello', 'associated_data' => 'ad'],
        ['purpose' => StorageCipher::IDEMPOTENT_RESPONSE, 'plaintext' => '{"v":1}', 'associated_data' => ''],
    ];

    foreach ($storage as $index => $entry) {
        $payload = sentinelContractWriting()
            ? $cipher->encrypt($entry['purpose'], $entry['plaintext'], $entry['associated_data'])
            : sentinelContractStored('envelopes.json')['storage'][$index]['payload'];
        expect($cipher->decrypt($entry['purpose'], $payload, $entry['associated_data']))->toBe($entry['plaintext']);
        $storage[$index]['payload'] = $payload;
    }

    sentinelContract('envelopes.json', sentinelContractJson([
        'note' => 'Key envelopes sentinel.key/2 sealed by PHP under app_key (AES-256-GCM, random nonces): the Rust twin must open them. storage = raw StorageCipher payloads.',
        'app_key' => 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=',
        'rows' => $rows,
        'storage' => $storage,
    ]));
});

it('matches the idempotency contract fixture', function (): void {
    config()->set('app.key', 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=');
    config()->set('app.previous_keys', []);

    $requests = [];

    foreach ([
        ['POST', '/orders', '', 'application/json', '{"sku":"A-1","qty":2}'],
        ['PATCH', '/orders/7', 'expand=lines&x=%20y', 'application/json; charset=utf-8', '{}'],
        ['POST', '/upload', '', '', ''],
        ['POST', '/bin', 'q', 'application/octet-stream', "\xff\xfe\x00raw"],
        ['POST', '/ünïcode/päth', 'a=ü', 'text/plain', 'žluťoučký kůň'],
    ] as [$method, $path, $query, $contentType, $body]) {
        $server = ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $path.($query === '' ? '' : '?'.$query), 'QUERY_STRING' => $query];

        if ($contentType !== '') {
            $server['CONTENT_TYPE'] = $contentType;
        }

        $request = new Request([], [], [], [], [], $server, $body);
        $requests[] = ['method' => $method, 'path' => $path, 'query' => $query, 'content_type' => $contentType, 'body_base64' => base64_encode($body), 'fingerprint' => RequestFingerprint::request($request)];
    }

    $keys = [];

    foreach ([
        ['user:web:7', 'orders.store', 'order-2026-0001-abcdef'],
        ['sig:http:partner', 'POST orders', 'k'.str_repeat('x', 40)],
        ['ip:203.0.113.9', 'POST /bin', "\xff-binary-key-bytes-ok"],
    ] as [$scope, $route, $key]) {
        $keys[] = ['scope' => $scope, 'route' => $route, 'key_base64' => base64_encode($key), 'digest' => RequestFingerprint::key($scope, $route, $key)];
    }

    $snapshots = [
        new ResponseSnapshot(201, ['content-type' => ['application/json'], 'location' => ['/orders/7']], '{"id":7,"name":"Ž"}'),
        new ResponseSnapshot(200, ['etag' => ["\"\xff\""]], "\x00\x01binary"),
        ResponseSnapshot::forValue(['ok' => true, 'total' => 10.0, 'path' => '/a/b', 'name' => 'Ž']),
    ];

    $vault = app(ResponseVault::class);
    $request = new IdempotentRequest('digest-1', 'user:web:7', 'fp', 86400);

    sentinelContract('idempotency.json', sentinelContractJson([
        'note' => 'Idempotency digests and stored responses as PHP computes them; vault payloads sealed under app_key (random nonces) for scope user:web:7, key digest digest-1, store database.',
        'app_key' => 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=',
        'keys' => $keys,
        'requests' => $requests,
        'call' => [
            ['fingerprint' => null, 'digest' => RequestFingerprint::call(null)],
            ['fingerprint' => 'charge:42', 'digest' => RequestFingerprint::call('charge:42')],
        ],
        'snapshots' => array_map(static function (ResponseSnapshot $snapshot, int $index) use ($vault, $request): array {
            $payload = sentinelContractWriting()
                ? $vault->seal($snapshot, $request, 'database')
                : sentinelContractStored('idempotency.json')['snapshots'][$index]['vault'];
            expect($vault->open($payload, $request, 'database')?->toJson())->toBe($snapshot->toJson());

            return ['status' => $snapshot->status, 'json' => $snapshot->toJson(), 'vault' => $payload];
        }, $snapshots, array_keys($snapshots)),
    ]));
});

it('matches the nonces and problems contract fixture', function (): void {
    $problems = [];

    foreach ([
        'signature' => HttpSignatureException::rejected(SignatureRejection::InvalidSignature),
        'idempotency_key_missing' => IdempotencyKeyMissingException::make(),
        'invalid_idempotency_key' => InvalidIdempotencyKeyException::make(),
        'idempotency_key_reused' => IdempotencyKeyReusedException::make(),
        'idempotency_request_in_progress' => IdempotencyRequestInProgressException::retryAfter(7),
        'idempotent_response_unavailable' => IdempotentResponseUnavailableException::make(),
        'nonce_rejected' => NonceRejectedException::rejected(),
    ] as $name => $exception) {
        foreach (['en', 'sk'] as $locale) {
            app()->setLocale($locale);
            $response = $exception->toResponse(request());
            $problems[] = [
                'name' => $name,
                'locale' => $locale,
                'status' => $response->getStatusCode(),
                'content_type' => $response->headers->get('Content-Type'),
                'retry_after' => $response->headers->get('Retry-After'),
                'body' => $response->getContent(),
            ];
        }
    }

    app()->setLocale('en');

    sentinelContract('nonces-problems.json', sentinelContractJson([
        'nonces' => array_map(static fn (string $nonce): array => ['nonce' => $nonce, 'digest' => NonceDigest::of($nonce)], ['abc', 'n0nce-with-dashes_and_underscores', 'žluťoučký']),
        'route_purposes' => array_map(static fn (string $route): array => ['route' => $route, 'purpose' => NonceDigest::routePurpose($route)], ['invoices.download', 'a b', str_repeat('r', 80), 'app::http::handlers::invoices::download']),
        'nonce_scopes' => [
            ['ring' => 'http', 'kid' => 'partner', 'scope' => SignatureVerifier::nonceScope('http', 'partner')],
            ['ring' => 'partners', 'kid' => 'acme-20261002-abc123', 'scope' => SignatureVerifier::nonceScope('partners', 'acme-20261002-abc123')],
        ],
        'problems' => $problems,
    ]));
});

/** A canonical-values input: its kind and a JSON-safe value (floats as big-endian IEEE-754 hex). */
function sentinelContractRaw(string $kind, mixed $value): mixed
{
    return match ($kind) {
        'string', 'int', 'bool' => $value,
        'null' => null,
        'float' => unpack('E', (string) hex2bin((string) $value))[1],
        'bytes' => base64_decode((string) $value, true),
        'datetime' => CarbonImmutable::parse((string) $value),
        'array' => json_decode((string) $value, true, 512, JSON_THROW_ON_ERROR),
    };
}

/** @return array<string, string|null> */
function sentinelContractOutcome(callable $run): array
{
    try {
        return $run();
    } catch (CanonicalizationException $exception) {
        return ['error' => $exception->reason()];
    }
}

it('matches the canonical values contract fixture', function (): void {
    $hex = static fn (float $value): string => bin2hex(pack('E', $value));
    $cases = [
        ['str', 'null', null], ['dec:2', 'null', null], ['auto', 'null', null], ['plain', 'null', null],
        ['auto', 'string', ''], ['auto', 'string', '0'], ['auto', 'int', 0], ['auto', 'bool', false],
        ['str', 'string', 'Žluť'], ['str', 'bytes', '/w=='], ['str', 'int', 5],
        ['int', 'int', 5], ['int', 'int', -5], ['int', 'string', '-0'], ['int', 'string', '+007'], ['int', 'string', '-007'],
        ['int', 'string', '000'], ['int', 'string', '123456789012345678901234567890'],
        ['int', 'string', '1.0'], ['int', 'string', '1e3'], ['int', 'string', ' 1'], ['int', 'float', $hex(1.5)],
        ['int', 'bool', true], ['int', 'string', 'x'], ['int', 'string', ''],
        ['dec:2', 'float', $hex(10.5)], ['dec:2', 'string', '10.50'], ['dec:2', 'string', '10.500'], ['dec:2', 'string', '10.5'],
        ['dec:2', 'int', 5], ['dec:2', 'string', '-0.00'], ['dec:2', 'float', $hex(-0.0)], ['dec:2', 'string', '007.10'],
        ['dec:1', 'string', '+3.1'], ['dec:0', 'string', '5'], ['dec:0', 'string', '5.000'], ['dec:4', 'string', '-0.0001'],
        ['dec:2', 'string', '123456789012345678901234567890.12'], ['dec:7', 'float', $hex(1.0E-7)], ['dec:2', 'float', $hex(12345678.5)],
        ['dec:2', 'string', '10.505'], ['dec:0', 'string', '5.1'], ['dec:2', 'float', $hex(0.1 + 0.2)], ['dec:2', 'string', '1e3'],
        ['dec:2', 'string', 'NaN'], ['dec:2', 'float', $hex(NAN)], ['dec:2', 'float', $hex(INF)], ['dec:2', 'bool', true], ['dec:2', 'string', '.5'],
        ['flt:3', 'float', $hex(3.14159)], ['flt:0', 'float', $hex(2.5)], ['flt:0', 'float', $hex(3.5)], ['flt:2', 'string', '2.675'],
        ['flt:2', 'string', '2.665'], ['flt:2', 'string', '2.6651'], ['flt:0', 'float', $hex(-0.4)], ['flt:0', 'float', $hex(-2.5)],
        ['flt:9', 'float', $hex(1e-7)], ['flt:9', 'string', '1e-7'], ['flt:3', 'string', '999.9995'], ['flt:0', 'string', '.5'],
        ['flt:1', 'string', '5.'], ['flt:2', 'int', 7], ['flt:1', 'string', '+1.25'],
        ['flt:2', 'string', 'abc'], ['flt:2', 'string', 'NaN'], ['flt:2', 'string', 'Infinity'], ['flt:2', 'float', $hex(NAN)],
        ['flt:2', 'float', $hex(INF)], ['flt:2', 'bool', false], ['flt:2', 'string', ' 1'],
        ['bool', 'bool', true], ['bool', 'bool', false], ['bool', 'int', 1], ['bool', 'int', 0], ['bool', 'string', '1'],
        ['bool', 'string', '0'], ['bool', 'string', 't'], ['bool', 'string', 'T'], ['bool', 'string', 'TRUE'], ['bool', 'string', 'true'],
        ['bool', 'int', 2], ['bool', 'string', 'yes'], ['bool', 'string', 'on'], ['bool', 'float', $hex(1.0)], ['bool', 'string', ''],
        ['bool', 'string', 'f'], ['bool', 'string', 'F'], ['bool', 'string', 'false'], ['bool', 'string', 'FALSE'],
        ['dt', 'string', '2026-10-02 18:30:00'], ['dt', 'string', '2026-10-02 18:30:00.5'], ['dt', 'string', '2026-10-02 18:30:00.123456'],
        ['dt', 'string', '2026-10-02T18:30:00'], ['dt', 'string', '2026-10-02 18:30:00Z'], ['dt', 'string', '2026-10-02 20:30:00+02'],
        ['dt', 'string', '2026-10-02 14:30:00.25-04'], ['dt', 'string', '2026-10-03 00:00:00+05:30'],
        ['dt', 'string', '1899-12-31 23:59:59+01:39:49'], ['dt', 'string', '2026-10-02 23:30:00-01:00'],
        ['dt', 'datetime', '2026-10-02T14:30:00.000000-04:00'], ['auto', 'datetime', '2026-10-02T20:30:00.123456+02:00'],
        ['dt', 'string', '2026-13-01 00:00:00'], ['dt', 'string', '2026-02-30 00:00:00'], ['dt', 'string', '2026-10-02'],
        ['dt', 'string', 'infinity'], ['dt', 'string', '2026-10-02 24:00:00'], ['dt', 'string', '2026-10-02 18:30:00 BC'],
        ['dt', 'string', '2026-10-02 18:30:60'], ['dt', 'int', 12345], ['dt', 'string', '2024-02-29 12:00:00'],
        ['date', 'string', '2026-10-02'], ['date', 'string', '2026-10-02 00:00:00'], ['date', 'string', '2026-10-02T00:00:00.000000'],
        ['date', 'string', '2026-10-02 10:00:00'], ['date', 'string', '2026-10-02 10:00:00.25'], ['date', 'string', '2026-10-02 12:00:00+02:00'],
        ['date', 'datetime', '2026-10-01T22:00:00.000000+00:00'],
        ['date', 'string', '2026-02-29'], ['date', 'string', 'x'], ['date', 'int', 20261002], ['date', 'string', '2026-10-02 24:00:00'],
        ['date', 'string', '2026-02-30 10:00:00'],
        ['json', 'string', '{"b": 1, "a": [1.0, 2]}'], ['json', 'string', '5'], ['json', 'array', '{"b":1,"a":2}'],
        ['json', 'array', '[3,2.5]'], ['json', 'string', '[12345678901234567890123]'], ['json', 'string', '{"a":'],
        ['json', 'string', '{"a":1,"a":2}'], ['json', 'string', '"\u00e9\ud83d\ude00"'], ['json', 'string', '[1e400]'],
        ['auto', 'array', '{"b":1,"a":null}'], ['auto', 'float', $hex(1.5)], ['plain', 'string', 'x'], ['plain', 'int', 5],
        ['bin', 'bytes', 'AP8='], ['bin', 'string', ''], ['bin', 'int', 5],
    ];

    $normalizer = new Normalizer;
    $normalized = array_map(static fn (array $case): array => [
        'tag' => $case[0],
        'input' => ['kind' => $case[1], 'value' => $case[2]],
        'result' => sentinelContractOutcome(static function () use ($normalizer, $case): array {
            $field = $normalizer->normalize('a:col', SealType::tryFromTag($case[0]) ?? throw new LogicException($case[0]), sentinelContractRaw($case[1], $case[2]));

            return ['tag' => $field->tag, 'value' => $field->value];
        }),
    ], $cases);

    $doubles = ['0000000000000000', '8000000000000000', '0000000000000001', '8000000000000001', '7fefffffffffffff', 'ffefffffffffffff',
        '4340000000000000', 'c340000000000000', '4430000000000000', '44b52d02c7e14af5', '44b52d02c7e14af6', '44b52d02c7e14af7',
        '444b1ae4d6e2ef4e', '444b1ae4d6e2ef4f', '444b1ae4d6e2ef50', '3eb0c6f7a0b5ed8c', '3eb0c6f7a0b5ed8d', '41b3de4355555553',
        '41b3de4355555554', '41b3de4355555555', '41b3de4355555556', '41b3de4355555557', 'becbf647612f3696', '43143ff3c1cb0959',
        $hex(4.5), $hex(2e-3), $hex(1e-27), $hex(1e30), $hex(1e-7), $hex(0.000001), $hex(100.0), $hex(-1.5), $hex(0.1),
        $hex(123456789.0), $hex(10.5), $hex(1e21), $hex(0.1 + 0.2), $hex(-123.25), $hex(NAN), $hex(INF), $hex(-INF)];
    $numbers = array_map(static function (string $bits): array {
        $value = unpack('E', (string) hex2bin($bits))[1];

        return [
            'bits' => $bits,
            'format' => sentinelContractOutcome(static fn (): array => ['value' => JcsNumber::format($value)]),
            'plain' => sentinelContractOutcome(static fn (): array => ['value' => JcsNumber::plain($value)]),
        ];
    }, $doubles);

    $texts = ['{"b":2,"a":1,"c":{"z":[3,{"y":1,"x":2}],"é":"\u00e9"}}', '[1.0,-0,1e2,0.5e-3,"\u2028\u0000"]', '"\ud834\udd1e"',
        '{"":1,"\u0080":2,"\ud83d\ude00":3,"\ufb33":4}', '[true,false,null,{}]', '{"a":1,"a":2}', '[1e400]', '[', '"\ud800"',
        '[9223372036854775807,9223372036854775808,-9223372036854775808,-9223372036854775809,18446744073709551616]',
        '{"k":[1, 2.50, -0.0, 1E-7]}', str_repeat('[', 63).str_repeat(']', 63), str_repeat('[', 64).str_repeat(']', 64),
        str_repeat('[', 65).str_repeat(']', 65)];
    $json = array_map(static fn (string $text): array => [
        'input' => $text,
        'result' => sentinelContractOutcome(static fn (): array => ['value' => Jcs::canonicalize($text)]),
    ], $texts);

    sentinelContract('canonical-values.json', sentinelContractJson(['normalize' => $normalized, 'numbers' => $numbers, 'jcs' => $json]));
});

it('matches the stores contract fixture', function (): void {
    config()->set('app.key', 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=');
    config()->set('app.previous_keys', []);

    $vault = app(ResponseVault::class);
    $request = new IdempotentRequest('digest-1', 'user:web:7', 'fp', 86400);
    $snapshots = [
        new ResponseSnapshot(201, ['content-type' => ['application/json'], 'location' => ['/orders/7']], '{"id":7,"name":"Ž"}'),
        ResponseSnapshot::forValue(['ok' => true]),
    ];
    $key = static fn (string $class, string ...$arguments): string => (string) (new ReflectionMethod($class, 'key'))->invoke(null, ...$arguments);

    sentinelContract('stores.json', sentinelContractJson([
        'note' => 'The cache stores: response vault payloads bound to the cache store (random nonces) for scope user:web:7, key digest digest-1, under app_key; the cache keys of idempotency records and nonces.',
        'app_key' => 'base64:ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=',
        'snapshots' => array_map(static function (ResponseSnapshot $snapshot, int $index) use ($vault, $request): array {
            $payload = sentinelContractWriting()
                ? $vault->seal($snapshot, $request, 'cache')
                : sentinelContractStored('stores.json')['snapshots'][$index]['vault'];
            expect($vault->open($payload, $request, 'cache')?->toJson())->toBe($snapshot->toJson())
                ->and($vault->open($payload, $request, 'database'))->toBeNull();

            return ['status' => $snapshot->status, 'json' => $snapshot->toJson(), 'vault' => $payload];
        }, $snapshots, array_keys($snapshots)),
        'keys' => [
            ['store' => 'idempotency', 'digest' => 'digest-1', 'key' => $key(CacheIdempotencyStore::class, 'digest-1')],
            ['store' => 'nonce', 'purpose' => 'url:invoices.download', 'digest' => 'ZGlnZXN0', 'suffix' => 'issued', 'key' => $key(CacheNonceStore::class, 'url:invoices.download', 'ZGlnZXN0', 'issued')],
            ['store' => 'nonce', 'purpose' => 'sig:http:partner', 'digest' => 'ZGlnZXN0', 'suffix' => 'used', 'key' => $key(CacheNonceStore::class, 'sig:http:partner', 'ZGlnZXN0', 'used')],
        ],
    ]));
});

it('matches the health report contract fixture', function (): void {
    $names = array_map(static fn (HealthCheck $check): string => $check->name, app(CheckInstallationAction::class)->execute()->checks);
    $report = new HealthReport([
        new HealthCheck('configuration', HealthStatus::Ok, 'config/sentinel.php is valid'),
        new HealthCheck('anchors', HealthStatus::Warning, 'none configured: a rollback of the whole database is undetectable (set SENTINEL_ANCHORS)'),
        new HealthCheck('key_envelopes', HealthStatus::Warning, '1 database key(s) use the legacy envelope (sentinel.key/1) — run "sentinel:key:reseal"'),
    ]);
    $failing = new HealthReport([...$report->checks, new HealthCheck('tables', HealthStatus::Failure, 'missing: sentinel_keys on [sqlite]')]);
    // `sentinel:check --json` (and `--strict`): the report, with `failed` as the command decided it.
    $json = static fn (HealthReport $report, bool $strict): string => (string) json_encode(
        [...$report->toArray(), 'failed' => $report->failed() || ($strict && $report->warnings() !== [])],
        JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
    );

    sentinelContract('health-report.json', sentinelContractJson([
        'names' => $names,
        'statuses' => array_map(static fn (HealthStatus $status): string => $status->value, HealthStatus::cases()),
        'outputs' => [
            ['report' => 'warnings', 'strict' => false, 'json' => $json($report, false)],
            ['report' => 'warnings', 'strict' => true, 'json' => $json($report, true)],
            ['report' => 'failing', 'strict' => false, 'json' => $json($failing, false)],
        ],
    ]));
});

it('matches the soft deletes contract fixture', function (): void {
    $class = 'SoftDeletingSealable'.bin2hex(random_bytes(4));

    eval('final class '.$class.' extends '.Model::class.' implements '.Sealable::class.' {
        use '.HasSeals::class.';
        use '.SoftDeletes::class.';
        protected $table = "invoices";
        protected $guarded = [];
        public static function defineSeals('.SealBuilder::class.' $seals): void {
            $seals->seal("covers")->attributes("number", "deleted_at");
            $seals->seal("plain")->attributes("number");
            $seals->seal("computed")->attributes("number")->computed("one", static fn (): int => 1);
        }
    }');

    $model = $class::query()->create(['number' => 'SD-1', 'amount' => '1.00']);
    $id = $model->getKey();
    $ledger = static fn (): array => LedgerEntry::query()->where('sealable_id', $id)->orderBy('seal')->orderBy('version')->get()
        ->map(static fn (LedgerEntry $entry): array => [
            'seal' => $entry->seal,
            'version' => (int) $entry->version,
            'event' => $entry->event->value ?? null,
            'previous_status' => $entry->previous_status,
        ])->all();
    $steps = [['op' => 'create', 'ledger' => $ledger()]];

    $model->delete();
    $steps[] = ['op' => 'soft_delete', 'ledger' => $ledger()];

    $model->restore();
    $steps[] = ['op' => 'restore', 'ledger' => $ledger()];

    $model->forceDelete();
    $steps[] = ['op' => 'force_delete', 'ledger' => $ledger()];

    sentinelContract('soft-deletes.json', sentinelContractJson([
        'note' => 'A soft-deleting sealable with three seals: "covers" seals deleted_at, "plain" does not, "computed" has a computed field. The ledger of the row after each write.',
        'seals' => ['covers' => ['number', 'deleted_at'], 'plain' => ['number'], 'computed' => ['number', 'c:one']],
        'steps' => $steps,
    ]));
});

it('matches the verified middleware and intact rule contract fixture', function (): void {
    config()->set('app.debug', false);
    Route::get('/fixture/{invoice}', static fn (Invoice $invoice): string => 'ok')
        ->middleware([SubstituteBindings::class, 'sentinel.verified:invoice@financial']);

    $invoice = invoice();
    DB::table('invoices')->where('id', $invoice->id)->update(['amount' => '0.00']);
    $responses = [];
    $rules = [];

    foreach (['en', 'sk'] as $locale) {
        app()->setLocale($locale);
        $response = $this->getJson("/fixture/{$invoice->id}");
        $responses[] = ['locale' => $locale, 'status' => $response->getStatusCode(), 'body' => $response->getContent()];
        $rules[] = [
            'locale' => $locale,
            'case' => 'tampered',
            'message' => Validator::make(['invoice_id' => $invoice->id], ['invoice_id' => [new IntactSeal(Invoice::class, seal: 'financial')]])->errors()->first('invoice_id'),
        ];
    }

    app()->setLocale('en');
    $rules[] = [
        'locale' => 'en',
        'case' => 'missing',
        'message' => Validator::make(['invoice_id' => 999999], ['invoice_id' => [new IntactSeal(Invoice::class)]])->errors()->first('invoice_id'),
    ];

    sentinelContract('verified.json', sentinelContractJson([
        'note' => 'sentinel.verified refusing a tampered route model (a JSON request, app.debug off), and the IntactSeal rule messages for the attribute invoice_id.',
        'responses' => $responses,
        'rules' => $rules,
    ]));
});

it('matches the bulk reseal contract fixture', function (): void {
    $class = 'BulkSealable'.bin2hex(random_bytes(4));

    eval('final class '.$class.' extends '.Model::class.' implements '.Sealable::class.' {
        use '.HasSeals::class.';
        protected $table = "invoices";
        protected $guarded = [];
        public static function defineSeals('.SealBuilder::class.' $seals): void {
            $seals->seal("main")->attributes("number", "amount");
            $seals->seal("label")->attributes("number");
        }
    }');

    $ids = [];
    foreach (['B-1', 'B-2', 'B-3'] as $number) {
        $ids[$number] = $class::query()->create(['number' => $number, 'amount' => '1.00'])->getKey();
    }
    $ledger = static fn (): array => LedgerEntry::query()->whereIn('sealable_id', array_values($ids))
        ->orderBy('sealable_id')->orderBy('seal')->orderBy('version')->get()
        ->map(static fn (LedgerEntry $entry): array => [
            'row' => array_search($entry->sealable_id, $ids, false),
            'seal' => $entry->seal,
            'version' => (int) $entry->version,
            'event' => $entry->event->value ?? null,
            'previous_status' => $entry->previous_status,
            'reason' => $entry->reason,
            'changed' => $entry->changed,
        ])->all();
    $report = static fn (ResealReport $report): array => [
        'resealed' => $report->resealed,
        'acknowledged' => $report->acknowledged,
        'skipped' => $report->skipped,
        'failed' => $report->failed,
    ];
    $seals = Sentinel::model($class);
    $steps = [];

    DB::table('invoices')->where('id', $ids['B-2'])->update(['amount' => '2.00']);
    $steps[] = [
        'op' => 'reseal_where',
        'rows' => ['B-1', 'B-2'],
        'reason' => 'bulk fix',
        'report' => $report($seals->resealWhere(static fn (Builder $query) => $query->whereIn('number', ['B-1', 'B-2']), 'bulk fix')),
        'ledger' => $ledger(),
    ];

    $steps[] = [
        'op' => 'update_and_reseal',
        'rows' => ['B-1', 'B-3'],
        'values' => ['amount' => '9.00'],
        'reason' => 'repricing',
        'report' => $report($seals->updateAndReseal(static fn (Builder $query) => $query->whereIn('number', ['B-1', 'B-3']), ['amount' => '9.00'], 'repricing')),
        'ledger' => $ledger(),
    ];

    DB::table('invoices')->where('id', $ids['B-3'])->update(['amount' => '3.00']);
    $refused = false;
    try {
        $seals->updateAndReseal(static fn (Builder $query) => $query->whereIn('number', ['B-2', 'B-3']), ['amount' => '7.00'], 'refused');
    } catch (TamperedModelException) {
        $refused = true;
    }
    $steps[] = [
        'op' => 'update_and_reseal',
        'rows' => ['B-2', 'B-3'],
        'values' => ['amount' => '7.00'],
        'reason' => 'refused',
        'refused' => $refused,
        'amounts' => DB::table('invoices')->whereIn('id', array_values($ids))->orderBy('id')->pluck('amount')->map(static fn ($amount): string => (string) (int) $amount)->all(),
        'ledger' => $ledger(),
    ];

    sentinelContract('bulk-reseals.json', sentinelContractJson([
        'note' => 'resealWhere (a bulk acknowledgement) and updateAndReseal (a verified mass update) on three rows; seals "main" (number, amount) and "label" (number). B-2 is tampered before the first step, B-3 before the last. The ledger after each step.',
        'seals' => ['main' => ['number', 'amount'], 'label' => ['number']],
        'steps' => $steps,
    ]));
});
