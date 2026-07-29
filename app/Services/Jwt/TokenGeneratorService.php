<?php

declare(strict_types=1);

namespace App\Services\Jwt;

use App\Models\User;
use App\ValueObjects\JwtToken;

final readonly class TokenGeneratorService
{
    private string $secret;

    private int $ttl;

    public function __construct()
    {
        $this->secret = config('app.key');
        $this->ttl = 1600;
    }

    private function base64UrlEncode(string $value): string
    {
        return str_replace(['+', '/'], ['-', '_'], base64_encode($value));
    }

    public function generateForUser(User $user): JwtToken
    {
        $header = $this->base64UrlEncode((string) json_encode([
            'alg' => 'HS256',
            'typ' => 'JWT',
        ]));
        $payload = $this->base64UrlEncode((string) json_encode([
            'iss' => config('app.url'),
            'iat' => time(),
            'sub' => $user->getKey(),
            'exp' => time() + $this->ttl,
        ]));
        $signature = hash_hmac('sha256', "{$header}.{$payload}", $this->secret, true);
        $base64UrlSignature = $this->base64UrlEncode($signature);

        return new JwtToken("{$header}.{$payload}.{$base64UrlSignature}");
    }
}
