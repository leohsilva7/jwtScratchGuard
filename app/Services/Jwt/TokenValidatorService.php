<?php

declare(strict_types=1);

namespace App\Services\Jwt;

use App\ValueObjects\JwtToken;
use InvalidArgumentException;

final readonly class TokenValidatorService
{
    private string $secret;

    public function __construct(
        private TokenDenyListService $tokenDenyListService
    ) {
        $this->secret = (string) config('app.key');
    }

    private function isValid(JwtToken $token): bool
    {
        if ($this->tokenDenyListService->isBlocked($token)) {
            return false;
        }
        $expectedSignature = hash_hmac('sha256', "{$token->header}.{$token->payload}", $this->secret, true);
        $actualTokenSignature = base64_decode(str_replace(['-', '_'], ['+', '/'], $token->signature), true);

        if (! hash_equals($expectedSignature, $actualTokenSignature)) {
            return false;
        }
        $claims = $token->decodePayload();
        $expirationTime = $claims['exp'] ?? 0;

        return $expirationTime > time();
    }

    public function extractId(JwtToken $token): int
    {
        $valid = $this->isValid($token);
        if (! $valid) {
            throw new InvalidArgumentException('Token Inválido');
        }
        $decodedPayload = $token->decodePayload();

        return $decodedPayload['sub'];
    }
}
