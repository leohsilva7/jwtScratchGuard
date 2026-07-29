<?php

declare(strict_types=1);

namespace App\Services\Jwt;

use App\ValueObjects\JwtToken;
use Illuminate\Cache\Repository;

final readonly class TokenDenyListService
{
    public function __construct(
        private Repository $cache
    ) {}

    private function extractRemainingTtl(JwtToken $token): int
    {
        $decodedPayload = $token->decodePayload();

        return $decodedPayload['exp'] - time();
    }

    private function getCacheKey(JwtToken $token): string
    {
        return 'jwt_denylist:'.hash('sha256', $token->value);
    }

    public function block(JwtToken $token): void
    {
        $ttlSec = $this->extractRemainingTtl($token);
        $this->cache->put($this->getCacheKey($token), true, $ttlSec);
    }

    public function isBlocked(JwtToken $token): bool
    {
        return $this->cache->has($this->getCacheKey($token));
    }
}
