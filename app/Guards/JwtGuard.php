<?php

declare(strict_types=1);

namespace App\Guards;

use App\Services\Jwt\TokenValidatorService;
use App\ValueObjects\JwtToken;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;

final class JwtGuard implements Guard
{
    private ?Authenticatable $user = null;

    public function __construct(
        private readonly UserProvider $provider,
        private readonly TokenValidatorService $tokenValidatorService,
        private readonly Closure $requestResolver
    ) {}

    public function check(): bool
    {
        return $this->user() !== null;
    }

    public function guest(): bool
    {
        return $this->user() === null;
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null) {
            return $this->user;
        }
        $request = ($this->requestResolver)();
        $tokenStr = $request->bearerToken();

        if ($tokenStr === null) {
            return null;
        }
        $userId = $this->tokenValidatorService->extractId(new JwtToken($tokenStr));
        if (! $userId) {
            return null;
        }
        $this->user = $this->provider->retrieveById($userId);

        return $this->user;
    }

    public function id(): ?int
    {
        $user = $this->user();

        return $user ? (int) $user->getAuthIdentifier() : null;
    }

    public function validate(array $credentials = []): bool
    {
        return false;
    }

    public function hasUser(): bool
    {
        return $this->user !== null;
    }

    public function setUser(Authenticatable $user): void
    {
        $this->user = $user;
    }
}
