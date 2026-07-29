<?php

declare(strict_types=1);

namespace App\ValueObjects;

use http\Exception\InvalidArgumentException;

final readonly class JwtToken
{
    public string $header;

    public string $payload;

    public string $signature;

    public function __construct(public string $value)
    {
        $this->validate($value);
    }

    private function validate(string $value): void
    {
        $parts = explode('.', $value);
        if (count($parts) !== 3 || empty($parts[0]) || empty($parts[1]) || empty($parts[2])) {
            throw new InvalidArgumentException('Formato de Token JWT Inválido');
        }
        $this->header = $parts[0];
        $this->payload = $parts[1];
        $this->signature = $parts[2];
    }

    public function decodePayload(): array
    {
        $jsonPayload = base64_decode(str_replace(['_', '-'], ['+', '/'], $this->payload), true);
        $decoded = json_decode($jsonPayload, true);

        return is_array($decoded) ? $decoded : [];
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
