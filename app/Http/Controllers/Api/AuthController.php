<?php

declare(strict_types=1);

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\Jwt\TokenDenyListService;
use App\Services\Jwt\TokenGeneratorService;
use App\ValueObjects\JwtToken;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

final class AuthController extends Controller
{
    public function __construct(
        private readonly TokenGeneratorService $tokenGeneratorService,
        private readonly TokenDenyListService $tokenDenyListService,
    ) {}

    public function register(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:250'],
            'email' => ['required', 'email', 'max:254', 'unique:users,email'],
            'password' => ['required', 'string', 'max:16'],
        ], [
            'email.unique' => 'Requisição Inválida',
        ]);
        $newUser = User::create($validated);
        $token = $this->tokenGeneratorService->generateForUser($newUser);

        return response()->json([
            'message' => 'Usuário cadastrado com sucesso!',
            'token' => $token->value,
        ], 201);
    }

    public function login(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email' => ['required', 'email', 'max:254'],
            'password' => ['required', 'string', 'max:16'],
        ]);
        $user = User::firstWhere('email', $validated['email']);
        if (! $user || ! Hash::check($validated['password'], $user->password)) {
            return response()->json([
                'message' => 'Credenciais inválidas ou incorretas',
            ], 401);
        }
        $token = $this->tokenGeneratorService->generateForUser($user);

        return response()->json([
            'message' => 'Usuário autenticado com sucesso!',
            'token' => $token->value,
        ]);
    }

    public function logout(Request $request): JsonResponse
    {
        $token = $request->bearerToken();
        $this->tokenDenyListService->block(new JwtToken($token));

        return response()->json([
            'message' => 'Deslogado com Sucesso!',
        ]);
    }
}
