<?php

declare(strict_types=1);

use App\Models\Post;
use Illuminate\Support\Facades\Route;

Route::post('/register', 'App\Http\Controllers\Api\AuthController@register');
Route::post('/login', 'App\Http\Controllers\Api\AuthController@login');
Route::middleware(['auth:api'])->group(function () {
    Route::get('/user', function () {
        $user = Auth::user();
        return $user->posts()->get()->transform(function (Post $post) {
            return [
                'id' => $post->id,
                'username' => $post->user->name,
                'description' => $post->description,
            ];
        });
    });
    Route::post('/logout', 'App\Http\Controllers\Api\AuthController@logout');
});
