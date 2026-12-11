<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\WebController;

Route::post('/get-last-registry', [WebController::class, 'getLastRegistry']);
