<?php
use App\Http\Controllers\Admin\ActividadController;
Route::post('/get-last-registry', [WebController::class, 'getLastRegistry']);
Route::post('/add-registry', [WebController::class, 'addRegistry']);
Route::post('/admin/login', [AuthController::class, 'login']);
Route::middleware('auth')->prefix('admin')->group(function () {
    Route::get('/actividad', [ActividadController::class, 'index']);
    Route::get('/actividad/user/{userId}', [ActividadController::class, 'index']);
    Route::get('/actividad/pdf/user/{userId}', [ActividadController::class, 'exportUserPdf']);
    Route::middleware('role:admin,responsable')->group(function () {
        Route::get('/actividad/{id}/correct', [ActividadController::class, 'correct']);
        Route::get('/actividad/{id}/correct-owned', [ActividadController::class, 'correctOwned']);
        Route::put('/users/{id}', [UsersController::class, 'update']);
    });
});
