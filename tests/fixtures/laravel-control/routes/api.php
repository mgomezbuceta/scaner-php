<?php
use App\Http\Controllers\ActividadController as ApiActividadController;

Route::put('/api/actividad/{id}', [ApiActividadController::class, 'delete']);
Route::put('/api/actividad/{actividad}/segura', [ApiActividadController::class, 'update'])->middleware('can:update,actividad');
Route::put('/api/actividad/{id}/policy-clase', [ApiActividadController::class, 'destroy'])->middleware('can:update,App\\Models\\Actividad');

Route::apiResource('/actividad-recursos', ApiActividadController::class);

Route::controller(ApiActividadController::class)->group(function () {
    Route::delete('/api/actividad-grupo/{id}', 'destroy');
    Route::middleware('can:delete,actividad')->group(function () {
        Route::delete('/api/actividad-grupo-segura/{actividad}', 'destroy');
    });
});
