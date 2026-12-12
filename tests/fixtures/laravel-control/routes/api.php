<?php
use App\Http\Controllers\ActividadController as ApiActividadController;

Route::put('/api/actividad/{id}', [ApiActividadController::class, 'delete']);
Route::put('/api/actividad/{id}/segura', [ApiActividadController::class, 'update'])->middleware('can:update,actividad');

Route::apiResource('/actividad-recursos', ApiActividadController::class);

Route::controller(ApiActividadController::class)->group(function () {
    Route::delete('/api/actividad-grupo/{id}', 'deleteFromGroup');
    Route::middleware('can:delete,actividad')->group(function () {
        Route::delete('/api/actividad-grupo-segura/{id}', 'deleteFromGroup');
    });
});
