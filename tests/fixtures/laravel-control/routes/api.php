<?php
use App\Http\Controllers\ActividadController;

Route::put('/api/actividad/{id}', [ActividadController::class, 'delete']);
Route::put('/api/actividad/{id}/segura', [ActividadController::class, 'update'])->middleware('can:update,actividad');

Route::apiResource('/actividad-recursos', ActividadController::class);

Route::controller(ActividadController::class)->group(function () {
    Route::delete('/api/actividad-grupo/{id}', 'deleteFromGroup');
    Route::middleware('can:delete,actividad')->group(function () {
        Route::delete('/api/actividad-grupo-segura/{id}', 'deleteFromGroup');
    });
});
