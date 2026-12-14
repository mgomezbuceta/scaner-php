<?php
declare(strict_types=1);

function comprobarControlAccesoLaravelRutasModulares(): bool
{
    $base = sys_get_temp_dir() . '/scaner-laravel-rutas-modulares-' . bin2hex(random_bytes(5));
    $rutas = $base . '/app/Modules/Demo/Routes';
    $controladores = $base . '/app/Http/Controllers/Admin';
    $acciones = $base . '/app/Actions';

    if (!mkdir($rutas, 0700, true) || !mkdir($controladores, 0700, true) || !mkdir($acciones, 0700, true)) {
        return false;
    }

    try {
        file_put_contents($rutas . '/web.php', <<<'PHP'
<?php
use App\Http\Controllers\Admin\ActividadController;
use App\Actions\DeleteGuardedAction;
use App\Actions\DeleteOpenAction;
use Illuminate\Support\Facades\Route;

Route::middleware(['web', 'auth'])->group(function () {
    Route::put('/actividad/{id}', [ActividadController::class, 'update']);
    Route::post('/relaciones/borrar', function ($request) {
        $relacion = Relacion::findOrFail($request->input('id'));
        $relacion->delete();
    });
    Route::post('/relaciones/borrar-segura', function ($request) {
        Gate::authorize('delete', $relacion);
        $relacion->delete();
    });
    Route::delete('/records/{id}/delete-guarded', function ($id) {
        app(DeleteGuardedAction::class)->execute($id);
    });
    Route::delete('/records/{id}/delete-open', function ($id) {
        app(DeleteOpenAction::class)->execute($id);
    });
});
PHP
        );

        file_put_contents($controladores . '/ActividadController.php', <<<'PHP'
<?php
namespace App\Http\Controllers\Admin;
class ActividadController
{
    public function update($request, $id)
    {
        $actividad = Actividad::findOrFail($id);
        $actividad->update($request->all());
    }
}
PHP
        );

        file_put_contents($acciones . '/DeleteGuardedAction.php', <<<'PHP'
<?php
namespace App\Actions;
class DeleteGuardedAction
{
    public function execute($id)
    {
        $record = Record::findOrFail($id);
        Gate::authorize('delete', $record);
        $record->delete();
    }
}
PHP
        );
        file_put_contents($acciones . '/DeleteOpenAction.php', <<<'PHP'
<?php
namespace App\Actions;
class DeleteOpenAction
{
    public function execute($id)
    {
        Record::findOrFail($id)->delete();
    }
}
PHP
        );

        $proyecto = new ScanerPhp\Nucleo\Proyecto(
            $base,
            ScanerPhp\Nucleo\TipoFramework::LARAVEL,
            null
        );
        $hallazgos = (new ScanerPhp\Reglas\Proyecto\ControlAccesoLaravel())->analizar($proyecto);

        $idor = false;
        $escrituraSinPermiso = false;
        $delegadaAutorizadaNoAlertada = true;
        $delegadaSinAutorizacionAlertada = false;
        foreach ($hallazgos as $hallazgo) {
            if ($hallazgo->fichero === 'app/Http/Controllers/Admin/ActividadController.php'
                && str_contains($hallazgo->descripcion, 'Posible IDOR')) {
                $idor = true;
            }
            if ($hallazgo->fichero === 'app/Modules/Demo/Routes/web.php'
                && str_contains($hallazgo->descripcion, 'modifica datos dentro de una closure')) {
                $escrituraSinPermiso = true;
                if (str_contains($hallazgo->descripcion, '/records/{id}/delete-guarded')) $delegadaAutorizadaNoAlertada = false;
                if (str_contains($hallazgo->descripcion, '/records/{id}/delete-open')) $delegadaSinAutorizacionAlertada = true;
            }
        }

        return $idor && $escrituraSinPermiso && $delegadaAutorizadaNoAlertada && $delegadaSinAutorizacionAlertada;
    } finally {
        $iterador = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterador as $elemento) {
            $elemento->isDir() ? @rmdir($elemento->getPathname()) : @unlink($elemento->getPathname());
        }
        @rmdir($base);
    }
}
