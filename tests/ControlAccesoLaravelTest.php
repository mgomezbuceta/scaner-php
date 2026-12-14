<?php
declare(strict_types=1);

function comprobarControlAccesoLaravelRutasModulares(): bool
{
    $base = sys_get_temp_dir() . '/scaner-laravel-rutas-modulares-' . bin2hex(random_bytes(5));
    $rutas = $base . '/app/Modules/Demo/Routes';
    $controladores = $base . '/app/Http/Controllers/Admin';

    if (!mkdir($rutas, 0700, true) || !mkdir($controladores, 0700, true)) {
        return false;
    }

    try {
        file_put_contents($rutas . '/web.php', <<<'PHP'
<?php
use App\Http\Controllers\Admin\ActividadController;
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

        $proyecto = new ScanerPhp\Nucleo\Proyecto(
            $base,
            ScanerPhp\Nucleo\TipoFramework::LARAVEL,
            null
        );
        $hallazgos = (new ScanerPhp\Reglas\Proyecto\ControlAccesoLaravel())->analizar($proyecto);

        $idor = false;
        $escrituraSinPermiso = false;
        foreach ($hallazgos as $hallazgo) {
            if ($hallazgo->fichero === 'app/Http/Controllers/Admin/ActividadController.php'
                && str_contains($hallazgo->descripcion, 'Posible IDOR')) {
                $idor = true;
            }
            if ($hallazgo->fichero === 'app/Modules/Demo/Routes/web.php'
                && str_contains($hallazgo->descripcion, 'modifica datos dentro de una closure')) {
                $escrituraSinPermiso = true;
            }
        }

        return $idor && $escrituraSinPermiso;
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
