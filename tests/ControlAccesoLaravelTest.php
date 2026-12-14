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

        foreach ($hallazgos as $hallazgo) {
            if ($hallazgo->fichero === 'app/Http/Controllers/Admin/ActividadController.php'
                && str_contains($hallazgo->descripcion, 'Posible IDOR')) {
                return true;
            }
        }

        return false;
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
