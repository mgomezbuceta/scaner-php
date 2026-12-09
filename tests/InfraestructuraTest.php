<?php
declare(strict_types=1);

use ScanerPhp\Nucleo\Baseline;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\TipoFramework;

function comprobarInfraestructura(): array
{
    $resultados = [];
    $directorio = sys_get_temp_dir() . '/scaner-infra-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return ['crear temporal' => false];
    }

    try {
        $hallazgo = new Hallazgo(
            'SQL_INYECCION',
            'Inyección SQL',
            Severidad::ALTA,
            'src/Controller/UsersController.php',
            42,
            'Consulta SQL construida con entrada del usuario',
            'Usa parámetros enlazados.',
            '$query = $_GET["q"];'
        );

        $ruta = $directorio . '/baseline.json';
        $baseline = new Baseline($ruta);
        $baseline->guardar([$hallazgo], $directorio);
        $recargada = new Baseline($ruta);
        $resultados['guardar y recargar baseline'] = $recargada->contiene($hallazgo);

        file_put_contents($ruta, '{"huellas": [');
        try {
            new Baseline($ruta);
            $resultados['rechazar JSON inválido'] = false;
        } catch (RuntimeException) {
            $resultados['rechazar JSON inválido'] = true;
        }

        file_put_contents($ruta, json_encode(['huellas' => ['no-es-una-huella']]));
        try {
            new Baseline($ruta);
            $resultados['rechazar huella inválida'] = false;
        } catch (RuntimeException) {
            $resultados['rechazar huella inválida'] = true;
        }

        $proyectoLock = $directorio . '/proyecto-lock';
        mkdir($proyectoLock, 0700, true);
        file_put_contents($proyectoLock . '/composer.lock', '{"packages": [');
        $proyectoInvalido = new Proyecto($proyectoLock, TipoFramework::DESCONOCIDO, null);
        $resultados['detectar composer.lock mal formado'] = $proyectoInvalido->paquetesInstalados() === []
            && $proyectoInvalido->errorLock() !== null;

        file_put_contents($proyectoLock . '/composer.lock', json_encode([
            'packages' => [['name' => 'vendor/paquete', 'version' => '1.2.3']],
            'packages-dev' => [],
        ]));
        $proyectoValido = new Proyecto($proyectoLock, TipoFramework::DESCONOCIDO, null);
        $paquetes = $proyectoValido->paquetesInstalados();
        $resultados['leer composer.lock válido'] = isset($paquetes['vendor/paquete'])
            && $paquetes['vendor/paquete']['dev'] === false
            && $proyectoValido->errorLock() === null;

        try {
            (new Baseline('/dev/null/scaner-baseline.json'))->guardar([$hallazgo], $directorio);
            $resultados['rechazar destino de baseline imposible'] = false;
        } catch (RuntimeException) {
            $resultados['rechazar destino de baseline imposible'] = true;
        }

        $app = new ScanerPhp\Aplicacion();
        $resultados['error si no puede escribir informe'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp',
            '--formato=json', '--sin-red', '--sin-baseline', '--salida=/dev/null/scaner.json',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar opciones baseline incompatibles'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp',
            '--generar-baseline', '--sin-baseline',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar varias rutas posicionales'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp', __DIR__ . '/fixtures/laravel',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;
    } finally {
        if (is_file($directorio . '/proyecto-lock/composer.lock')) {
            @unlink($directorio . '/proyecto-lock/composer.lock');
        }
        @rmdir($directorio . '/proyecto-lock');
        foreach (glob($directorio . '/*') ?: [] as $fichero) {
            if (is_file($fichero)) {
                @unlink($fichero);
            }
        }
        @rmdir($directorio);
    }

    return $resultados;
}
