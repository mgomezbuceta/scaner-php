<?php
declare(strict_types=1);

use ScanerPhp\Nucleo\Baseline;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Informe\InformeConsola;
use ScanerPhp\Informe\InformeJson;
use ScanerPhp\Informe\Resultado;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\TipoFramework;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Nucleo\ExploradorArchivos;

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

        $resultados['hallazgo por defecto marcado como potencial'] = $hallazgo->certeza === Certeza::POTENCIAL
            && $hallazgo->aArray()['certeza'] === 'potencial'
            && $hallazgo->tipo === TipoHallazgo::VULNERABILIDAD;

        $confirmado = new Hallazgo(
            'SQL_INYECCION',
            'Inyección SQL',
            Severidad::CRITICA,
            'src/Controller/UsersController.php',
            43,
            'Flujo validado mediante prueba controlada',
            'Usa parámetros enlazados.',
            '$query = $db->execute($sql);',
            Certeza::CONFIRMADA,
        );
        $mismaAlertaOtraCerteza = new Hallazgo(
            'SQL_INYECCION',
            'Inyección SQL',
            Severidad::ALTA,
            'src/Controller/UsersController.php',
            42,
            'Consulta SQL construida con entrada del usuario',
            'Usa parámetros enlazados.',
            '$query = $_GET["q"];',
            Certeza::PROBABLE,
        );
        $resultados['cambiar certeza no altera la huella de baseline'] =
            $hallazgo->huella() === $mismaAlertaOtraCerteza->huella();

        $riesgoConfig = new Hallazgo(
            'ASIGNACION_MASIVA',
            'Asignación masiva',
            Severidad::MEDIA,
            'src/Model/Entity/User.php',
            8,
            'La entidad permite asignar cualquier campo.',
            'Define una allowlist.',
            'protected $_accessible = [\'*\' => true];',
            Certeza::POTENCIAL,
            TipoHallazgo::RIESGO_CONFIGURACION,
        );
        $proyectoInforme = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        $resultadoInforme = new Resultado($proyectoInforme, [$hallazgo, $confirmado, $riesgoConfig], 1, 0, 0, [], 0.1);
        $jsonInforme = json_decode((new InformeJson())->generar($resultadoInforme), true);
        $resultados['JSON separa resumen de certeza'] = ($jsonInforme['resumen_certeza']['potencial'] ?? null) === 2
            && ($jsonInforme['resumen_certeza']['confirmada'] ?? null) === 1
            && ($jsonInforme['hallazgos'][0]['certeza'] ?? null) === 'potencial'
            && ($jsonInforme['hallazgos'][1]['certeza'] ?? null) === 'confirmada'
            && ($jsonInforme['hallazgos'][2]['tipo'] ?? null) === 'riesgo_configuracion'
            && ($jsonInforme['resumen_tipo']['riesgo_configuracion'] ?? null) === 1;
        $consola = (new InformeConsola(false))->generar($resultadoInforme);
        $resultados['consola muestra severidad y certeza por separado'] = str_contains($consola, 'Severidad: ALTA')
            && str_contains($consola, 'Certeza:   POTENCIAL (requiere validación)')
            && str_contains($consola, 'Certeza:   CONFIRMADA (validada)')
            && str_contains($consola, 'Tipo:      riesgo_configuracion')
            && str_contains($consola, 'Certeza: 2 potencial · 1 confirmada')
            && str_contains($consola, 'Tipo: 2 vulnerabilidad · 1 riesgo_configuracion');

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

        $resultados['rechazar valor en opción bandera'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp', '--sin-red=si',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar opción duplicada'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp', '--formato=json', '--formato=consola',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar bandera duplicada'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp', '--sin-red', '--sin-red',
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


function comprobarExploradorArchivos(): array
{
    $resultados = [];
    $base = sys_get_temp_dir() . '/scaner-explorador-' . bin2hex(random_bytes(6));
    $raiz = $base . '/proyecto';
    $externo = $base . '/externo';
    if (!mkdir($raiz . '/src', 0700, true) || !mkdir($externo, 0700, true)) {
        return ['crear temporales explorador' => false];
    }

    try {
        file_put_contents($raiz . '/src/ok.php', '<?php echo "ok";');
        file_put_contents($externo . '/fuera.php', '<?php echo "fuera";');
        $enlace = @symlink($externo . '/fuera.php', $raiz . '/enlace.php');
        $grande = fopen($raiz . '/grande.php', 'wb');
        if ($grande !== false) {
            ftruncate($grande, 2097153);
            fclose($grande);
        }

        $profundo = $raiz;
        for ($i = 0; $i < 34; $i++) {
            $profundo .= '/d' . $i;
            if (!mkdir($profundo, 0700)) {
                return ['crear árbol profundo' => false];
            }
        }
        file_put_contents($profundo . '/profundo.php', '<?php');

        $explorador = new ExploradorArchivos($raiz, true);
        $ficheros = iterator_to_array($explorador->ficheros(), false);
        $avisos = implode(' ', $explorador->avisos());
        $resultados['incluye PHP normal'] = in_array('src/ok.php', $ficheros, true);
        $resultados['omite symlinks'] = $enlace === true && !in_array('enlace.php', $ficheros, true)
            && str_contains($avisos, 'enlaces simbólicos');
        $resultados['omite ficheros grandes con aviso'] = !in_array('grande.php', $ficheros, true)
            && str_contains($avisos, '2 MiB');
        $resultados['avisa de recorrido truncado por profundidad'] = !in_array(
            substr($profundo, strlen($raiz) + 1) . '/profundo.php',
            $ficheros,
            true
        ) && str_contains($avisos, 'Análisis truncado');
    } finally {
        foreach ([$raiz, $externo] as $directorio) {
            if (is_dir($directorio)) {
                $iterador = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator($directorio, FilesystemIterator::SKIP_DOTS),
                    RecursiveIteratorIterator::CHILD_FIRST
                );
                foreach ($iterador as $elemento) {
                    $elemento->isDir() && !$elemento->isLink()
                        ? @rmdir($elemento->getPathname())
                        : @unlink($elemento->getPathname());
                }
                @rmdir($directorio);
            }
        }
        @rmdir($base);
    }

    return $resultados;
}


function comprobarExposicionPublicaTruncada(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-publico-' . bin2hex(random_bytes(6));
    $actual = $directorio . '/public';
    if (!mkdir($actual, 0700, true)) {
        return false;
    }

    try {
        for ($i = 0; $i < 34; $i++) {
            $actual .= '/nivel' . $i;
            if (!mkdir($actual, 0700)) {
                return false;
            }
        }
        file_put_contents($actual . '/secreto.php', '<?php');

        $proyecto = new Proyecto($directorio, TipoFramework::LARAVEL, null);
        $regla = new ScanerPhp\Reglas\Proyecto\ExposicionPublica();
        foreach ($regla->analizar($proyecto) as $hallazgo) {
            if ($hallazgo->regla === 'EXPOSICION_PUBLICA' && str_contains($hallazgo->descripcion, 'truncado')) {
                return true;
            }
        }
        return false;
    } finally {
        if (is_dir($directorio . '/public')) {
            $iterador = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($directorio . '/public', FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterador as $elemento) {
                $elemento->isDir() && !$elemento->isLink()
                    ? @rmdir($elemento->getPathname())
                    : @unlink($elemento->getPathname());
            }
            @rmdir($directorio . '/public');
        }
        @rmdir($directorio);
    }
}
