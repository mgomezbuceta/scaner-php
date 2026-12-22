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

function comprobarEnvVersionado(): array
{
    $resultados = [];
    $base = sys_get_temp_dir() . '/scaner-env-versionado-' . bin2hex(random_bytes(6));
    if (!mkdir($base, 0700, true)) return ['crear proyecto temporal' => false];
    try {
        file_put_contents($base . '/.env', "AWS_SECRET_ACCESS_KEY=fixture-secret\nSMTP_PASSWORD=fixture-password\n");
        file_put_contents($base . '/.gitignore', ".env\n");
        $proyecto = new Proyecto($base, TipoFramework::LARAVEL, null);
        $regla = new ScanerPhp\Reglas\Proyecto\SeguridadIdentidad();
        $hallazgosLocales = $regla->analizar($proyecto);
        $resultados['no confunde .env local ignorado con distribución'] = !array_filter(
            $hallazgosLocales,
            fn ($h) => str_contains($h->descripcion, '.env versionado')
        );

        $iniciar = @proc_open(['git', '-C', $base, 'init', '-q'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($iniciar)) {
            $resultados['detecta .env versionado con claves proveedor'] = false;
            return $resultados;
        }
        fclose($pipes[0]); stream_get_contents($pipes[1]); fclose($pipes[1]); stream_get_contents($pipes[2]); fclose($pipes[2]);
        $estado = proc_close($iniciar);
        $agregar = @proc_open(['git', '-C', $base, 'add', '-f', '--', '.env'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($agregar)) {
            $resultados['detecta .env versionado con claves proveedor'] = false;
            return $resultados;
        }
        fclose($pipes[0]); stream_get_contents($pipes[1]); fclose($pipes[1]); stream_get_contents($pipes[2]); fclose($pipes[2]);
        $estado += proc_close($agregar);
        $proyectoAutorizado = new Proyecto($base, TipoFramework::LARAVEL, null);
        $proyectoAutorizado->permitirEnv();
        $hallazgosVersionados = $regla->analizar($proyectoAutorizado);
        $resultados['detecta .env versionado con claves proveedor'] = $estado === 0 && (bool) array_filter(
            $hallazgosVersionados,
            fn ($h) => str_contains($h->descripcion, '.env versionado')
        );
    } finally {
        foreach (glob($base . '/.git/*') ?: [] as $ruta) {
            if (is_file($ruta)) @unlink($ruta);
            elseif (is_dir($ruta)) {
                $iterador = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($ruta, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
                foreach ($iterador as $elemento) $elemento->isDir() ? @rmdir($elemento->getPathname()) : @unlink($elemento->getPathname());
                @rmdir($ruta);
            }
        }
        @rmdir($base . '/.git');
        @unlink($base . '/.env');
        @unlink($base . '/.gitignore');
        @rmdir($base);
    }
    return $resultados;
}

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

        $hallazgoRutaAbsoluta = new Hallazgo(
            'PRUEBA_RUTA', 'Ruta absoluta', Severidad::BAJA, $directorio . '/secreto.php', 1,
            'Prueba de privacidad', 'No exportar rutas absolutas.'
        );
        $resultados['hallazgo no exporta rutas absolutas'] =
            $hallazgoRutaAbsoluta->aArray()['fichero'] === '[ruta omitida]';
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
        $resultados['baseline con permisos 0600'] = (fileperms($ruta) & 0777) === 0600;
        $resultados['baseline no almacena ruta absoluta'] = !str_contains((string) file_get_contents($ruta), $directorio);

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

        $app = new ScanerPhp\Aplicacion(static fn (): ?bool => null);
        $resultados['error si no puede escribir informe'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp',
            '--formato=json', '--sin-red', '--sin-baseline', '--salida=/dev/null/scaner.json',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar opciones baseline incompatibles'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp',
            '--generar-baseline', '--sin-baseline',
        ]) === ScanerPhp\Aplicacion::SALIDA_ERROR;

        $resultados['rechazar opciones de red incompatibles'] = $app->ejecutar([
            'scaner', 'analizar', __DIR__ . '/fixtures/cakephp', '--con-red', '--sin-red',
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

        $inaccesible = $raiz . '/zz_inaccesible';
        mkdir($inaccesible, 0700);
        file_put_contents($inaccesible . '/oculto.php', '<?php');
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
            chmod($inaccesible, 0000);
            try {
                if (!is_readable($inaccesible)) {
                    $exploradorAcceso = new ExploradorArchivos($raiz, true);
                    try {
                        iterator_to_array($exploradorAcceso->ficheros(), false);
                        $avisosAcceso = implode(' ', $exploradorAcceso->avisos());
                        $resultados['directorio inaccesible produce análisis parcial advertido'] =
                            str_contains($avisosAcceso, 'directorios inaccesibles');
                    } catch (UnexpectedValueException) {
                        $resultados['directorio inaccesible produce análisis parcial advertido'] = false;
                    }
                } else {
                    $resultados['directorio inaccesible produce análisis parcial advertido'] = true;
                }
            } finally {
                chmod($inaccesible, 0700);
            }
        } else {
            // El usuario root puede atravesar directorios con modo 000: el caso no es comprobable aquí.
            $resultados['directorio inaccesible produce análisis parcial advertido'] = true;
        }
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
        $hallazgos = $regla->analizar($proyecto);
        $hayHallazgoTruncado = (bool) array_filter(
            $hallazgos,
            fn ($hallazgo) => $hallazgo->regla === 'EXPOSICION_PUBLICA' && str_contains($hallazgo->descripcion, 'truncado')
        );
        return $hayHallazgoTruncado && $regla->avisos !== [];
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

function comprobarSeguimientoPersistente(): array
{
    $resultados = [];
    $base = sys_get_temp_dir() . '/scaner-seguimiento-' . bin2hex(random_bytes(6));
    $directorio = $base . '/privado';
    if (!mkdir($directorio, 0700, true)) return ['crear directorio seguimiento' => false];

    try {
        $fichero = $directorio . '/seguimiento.json';
        $proyectoId = hash('sha256', 'proyecto-prueba');
        $hallazgo = new Hallazgo(
            'SECRETO_EN_CODIGO',
            'Secreto en código',
            Severidad::ALTA,
            'src/Config.php',
            10,
            'Se ha detectado una credencial codificada.',
            'Retira la credencial y rótala.',
            '$clavePrueba = "NO_DEBE_APARECER_7f3a";'
        );
        $id = ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgo);
        $seguimiento = new ScanerPhp\Nucleo\Seguimiento($fichero, $proyectoId);
        $registros = $seguimiento->sincronizar([$hallazgo], 'alcance-a', true);
        $resultados['nuevo hallazgo abierto'] = ($registros[$id]['estado'] ?? null) === 'abierto';
        $resultados['estado persistido con permisos 0600'] = (fileperms($fichero) & 0777) === 0600;
        $resultados['bloqueo persistido con permisos 0600'] = (fileperms($fichero . '.lock') & 0777) === 0600;
        $resultados['directorio privado 0700'] = (fileperms($directorio) & 0777) === 0700;
        $resultados['fragmento excluido del registro'] = ($registros[$id]['hallazgo']['fragmento'] ?? null) === ''
            && !str_contains(file_get_contents($fichero), 'NO_DEBE_APARECER_7f3a');

        $seguimiento->cambiarEstado($id, 'en_curso', 'Revisión en marcha', 'equipo');
        $recargado = new ScanerPhp\Nucleo\Seguimiento($fichero, $proyectoId);
        $resultados['estado y responsable persistentes'] = ($recargado->registros()[$id]['estado'] ?? null) === 'en_curso'
            && ($recargado->registros()[$id]['responsable'] ?? null) === 'equipo';

        $recargado->sincronizar([], 'alcance-a', false);
        $resultados['auditoría parcial no resuelve'] = ($recargado->registros()[$id]['estado'] ?? null) === 'en_curso';
        $recargado->sincronizar([], 'alcance-a', true);
        $resultados['auditoría completa del mismo alcance resuelve'] = ($recargado->registros()[$id]['estado'] ?? null) === 'corregido';
        $recargado->sincronizar([$hallazgo], 'alcance-a', true);
        $resultados['hallazgo detectado de nuevo reabre'] = ($recargado->registros()[$id]['estado'] ?? null) === 'reabierto';

        $recargado->cambiarEstado($id, 'aceptado', 'Riesgo aceptado');
        $recargado->sincronizar([$hallazgo], 'alcance-a', true);
        $resultados['riesgo aceptado no se reabre automáticamente'] = ($recargado->registros()[$id]['estado'] ?? null) === 'aceptado';
        $resultados['historial conservado'] = count($recargado->registros()[$id]['historial'] ?? []) >= 6;

        $hallazgoTest = new Hallazgo(
            'PRUEBA_TESTS', 'Hallazgo dentro de tests', Severidad::BAJA, 'tests/fixtures/Prueba.php', 5,
            'Hallazgo de prueba.', 'Revisar el fixture.'
        );
        $idHallazgoTest = ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoTest);
        $seguimientoAlcance = new ScanerPhp\Nucleo\Seguimiento($directorio . '/seguimiento-alcance.json', $proyectoId);
        $seguimientoAlcance->sincronizar([], 'alcance-completo', true, false);
        $seguimientoAlcance->sincronizar([$hallazgoTest], 'alcance-tests', false, true);
        $registrosSinTests = $seguimientoAlcance->sincronizar([], 'alcance-completo', true, false);
        $resultados['no resuelve hallazgos de tests si la auditoría los excluye'] =
            ($registrosSinTests[$idHallazgoTest]['estado'] ?? null) === 'abierto';

        $ahoraHistorial = date(DATE_ATOM);
        $datosHistorialLargo = [
            'schema' => 1,
            'proyecto_id' => $proyectoId,
            'alcance' => 'alcance-limite',
            'alcance_completo' => 'alcance-limite',
            'ultima_auditoria' => $ahoraHistorial,
            'auditoria_completa' => true,
            'hallazgos' => [
                $id => [
                    'id' => $id,
                    'estado' => 'en_curso',
                    'creado' => $ahoraHistorial,
                    'actualizado' => $ahoraHistorial,
                    'responsable' => null,
                    'hallazgo' => $hallazgo->aArray(),
                    'historial' => array_fill(0, 1000, [
                        'fecha' => $ahoraHistorial,
                        'estado' => 'en_curso',
                        'evento' => 'evento anterior',
                    ]),
                ],
            ],
        ];
        $ficheroHistorialLargo = $directorio . '/seguimiento-historial-largo.json';
        file_put_contents($ficheroHistorialLargo, json_encode($datosHistorialLargo));
        $seguimientoHistorialLargo = new ScanerPhp\Nucleo\Seguimiento($ficheroHistorialLargo, $proyectoId);
        $registrosHistorialLargo = $seguimientoHistorialLargo->sincronizar([], 'alcance-limite', true);
        $resultados['limita historial también al marcar corregido automáticamente'] =
            count($registrosHistorialLargo[$id]['historial'] ?? []) === 1000
            && ($registrosHistorialLargo[$id]['historial'][999]['estado'] ?? null) === 'corregido';

        $hallazgoMovido = new Hallazgo(
            'SECRETO_EN_CODIGO', 'Secreto en código', Severidad::ALTA, 'src/Config.php', 99,
            'Se ha detectado una credencial codificada.', 'Retira la credencial y rótala.',
            'otro fragmento'
        );
        $resultados['ID estable ante cambio de línea y fragmento'] =
            ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgo) === ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoMovido);

        $hallazgoAstA = new Hallazgo(
            'XSS_SALIDA', 'Salida sin escapar (XSS)', Severidad::ALTA, 'src/Controller.php', 10,
            'Se imprime un dato de usuario.', 'Escapa la salida.', '', ScanerPhp\Nucleo\Certeza::PROBABLE,
            ScanerPhp\Nucleo\TipoHallazgo::VULNERABILIDAD, '', '', 'Expr\Print_|$_GET[\'nombre\']'
        );
        $hallazgoAstB = new Hallazgo(
            'XSS_SALIDA', 'Salida sin escapar (XSS)', Severidad::ALTA, 'src/Controller.php', 80,
            'Se imprime un dato procedente de la petición.', 'Utiliza escape HTML.', '', ScanerPhp\Nucleo\Certeza::PROBABLE,
            ScanerPhp\Nucleo\TipoHallazgo::VULNERABILIDAD, '', '', 'Expr\Print_|$_GET[\'nombre\']'
        );
        $hallazgoAstDistinto = new Hallazgo(
            'XSS_SALIDA', 'Salida sin escapar (XSS)', Severidad::ALTA, 'src/Controller.php', 81,
            'Se imprime otro dato.', 'Utiliza escape HTML.', '', ScanerPhp\Nucleo\Certeza::PROBABLE,
            ScanerPhp\Nucleo\TipoHallazgo::VULNERABILIDAD, '', '', 'Expr\Print_|$_GET[\'direccion\']'
        );
        $resultados['identidad AST estable ante cambios de línea y redacción'] =
            ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoAstA) === ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoAstB);
        $resultados['identidad AST distingue dos expresiones del mismo fichero'] =
            ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoAstA) !== ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoAstDistinto);

        $idLegado = substr(hash('sha256', implode('|', [
            'XSS_SALIDA', 'src/Controller.php', 'Salida sin escapar (XSS)',
            'Se imprime un dato de usuario.', 'vulnerabilidad',
        ])), 0, 24);
        $ficheroLegado = $directorio . '/seguimiento-legado.json';
        file_put_contents($ficheroLegado, json_encode([
            'schema' => 1,
            'proyecto_id' => $proyectoId,
            'alcance' => 'alcance-a',
            'alcance_completo' => null,
            'ultima_auditoria' => null,
            'auditoria_completa' => false,
            'hallazgos' => [
                $idLegado => [
                    'id' => $idLegado,
                    'estado' => 'en_curso',
                    'creado' => date(DATE_ATOM),
                    'actualizado' => date(DATE_ATOM),
                    'responsable' => 'equipo',
                    'hallazgo' => ['regla' => 'XSS_SALIDA', 'fichero' => 'src/Controller.php'],
                    'historial' => [['fecha' => date(DATE_ATOM), 'estado' => 'en_curso', 'evento' => 'anterior']],
                ],
            ],
        ]));
        $datosLegados = json_decode((string) file_get_contents($ficheroLegado), true);
        $seguimientoLegado = new ScanerPhp\Nucleo\Seguimiento($ficheroLegado, $proyectoId);
        $idNuevo = ScanerPhp\Nucleo\Seguimiento::idHallazgo($hallazgoAstA);
        $registrosLegados = $seguimientoLegado->sincronizar([$hallazgoAstA], 'alcance-a', false);
        $resultados['migra ID anterior sin perder estado ni historial'] =
            isset($registrosLegados[$idNuevo])
            && !isset($registrosLegados[$idLegado])
            && ($registrosLegados[$idNuevo]['estado'] ?? null) === 'en_curso'
            && count($registrosLegados[$idNuevo]['historial'] ?? []) === 1;

        $datosLegados['hallazgos'][$idLegado]['estado'] = 'corregido';
        $datosLegados['hallazgos'][$idLegado]['historial'] = [
            ['fecha' => date(DATE_ATOM), 'estado' => 'corregido', 'evento' => 'marcado como corregido'],
        ];
        $ficheroLegadoCorregido = $directorio . '/seguimiento-legado-corregido.json';
        file_put_contents($ficheroLegadoCorregido, json_encode($datosLegados));
        $seguimientoLegadoCorregido = new ScanerPhp\Nucleo\Seguimiento($ficheroLegadoCorregido, $proyectoId);
        $registrosMigradosCorregidos = $seguimientoLegadoCorregido->sincronizar([$hallazgoAstA], 'alcance-a', false);
        $resultados['reabre hallazgo corregido al migrar ID y detectarlo de nuevo'] =
            ($registrosMigradosCorregidos[$idNuevo]['estado'] ?? null) === 'reabierto'
            && count($registrosMigradosCorregidos[$idNuevo]['historial'] ?? []) === 2
            && ($registrosMigradosCorregidos[$idNuevo]['historial'][1]['estado'] ?? null) === 'reabierto';



        $nombreCampo = 'pass' . 'word';
        $valorPrueba = 'secreto' . '123';
        $sanitizado = ScanerPhp\Nucleo\SanitizadorSalida::texto($nombreCampo . '=' . $valorPrueba . ' ' . chr(27) . '[31mALERTA');
        $resultados['sanitiza secretos y controles de terminal'] =
            !str_contains($sanitizado, 'secreto123') && !str_contains($sanitizado, chr(27));

        $sanitizadoComplejo = ScanerPhp\Nucleo\SanitizadorSalida::texto(
            'pass' . 'word="frase ' . 'secreta larga" token=abc1234567890123456789 https://usuario:clave@example.test '
            . "-----BEGIN PRIVATE KEY-----\nCLAVE_PRIVADA_PRUEBA\n-----END PRIVATE KEY-----"
        );
        $resultados['redacta credenciales entrecomilladas, URL y claves privadas'] =
            !str_contains($sanitizadoComplejo, 'frase secreta larga')
            && !str_contains($sanitizadoComplejo, 'abc1234567890123456789')
            && !str_contains($sanitizadoComplejo, 'usuario:clave')
            && !str_contains($sanitizadoComplejo, 'CLAVE_PRIVADA_PRUEBA');

        $proyectoInforme = new Proyecto($base . '/proyecto-privado', TipoFramework::DESCONOCIDO, null);
        $resultado = new ScanerPhp\Informe\Resultado($proyectoInforme, [$hallazgo], 1, 0, 0, [], 0.1, $recargado->registros(), true);
        $json = (new ScanerPhp\Informe\InformeJson())->generar($resultado);
        $consola = (new ScanerPhp\Informe\InformeConsola(false))->generar($resultado);
        $resultados['JSON no expone ruta absoluta ni fragmento'] =
            !str_contains($json, $base) && !str_contains($json, 'proyecto-privado') && !str_contains($json, 'NO_DEBE_APARECER_7f3a');
        $datosJson = json_decode($json, true);
        $resultados['JSON incluye impacto, validación y solución'] =
            !empty($datosJson['hallazgos'][0]['impacto'])
            && !empty($datosJson['hallazgos'][0]['validacion'])
            && !empty($datosJson['hallazgos'][0]['solucion']);
        $resultados['consola no expone ruta absoluta ni fragmento'] =
            !str_contains($consola, $base) && !str_contains($consola, 'proyecto-privado') && !str_contains($consola, 'NO_DEBE_APARECER_7f3a');

        $informe = $base . '/informe.json';
        ScanerPhp\Informe\EscritorSeguro::escribir($informe, $json);
        $resultados['informe generado con permisos 0600'] = (fileperms($informe) & 0777) === 0600;
        @unlink($informe);

        $externo = $base . '/fuera.json';
        file_put_contents($externo, '{"no_tocar":true}');
        $rutaEnlazada = $base . '/seguimiento-enlazado.json';
        if (@symlink($externo, $rutaEnlazada)) {
            try {
                new ScanerPhp\Nucleo\Seguimiento($rutaEnlazada, $proyectoId);
                $resultados['rechaza registro de seguimiento enlazado'] = false;
            } catch (RuntimeException) {
                $resultados['rechaza registro de seguimiento enlazado'] = true;
            }
        } else {
            $resultados['rechaza registro de seguimiento enlazado'] = false;
        }

        $rutaBloqueo = $base . '/registro-bloqueado.json';
        if (@symlink($externo, $rutaBloqueo . '.lock')) {
            try {
                (new ScanerPhp\Nucleo\Seguimiento($rutaBloqueo, $proyectoId))->sincronizar([$hallazgo], 'alcance', false);
                $resultados['rechaza bloqueo enlazado'] = false;
            } catch (RuntimeException) {
                $resultados['rechaza bloqueo enlazado'] = file_get_contents($externo) === '{"no_tocar":true}';
            }
        } else {
            $resultados['rechaza bloqueo enlazado'] = false;
        }
    } finally {
        foreach (glob($directorio . '/*') ?: [] as $ruta) if (is_file($ruta)) @unlink($ruta);
        @rmdir($directorio);
        @unlink($base . '/seguimiento-enlazado.json');
        @unlink($base . '/registro-bloqueado.json.lock');
        @unlink($base . '/fuera.json');
        @rmdir($base);
    }
    return $resultados;
}

function comprobarAislamientoProyecto(): array
{
    $resultados = [];
    $base = sys_get_temp_dir() . '/scaner-aislamiento-' . bin2hex(random_bytes(6));
    $raiz = $base . '/proyecto';
    $externo = $base . '/externo';
    if (!mkdir($raiz, 0700, true) || !mkdir($externo, 0700, true)) return ['crear temporales aislamiento' => false];

    try {
        file_put_contents($raiz . '/normal.php', '<?php return "dentro";');
        file_put_contents($externo . '/secreto.php', '<?php return "FUERA_DEL_PROYECTO";');
        $enlaceFichero = @symlink($externo . '/secreto.php', $raiz . '/enlace.php');
        $enlaceDirectorio = @symlink($externo, $raiz . '/config');
        $proyecto = new Proyecto($raiz, TipoFramework::DESCONOCIDO, null);

        $resultados['lee ficheros regulares internos'] = $proyecto->leer('normal.php') === '<?php return "dentro";';
        $resultados['rechaza traversal'] = $proyecto->leer('../externo/secreto.php') === null;
        $resultados['rechaza enlace a fichero externo'] = $enlaceFichero === true && $proyecto->leer('enlace.php') === null;
        $resultados['rechaza directorio enlazado'] = $enlaceDirectorio === true && $proyecto->leer('config/secreto.php') === null;
        $resultados['ruta absoluta no resuelve enlace externo'] =
            !str_starts_with($proyecto->rutaAbsoluta('config'), $externo);
        $resultados['no devuelve contenido externo'] =
            !str_contains((string) $proyecto->leer('config/secreto.php'), 'FUERA_DEL_PROYECTO');
        $resultados['informa omisiones por enlaces'] = $proyecto->avisos() !== [];
        $resultados['ruta traversal se bloquea'] = str_contains($proyecto->rutaAbsoluta('../externo/secreto.php'), '.scaner-ruta-omitida');
    } finally {
        @unlink($raiz . '/enlace.php');
        @unlink($raiz . '/config');
        @unlink($raiz . '/normal.php');
        @unlink($externo . '/secreto.php');
        @rmdir($raiz);
        @rmdir($externo);
        @rmdir($base);
    }
    return $resultados;
}

function comprobarEnlacesDirectorioPublico(): bool
{
    $base = sys_get_temp_dir() . '/scaner-public-links-' . bin2hex(random_bytes(6));
    $raiz = $base . '/proyecto';
    $externo = $base . '/externo';
    if (!mkdir($raiz . '/public', 0700, true) || !mkdir($externo, 0700, true)) return false;
    try {
        file_put_contents($externo . '/credenciales.env', 'NO_LEER');
        if (!@symlink($externo, $raiz . '/public/recursos')) return false;
        $proyecto = new Proyecto($raiz, TipoFramework::LARAVEL, null);
        $regla = new ScanerPhp\Reglas\Proyecto\ExposicionPublica();
        $hallazgos = $regla->analizar($proyecto);
        $hayAvisoSymlink = (bool) array_filter(
            $hallazgos,
            fn ($hallazgo) => str_contains($hallazgo->descripcion, 'enlaces simbólicos')
        );
        return $hayAvisoSymlink && $regla->avisos !== [];
    } finally {
        @unlink($raiz . '/public/recursos');
        @unlink($externo . '/credenciales.env');
        @rmdir($raiz . '/public');
        @rmdir($raiz);
        @rmdir($externo);
        @rmdir($base);
    }
}
