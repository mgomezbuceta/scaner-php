<?php
declare(strict_types=1);

use ScanerPhp\Aplicacion;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\Repositorio;
use ScanerPhp\Reglas\Proyecto\Dependencias;

/** @return array<string,string> contenido, permisos y fecha de cada elemento */
function huellaDeArbol(string $ruta): array
{
    clearstatcache();
    $huella = ['.' => (string) filemtime($ruta) . fileperms($ruta)];
    $elementos = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($ruta, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );
    foreach ($elementos as $elemento) {
        $huella[$elemento->getPathname()] = $elemento->getMTime() . '|' . $elemento->getPerms() . '|'
            . ($elemento->isFile() ? hash_file('sha256', $elemento->getPathname()) : '');
    }
    ksort($huella);
    return $huella;
}

/** @return array<string,bool> premisas del proyecto: no modificar, no exponer, pedir permiso */
function comprobarPremisas(): array
{
    $r = [];
    $base = sys_get_temp_dir() . '/scaner-premisas-' . bin2hex(random_bytes(6));
    $laravel = $base . '/tienda';
    mkdir($laravel . '/app/Http/Controllers', 0700, true);
    touch($laravel . '/artisan');
    file_put_contents($laravel . '/.env', "APP_ENV=production\nAPP_DEBUG=true\nDB_PASSWORD=ValorPrivado123\n");
    file_put_contents($laravel . '/.gitignore', ".env\n");
    file_put_contents($laravel . '/composer.json', '{"require":{"php":"^8.3","acme/web":"^1.0","acme/viejo":"1.*"}}');
    file_put_contents($laravel . '/app/Http/Controllers/PagoController.php', <<<'PHP'
    <?php
    namespace App\Http\Controllers;
    class PagoController {
        public function ver(\Illuminate\Http\Request $request) {
            $api_key = 'ClavePrivada987654';
            return DB::select("select tabla_reservada from x where a=" . $request->id);
        }
    }
    PHP);
    $cake = $base . '/cake';
    mkdir($cake . '/config', 0700, true);
    mkdir($cake . '/src/Controller', 0700, true);
    file_put_contents($cake . '/config/app.php', '<?php return [];');
    file_put_contents($cake . '/config/.env', "export SECURITY_SALT=\"__SALT__\"\n");

    $preguntas = [];
    $ejecutar = static function (?bool $respuesta, string $proyecto, string ...$opciones) use (&$preguntas): int {
        $preguntas = [];
        $app = new Aplicacion(static function (string $pregunta) use (&$preguntas, $respuesta): ?bool {
            $preguntas[] = $pregunta;
            return str_contains($pregunta, 'Packagist') ? false : $respuesta;
        });
        return $app->ejecutar(['scaner', 'analizar', $proyecto, '--sin-baseline', ...$opciones]);
    };
    $leer = static fn (string $f): array => json_decode((string) file_get_contents($f), true);
    $debug = static fn (array $j): bool => array_filter($j['hallazgos'], static fn (array $h): bool => $h['fichero'] === '.env' && $h['regla'] === 'CONFIG_LARAVEL') !== [];

    try {
        // Permiso para leer .env
        $antes = huellaDeArbol($laravel);
        foreach (['sin terminal' => null, 'permiso denegado' => false] as $motivo => $respuesta) {
            $codigo = $ejecutar($respuesta, $laravel, "--salida={$base}/a.json");
            $r["{$motivo}: el análisis se detiene sin generar informe"] = $codigo === Aplicacion::SALIDA_ERROR && !file_exists("{$base}/a.json");
        }
        $r['pregunta por .env en Laravel y no sigue preguntando'] = count($preguntas) === 1 && str_contains($preguntas[0], '.env');
        $estado = ScanerPhp\Nucleo\Seguimiento::rutaPorDefecto((string) realpath($laravel));
        $r['sin permiso no se crea seguimiento'] = !file_exists($estado);
        $ejecutar(true, $laravel, "--salida={$base}/b.json");
        $r['con permiso revisa .env'] = $debug($leer("{$base}/b.json"));
        $ejecutar(null, $laravel, '--leer-env', "--salida={$base}/c.json");
        $r['--leer-env autoriza sin preguntar'] = $debug($leer("{$base}/c.json")) && !str_contains(implode($preguntas), '.env');
        $r['CakePHP se detiene sin permiso para config/.env'] = $ejecutar(false, $cake, "--salida={$base}/d.json") === Aplicacion::SALIDA_ERROR
            && str_contains(implode($preguntas), 'config/.env') && !file_exists("{$base}/d.json");
        $ejecutar(true, $cake, "--salida={$base}/e.json");
        $r['CakePHP con permiso revisa config/.env'] = str_contains((string) file_get_contents("{$base}/e.json"), '__SALT__');
        $detiene = static function (string $nombre) use (&$r, $ejecutar, $cake, $base, &$preguntas): void {
            $codigo = $ejecutar(true, $cake, '--leer-env', "--salida={$base}/x.json");
            $r["{$nombre}: se detiene aunque haya permiso"] = $codigo === Aplicacion::SALIDA_ERROR && !file_exists("{$base}/x.json") && $preguntas === [];
        };
        rename($cake . '/config/.env', $base . '/env-real');
        symlink($base . '/env-real', $cake . '/config/.env');
        $detiene('.env enlazado');
        unlink($cake . '/config/.env');
        symlink($base . '/no-existe', $cake . '/config/.env');
        $detiene('.env con enlace roto');
        unlink($cake . '/config/.env');
        mkdir($cake . '/config/.env');
        $detiene('.env que no es un fichero');
        rmdir($cake . '/config/.env');
        file_put_contents($cake . '/config/.env', str_repeat('#', 10485761));
        $detiene('.env demasiado grande');
        file_put_contents($cake . '/config/.env', 'A=1');
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) { // root puede leerlo todo
            chmod($cake . '/config/.env', 0000);
            $detiene('.env sin permiso de lectura');
            chmod($cake . '/config/.env', 0600);
            chmod($cake . '/config', 0600);
            $detiene('directorio de .env inaccesible');
            chmod($cake . '/config', 0700);
        }
        unlink($cake . '/config/.env');
        $ejecutar(null, $cake, "--salida={$base}/f.json");
        $r['sin .env no hace falta permiso'] = is_file("{$base}/f.json");

        file_put_contents($cake . '/config/app_local.php', "<?php return ['debug' => true, 'Datasources' => ['default' => ['password' => 'ClaveLocal45678']]];");
        $r['CakePHP se detiene sin permiso para app_local.php'] = $ejecutar(false, $cake, "--salida={$base}/g.json") === Aplicacion::SALIDA_ERROR
            && str_contains(implode($preguntas), 'config/app_local.php') && !file_exists("{$base}/g.json");
        $ejecutar(true, $cake, "--salida={$base}/h.json");
        $local = (string) file_get_contents("{$base}/h.json");
        $r['CakePHP con permiso revisa app_local.php'] = array_filter($leer("{$base}/h.json")['hallazgos'], static fn (array $h): bool =>
            $h['fichero'] === 'config/app_local.php' && $h['regla'] === 'CONFIG_CAKEPHP') !== [];
        $r['los valores de app_local.php no llegan al informe'] = !str_contains($local, 'ClaveLocal45678');
        rename($cake . '/config/app_local.php', $base . '/local-real.php');
        symlink($base . '/local-real.php', $cake . '/config/app_local.php');
        $detiene('app_local.php enlazado');
        unlink($cake . '/config/app_local.php');
        file_put_contents($cake . '/config/app_local.php', "<?php return ['debug' => true];");
        file_put_contents($cake . '/config/.env', 'A=1');
        $ejecutar(true, $cake, "--salida={$base}/k.json");
        $r['con .env no se pide permiso para app_local.php'] = str_contains(implode($preguntas), 'config/.env') && !str_contains(implode($preguntas), 'app_local');
        $r['con .env autorizado también se revisa app_local.php'] = str_contains((string) file_get_contents("{$base}/k.json"), 'config/app_local.php');
        $r['con .env denegado se detiene igualmente'] = $ejecutar(false, $cake, "--salida={$base}/l.json") === Aplicacion::SALIDA_ERROR && !file_exists("{$base}/l.json");
        unlink($cake . '/config/.env');
        unlink($cake . '/config/app_local.php');
        file_put_contents($cake . '/config/app_local.example.php', '<?php return [];');
        $r['app_local.example.php no necesita permiso'] = $ejecutar(null, $cake, "--salida={$base}/i.json") !== Aplicacion::SALIDA_ERROR;
        mkdir($laravel . '/config');
        file_put_contents($laravel . '/config/app_local.php', '<?php return [];');
        $ejecutar(true, $laravel, "--salida={$base}/j.json");
        $r['en Laravel app_local.php es un fichero más'] = !str_contains(implode($preguntas), 'app_local') && is_file("{$base}/j.json");
        unlink($laravel . '/config/app_local.php');
        rmdir($laravel . '/config');
        $antes = huellaDeArbol($laravel);

        // Informe HTML
        $ejecutar(true, $laravel, "--salida={$base}/informe.html");
        $html = (string) file_get_contents("{$base}/informe.html");
        $r['el informe HTML tiene resumen, plan y guía'] = str_contains($html, 'Resumen para decidir')
            && str_contains($html, 'Orden de corrección') && str_contains($html, 'Guía de corrección')
            && str_contains($html, 'app/Http/Controllers/PagoController.php:6') && str_contains($html, 'CWE-89');
        $r['el informe HTML no carga recursos ni scripts'] = !preg_match('/<script|<link|<img|@import|url\(/i', $html);
        $expuesto = false;
        foreach (['b.json', 'c.json', 'informe.html'] as $f) {
            foreach (['ValorPrivado123', 'ClavePrivada987654', 'tabla_reservada', $base] as $dato) {
                $expuesto = $expuesto || str_contains((string) file_get_contents("{$base}/{$f}"), $dato);
            }
        }
        $r['los informes no contienen código, secretos ni rutas absolutas'] = !$expuesto;
        $r['cada regla tiene guía de corrección'] = array_filter(
            [...ScanerPhp\Reglas\Registro::reglasCodigo(), ...ScanerPhp\Reglas\Registro::reglasProyecto(false)],
            static fn ($regla): bool => ScanerPhp\Informe\GuiaCorreccion::para($regla->id(), ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO)['seguro'] === ''
        ) === [];

        // No escribir en el proyecto
        $r['rechaza guardar el informe en el proyecto'] = $ejecutar(true, $laravel, "--salida={$laravel}/informe.html") === Aplicacion::SALIDA_ERROR;
        $r['rechaza la ruta con directorios que no existen'] = $ejecutar(true, $laravel, "--salida={$laravel}/app/../nuevo/informe.html") === Aplicacion::SALIDA_ERROR;
        $r['rechaza guardar la baseline en el proyecto'] = (new Aplicacion(static fn (): ?bool => null))
            ->ejecutar(['scaner', 'analizar', $laravel, '--leer-env', '--generar-baseline', "--baseline={$laravel}/b.json"]) === Aplicacion::SALIDA_ERROR;
        $r['el proyecto queda exactamente igual'] = huellaDeArbol($laravel) === $antes;

        $r += comprobarDependencias($base);
        $r += comprobarRepositorioRemoto($base, $laravel);
    } finally {
        eliminarProyectoRevision($base);
    }
    return $r;
}

/** @return array<string,bool> */
function comprobarDependencias(string $base): array
{
    $r = [];
    $proyecto = $base . '/deps';
    mkdir($proyecto);
    $aviso = static fn (string $afectadas, string $titulo = 'Fallo'): array => ['title' => $titulo, 'affectedVersions' => $afectadas, 'severity' => 'high', 'cve' => 'CVE-0000-0001', 'link' => 'https://example.test'];
    $enviados = [];
    $regla = new Dependencias(true, static function (array $nombres) use (&$enviados, $aviso): array {
        $enviados = array_merge($enviados, $nombres);
        return [
            'acme/web' => [$aviso('>=1.0.0,<1.2.0'), $aviso('>=1.2.0,<1.4.1|<0.5')],
            'acme/viejo' => [$aviso('<2.0.0')],
            'acme/sano' => [$aviso('<1.0.0')],
            'acme/tope' => [$aviso('<=2.0.57|>=3.0.0,<=3.0.59'), $aviso('>=3.0.0,<=3.0.58')],
        ];
    });
    $packagist = ['notification-url' => 'https://packagist.org/downloads/'];
    file_put_contents($proyecto . '/composer.lock', json_encode(['packages' => [
        ['name' => 'acme/web', 'version' => 'v1.1.0'] + $packagist,
        ['name' => 'acme/sano', 'version' => '1.0.0', 'abandoned' => 'acme/nuevo'] + $packagist,
        ['name' => 'acme/tope', 'version' => '3.0.59'] + $packagist,
        ['name' => 'empresa/interno', 'version' => '1.0.0'],
    ], 'packages-dev' => []]));
    $descripciones = array_map(static fn ($h): string => $h->fichero . ' ' . $h->descripcion . ' ' . $h->recomendacion, $regla->analizar(Proyecto::detectar($proyecto)));
    $texto = implode("\n", $descripciones);
    $r['composer.lock: detecta la versión comprometida'] = str_contains($texto, 'acme/web 1.1.0');
    $r['composer.lock: propone la primera versión sin avisos'] = str_contains($texto, 'al menos a 1.4.1');
    $r['composer.lock: interpreta un límite incluido (<=)'] = str_contains($texto, 'Actualiza acme/tope a una versión posterior a 3.0.59');
    $r['composer.lock: no avisa de una versión corregida'] = !str_contains($texto, 'acme/sano 1.0.0:');
    $r['composer.lock: avisa de paquetes abandonados'] = str_contains($texto, 'acme/nuevo');
    $r['no envía nombres de paquetes privados'] = !in_array('empresa/interno', $enviados, true)
        && str_contains(implode($regla->avisos), 'no proceden de Packagist');

    unlink($proyecto . '/composer.lock');
    file_put_contents($proyecto . '/composer.json', '{"require":{"php":"^8.3","ext-pdo":"*","acme/web":"^1.0","acme/viejo":"1.*","acme/sano":"^1.0"}}');
    $enviados = [];
    $texto = implode("\n", array_map(static fn ($h): string => $h->severidad->name . ' ' . $h->descripcion, $regla->analizar(Proyecto::detectar($proyecto))));
    $r['composer.json: todas las versiones permitidas están afectadas'] = str_contains($texto, 'ALTA Todas las versiones de acme/viejo');
    $r['composer.json: la restricción admite versiones afectadas'] = str_contains($texto, 'BAJA La restricción de acme/web');
    $r['composer.json: no avisa si la restricción es segura'] = !str_contains($texto, 'acme/sano');
    $r['composer.json: php y las extensiones no son paquetes'] = $enviados === array_values(array_filter($enviados, static fn (string $n): bool => str_contains($n, '/')));
    return $r;
}

/** @return array<string,bool> */
function comprobarRepositorioRemoto(string $base, string $origen): array
{
    $r = [];
    foreach ([
        'https://github.com/acme/web.git' => true, 'git@github.com:acme/web.git' => true, 'ssh://git@host:2222/acme/web' => true,
        'http://github.com/acme/web' => false, 'file:///etc' => false, 'ext::sh -c id' => false, 'https://usuario:clave@host/x' => false,
        'ssh://-oProxyCommand=id/x' => false, '-oProxyCommand=id@host:x' => false, 'git@host:-x' => false,
    ] as $url => $valida) {
        try {
            Repositorio::validar($url);
            $resultado = true;
        } catch (InvalidArgumentException $e) {
            $resultado = false;
            if (str_contains($e->getMessage(), 'clave@')) $r['el error no repite credenciales'] = false;
        }
        $r["URL {$url}"] = $resultado === $valida;
    }
    $r['HTTPS y SSH comparten seguimiento'] = Repositorio::identidad('git@GitHub.com:acme/web.git') === Repositorio::identidad('https://github.com/acme/web/');

    $git = static function (string ...$args) use ($origen): bool {
        $p = @proc_open(['git', '-C', $origen, '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...$args], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $t);
        return is_resource($p) && proc_close($p) === 0;
    };
    if (PHP_OS_FAMILY !== 'Windows' && $git('init', '-q') && $git('add', '.') && $git('commit', '-qm', 'x')) {
        $copia = Repositorio::clonar('file://' . $origen, null, false, 'file');
        $r['descarga el repositorio en un directorio privado'] = is_file($copia . '/artisan') && (fileperms($copia) & 0777) === 0700;
        $r['la copia no incluye el .env ignorado'] = !is_file($copia . '/.env');
        Repositorio::eliminar($copia);
        $r['borra la copia al terminar'] = !file_exists($copia);
        try {
            Repositorio::clonar('file://' . $origen);
            $r['la descarga normal rechaza file://'] = false;
        } catch (InvalidArgumentException) {
            $r['la descarga normal rechaza file://'] = true;
        }
    }
    return $r;
}
