<?php
declare(strict_types=1);

/**
 * Pruebas de regresión sobre los proyectos vulnerables de tests/fixtures.
 * Convención en los fixtures PHP: una línea con comentario "// seguro" no debe generar hallazgos;
 * cualquier otra línea con comentario "// ..." debe generar al menos uno.
 */

require __DIR__ . '/../vendor/autoload.php';

$fallos = 0;
$comprobaciones = 0;

require __DIR__ . '/IndiceMetodosTest.php';
require __DIR__ . '/FlujoTaintTest.php';
require __DIR__ . '/regresion_taint_operadores.php';
require __DIR__ . '/InfraestructuraTest.php';
require __DIR__ . '/ControlAccesoLaravelTest.php';
require __DIR__ . '/XssBladeTest.php';
require __DIR__ . '/XXETest.php';
require __DIR__ . '/RevisionSeguridadTest.php';
require __DIR__ . '/PremisasTest.php';

// Las pruebas no deben dejar registros de proyectos temporales en el seguimiento real del usuario.
$estadoPruebas = sys_get_temp_dir() . '/scaner-estado-pruebas-' . bin2hex(random_bytes(6));
mkdir($estadoPruebas, 0700);
putenv("XDG_STATE_HOME={$estadoPruebas}");
register_shutdown_function(static fn () => eliminarProyectoRevision($estadoPruebas));

function analizar(string $ruta, bool $incluirReglasEspecificas = false, bool $incluirTests = false, array $excluir = []): array
{
    $tmp = tempnam(sys_get_temp_dir(), 'scaner');
    $app = new ScanerPhp\Aplicacion(static fn (): ?bool => null);
    $argumentos = ['scaner', 'analizar', $ruta, '--formato=json', '--sin-red', '--leer-env', '--sin-baseline', "--salida={$tmp}"];
    if ($incluirReglasEspecificas) $argumentos[] = '--incluir-reglas-especificas';
    if ($incluirTests) $argumentos[] = '--incluir-tests';
    foreach ($excluir as $directorio) $argumentos[] = '--excluir=' . $directorio;
    $app->ejecutar($argumentos);
    $datos = json_decode((string) file_get_contents($tmp), true);
    unlink($tmp);
    return $datos['hallazgos'];
}

function comprobar(bool $condicion, string $mensaje): void
{
    global $fallos, $comprobaciones;
    $comprobaciones++;
    if (!$condicion) {
        $fallos++;
        fwrite(STDOUT, "  ✘ {$mensaje}\n");
    }
}

foreach (comprobarXXE() as $nombre => $correcta) {
    comprobar($correcta, "XXE: {$nombre}");
}

$hallazgosPhpGenerico = analizar(__DIR__ . '/fixtures/php-generico');
$ldapPhpGenerico = array_filter($hallazgosPhpGenerico, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'ldap_search')
);
$reglasFrameworkSinFramework = array_filter($hallazgosPhpGenerico, fn ($h) =>
    in_array($h['regla'], ['CONFIG_LARAVEL', 'CONFIG_CAKEPHP', 'CONTROL_ACCESO_LARAVEL', 'CONTROL_ACCESO_CAKE'], true)
);
comprobar($ldapPhpGenerico !== [], 'un proyecto PHP sin framework debe recibir las comprobaciones LDAP cuando utiliza LDAP');
comprobar($reglasFrameworkSinFramework === [], 'un proyecto PHP sin framework no debe recibir hallazgos exclusivos de Laravel o CakePHP');

$proyectoWrappersSsrf = sys_get_temp_dir() . '/scaner-ssrf-wrappers-' . bin2hex(random_bytes(5));
mkdir($proyectoWrappersSsrf, 0700, true);
file_put_contents($proyectoWrappersSsrf . '/remote.php', <<<'PHP'
<?php
get_headers($_GET['url']);
file_get_contents('https://' . $_GET['host'] . '/recurso');
$handle = fopen('http://' . $_GET['host'] . '/archivo', 'r');
readfile('https://' . $_GET['host'] . '/imagen');
getimagesize('https://' . $_GET['host'] . '/imagen.png');
simplexml_load_file('https://' . $_GET['host'] . '/feed.xml');
file_get_contents('/var/data/local.csv');
PHP);
$hallazgosWrappersSsrf = analizar($proyectoWrappersSsrf);
$hallazgosSsrfWrappers = array_values(array_filter($hallazgosWrappersSsrf, fn ($h) => $h['regla'] === 'SSRF'));
comprobar(count($hallazgosSsrfWrappers) >= 6, 'los wrappers HTTP de PHP con URL remota controlada deben generar SSRF');
comprobar(
    count(array_filter($hallazgosSsrfWrappers, fn ($h) => str_contains($h['descripcion'], 'wrapper HTTP'))) >= 5,
    'el informe debe identificar expresamente SSRF en wrappers HTTP nativos'
);
unlink($proyectoWrappersSsrf . '/remote.php');
rmdir($proyectoWrappersSsrf);

$hallazgosPhpSinLdap = analizar(__DIR__ . '/fixtures/php-sin-ldap');
$hallazgosIdentidadSinLdap = array_filter($hallazgosPhpSinLdap, fn ($h) => $h['regla'] === 'SEGURIDAD_IDENTIDAD');
comprobar($hallazgosIdentidadSinLdap === [], 'un proyecto PHP sin LDAP ni framework no debe recibir alertas de LDAP o sesión específicas de frameworks');

$proyectoAlcanceLdap = sys_get_temp_dir() . '/scaner-ldap-scope-' . bin2hex(random_bytes(5));
mkdir($proyectoAlcanceLdap . '/tests', 0700, true);
mkdir($proyectoAlcanceLdap . '/app/Services', 0700, true);
$codigoLdapScope = <<<'PHP'
<?php
$filter = '(uid=' . $_GET['uid'] . ')';
ldap_search($ldap, $base, $filter);
PHP;
file_put_contents($proyectoAlcanceLdap . '/tests/LdapTest.php', $codigoLdapScope);
file_put_contents($proyectoAlcanceLdap . '/app/Services/LdapService.php', $codigoLdapScope);
$hallazgosLdapSinTests = analizar($proyectoAlcanceLdap, false, false, ['app/Services']);
$hallazgosLdapConTests = analizar($proyectoAlcanceLdap, false, true, ['app/Services']);
comprobar(
    !array_filter($hallazgosLdapSinTests, fn ($h) => $h['regla'] === 'SEGURIDAD_IDENTIDAD'),
    'SEGURIDAD_IDENTIDAD debe respetar la exclusión predeterminada de tests'
);
comprobar(
    array_filter($hallazgosLdapConTests, fn ($h) => $h['regla'] === 'SEGURIDAD_IDENTIDAD' && $h['fichero'] === 'tests/LdapTest.php') !== [],
    'SEGURIDAD_IDENTIDAD debe analizar tests cuando se solicita --incluir-tests'
);
$eliminarAlcanceLdap = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($proyectoAlcanceLdap, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST
);
foreach ($eliminarAlcanceLdap as $elemento) {
    $elemento->isDir() ? rmdir($elemento->getPathname()) : unlink($elemento->getPathname());
}
rmdir($proyectoAlcanceLdap);


$proyectoFragmentos = ScanerPhp\Nucleo\Proyecto::detectar(dirname(__DIR__));
$contextoFragmentos = new ScanerPhp\Analisis\Contexto(
    $proyectoFragmentos,
    'fragmento.php',
    str_repeat('ñ', 200)
);
$fragmentoUnicode = $contextoFragmentos->fragmento(1);
preg_match_all('/./us', $fragmentoUnicode, $caracteresFragmento);
comprobar(
    count($caracteresFragmento[0]) === 180 && str_ends_with($fragmentoUnicode, '...'),
    'el recorte de fragmentos debe funcionar en UTF-8 incluso sin mbstring'
);

$scriptSinMbstring = <<<'PHP'
require $argv[1];
$proyecto = new \ScanerPhp\Nucleo\Proyecto(sys_get_temp_dir(), \ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
$contexto = new \ScanerPhp\Analisis\Contexto($proyecto, 'fragmento.php', str_repeat('ñ', 200));
if (function_exists('mb_strlen')) exit(3);
echo $contexto->fragmento(1);
PHP;
$procesoSinMbstring = @proc_open(
    [PHP_BINARY, '-n', '-r', $scriptSinMbstring, '--', dirname(__DIR__) . '/vendor/autoload.php'],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $pipesSinMbstring
);
$salidaSinMbstring = '';
$estadoSinMbstring = -1;
if (is_resource($procesoSinMbstring)) {
    fclose($pipesSinMbstring[0]);
    $salidaSinMbstring = stream_get_contents($pipesSinMbstring[1]) ?: '';
    fclose($pipesSinMbstring[1]);
    stream_get_contents($pipesSinMbstring[2]);
    fclose($pipesSinMbstring[2]);
    $estadoSinMbstring = proc_close($procesoSinMbstring);
}
preg_match_all('/./us', $salidaSinMbstring, $caracteresSinMbstring);
comprobar(
    $estadoSinMbstring === 0 && count($caracteresSinMbstring[0]) === 180 && str_ends_with($salidaSinMbstring, '...'),
    'la rama UTF-8 alternativa debe probarse en un proceso sin mbstring'
);


/** @param list<array{0:string,1:string,2?:int}> $esperados  [regla, fichero, linea?] */
function verificar(string $proyecto, array $esperados, bool $incluirReglasEspecificas = false): void
{
    $ruta = __DIR__ . "/fixtures/{$proyecto}";
    fwrite(STDOUT, "▸ {$proyecto}\n");
    $hallazgos = analizar($ruta, $incluirReglasEspecificas);
    $porLinea = [];
    foreach ($hallazgos as $h) {
        $porLinea[$h['fichero'] . ':' . $h['linea']][] = $h['regla'];
    }

    // Marcadores en comentarios
    $iterador = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($ruta, FilesystemIterator::SKIP_DOTS));
    foreach ($iterador as $fichero) {
        if (!str_ends_with($fichero->getFilename(), '.php') || str_ends_with($fichero->getFilename(), '.blade.php')) {
            continue;
        }
        $relativa = ltrim(substr($fichero->getPathname(), strlen($ruta)), '/');
        foreach (file($fichero->getPathname()) as $i => $linea) {
            if (!preg_match('#//\s*(.+)$#', $linea, $m) || str_starts_with(trim($linea), '//')) {
                continue;
            }
            $clave = $relativa . ':' . ($i + 1);
            if (str_starts_with(trim($m[1]), 'seguro')) {
                comprobar(!isset($porLinea[$clave]), "{$clave} debería ser seguro y tiene: " . implode(', ', $porLinea[$clave] ?? []));
            } else {
                comprobar(isset($porLinea[$clave]), "{$clave} debería tener hallazgo ({$m[1]})");
            }
        }
    }

    foreach ($esperados as $esperado) {
        [$regla, $fichero] = $esperado;
        $linea = $esperado[2] ?? null;
        $encontrado = array_filter($hallazgos, fn ($h) => $h['regla'] === $regla && $h['fichero'] === $fichero && ($linea === null || $h['linea'] === $linea));
        comprobar($encontrado !== [], "falta {$regla} en {$fichero}" . ($linea ? ":{$linea}" : ''));
    }
    fwrite(STDOUT, sprintf("  %d hallazgos\n", count($hallazgos)));
}

verificar('php-mvc-propio', [
    ['SQL_INYECCION', 'InformeController.php'],
    ['SQL_INYECCION', 'InformeRepository.php'],
    ['XSS_SALIDA', 'InformeController.php'],
    ['RUTA_TRAVERSAL', 'InformeController.php'],
    ['COMANDO_INYECCION', 'InformeController.php'],
]);

verificar('laravel', [
    ['ASIGNACION_MASIVA', 'app/Models/Usuario.php', 6],
    ['SECRETO_EN_CODIGO', 'app/Http/Controllers/InformeController.php'],
    ['SSRF', 'app/Http/Controllers/HttpClientController.php'],
    ['CONFIG_LARAVEL', '.env', 4],
    ['CONFIG_LARAVEL', '.env', 3],
    ['CONFIG_LARAVEL', '.gitignore'],
    ['CONFIG_LARAVEL', 'bootstrap/app.php'],
    ['CONFIG_LARAVEL', 'config/cors.php'],
    ['CONFIG_LARAVEL', 'composer.json'],
    ['EXPOSICION_PUBLICA', 'public/backup.sql'],
    ['XSS_BLADE', 'resources/views/informe.blade.php', 2],
    ['XSS_BLADE', 'resources/views/informe.blade.php', 3],
]);

// Validar formato no equivale a autorizar atributos sensibles.
$proyectoMassAssignmentValidado = sys_get_temp_dir() . '/scaner-mass-assignment-validated-' . bin2hex(random_bytes(5));
mkdir($proyectoMassAssignmentValidado . '/app/Models', 0700, true);
mkdir($proyectoMassAssignmentValidado . '/app/Http/Controllers', 0700, true);
file_put_contents($proyectoMassAssignmentValidado . '/composer.lock', json_encode([
    'packages' => [['name' => 'laravel/framework', 'version' => 'v12.0.0']],
    'packages-dev' => [],
]));
file_put_contents($proyectoMassAssignmentValidado . '/app/Models/Account.php', <<<'PHP'
<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Account extends Model
{
    protected $fillable = ['name', 'role', 'owner_id'];
}
PHP);
file_put_contents($proyectoMassAssignmentValidado . '/app/Http/Controllers/AccountController.php', <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Models\Account;
class AccountController
{
    public function store($request)
    {
        Account::create($request->validated());
        Account::create($request->safe()->all());
        Account::create(request()->validated());
    }
}
PHP);
$hallazgosMassAssignmentValidado = analizar($proyectoMassAssignmentValidado);
$massAssignmentValidado = array_values(array_filter(
    $hallazgosMassAssignmentValidado,
    fn ($h) => $h['regla'] === 'ASIGNACION_MASIVA'
        && $h['fichero'] === 'app/Http/Controllers/AccountController.php'
));
comprobar(
    count($massAssignmentValidado) >= 3,
    'Laravel debe revisar validated(), safe()->all() y request()->validated() cuando el modelo permite atributos sensibles'
);
$eliminarMassAssignmentValidado = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($proyectoMassAssignmentValidado, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST
);
foreach ($eliminarMassAssignmentValidado as $elemento) {
    $elemento->isDir() ? rmdir($elemento->getPathname()) : unlink($elemento->getPathname());
}
rmdir($proyectoMassAssignmentValidado);

verificar('cakephp', [
    ['ASIGNACION_MASIVA', 'src/Model/Entity/User.php'],
    ['CONFIG_CAKEPHP', 'config/app.php', 3],
    ['CONFIG_CAKEPHP', 'config/app.php', 4],
    ['CONFIG_CAKEPHP', 'src/Application.php'],
    ['CONFIG_CAKEPHP', 'composer.json'],
    ['SECRETO_EN_CODIGO', 'config/app.php', 5],
    ['EXPOSICION_PUBLICA', 'webroot/.env'],
    ['XSS_SALIDA', 'templates/Users/index.php', 4],
    ['SSRF', 'src/Controller/RemoteController.php'],
]);

$hallazgosCakeBase = analizar(__DIR__ . '/fixtures/cakephp');

$avisoXssPropiedadPersistida = array_filter(
    $hallazgosCakeBase,
    fn ($h) => $h['regla'] === 'XSS_SALIDA'
        && $h['fichero'] === 'templates/Users/index.php'
        && $h['linea'] === 7
        && ($h['certeza'] ?? null) === 'potencial'
);
comprobar($avisoXssPropiedadPersistida !== [], 'una propiedad de entidad sin origen conocido debe generar aviso potencial de posible XSS almacenado');

$massAssignmentCake = array_filter(
    $hallazgosCakeBase,
    fn ($h) => $h['regla'] === 'ASIGNACION_MASIVA'
        && $h['fichero'] === 'src/Controller/UsersController.php'
        && ($h['tipo'] ?? null) === 'riesgo_configuracion'
        && ($h['certeza'] ?? null) === 'potencial'
);
comprobar($massAssignmentCake !== [], 'newEntity()/patchEntity() sin evidencia de campo sensible debe ser riesgo potencial, no vulnerabilidad');


$recomendacionesCake = array_filter(
    $hallazgosCakeBase,
    fn ($h) => $h['regla'] === 'CONFIG_CAKEPHP'
        && in_array($h['tipo'] ?? null, ['recomendacion'], true)
        && (str_contains($h['descripcion'], 'SecurityHeadersMiddleware')
            || str_contains($h['descripcion'], 'HttpsEnforcerMiddleware'))
);
comprobar(count($recomendacionesCake) >= 2, 'ausencia de cabeceras y HTTPS debe ser recomendación, no vulnerabilidad');


$avisoEntidadAbierta = array_filter(
    $hallazgosCakeBase,
    fn ($h) => $h['regla'] === 'ASIGNACION_MASIVA'
        && $h['fichero'] === 'src/Model/Entity/User.php'
        && str_contains($h['descripcion'], '$_accessible')
);
comprobar(
    $avisoEntidadAbierta !== []
        && in_array('media', array_column($avisoEntidadAbierta, 'severidad'), true),
    '$_accessible = [* => true] aislado debe ser un riesgo de configuración, no una vulnerabilidad alta confirmada'
);

verificar('cakephp-control', [
    ['CONTROL_ACCESO_CAKE', 'src/Controller/UsersController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/AppController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/Admin/UtilitiesController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/Admin/RolesController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/Admin/UsersController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/Admin/ActividadController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/ActividadController.php'],
    ['CONTROL_ACCESO_CAKE', 'src/Controller/WebController.php'],
], true);
$hallazgosControlCakeDefault = analizar(__DIR__ . '/fixtures/cakephp-control');
comprobar(
    !array_filter($hallazgosControlCakeDefault, fn ($h) => in_array($h['regla'], ['CONTROL_ACCESO_CAKE', 'CONTROL_ACCESO_LARAVEL'], true)),
    'las heurísticas específicas de aplicación no se ejecutan por defecto'
);
$hallazgosControlCake = analizar(__DIR__ . '/fixtures/cakephp-control', true);

$accesoHeredadoProbable = array_filter($hallazgosControlCake, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_CAKE'
    && str_contains($h['descripcion'], 'AppController expone una acción pública heredable')
    && ($h['certeza'] ?? null) === 'probable'
);
$identidadSobrescritaProbable = array_filter($hallazgosControlCake, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_CAKE'
    && str_contains($h['descripcion'], 'user_id recibido por POST')
    && ($h['certeza'] ?? null) === 'probable'
);
$propietarioCorreccionProbable = array_filter($hallazgosControlCake, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_CAKE'
    && str_contains($h['descripcion'], 'La acción correct() comprueba')
    && ($h['certeza'] ?? null) === 'probable'
);
comprobar($accesoHeredadoProbable !== [], 'acción heredada destructiva con fallback debe ser probable');
comprobar($identidadSobrescritaProbable !== [], 'sobrescritura de user_id tras comprobar sesión debe ser probable');
comprobar($propietarioCorreccionProbable !== [], 'corrección de fichaje con propietario alterable debe ser probable');



$riesgoEntidadAbierta = array_filter(
    $hallazgosControlCake,
    fn ($h) => $h['regla'] === 'ASIGNACION_MASIVA'
        && str_contains($h['descripcion'], '$_accessible')
        && ($h['tipo'] ?? null) === 'riesgo_configuracion'
        && ($h['certeza'] ?? null) === 'potencial'
);
comprobar($riesgoEntidadAbierta !== [], '$_accessible abierto sin flujo de datos debe clasificarse como riesgo de configuración potencial');

$proyectoTaintCerteza = sys_get_temp_dir() . '/scaner-certeza-' . bin2hex(random_bytes(5));
mkdir($proyectoTaintCerteza, 0700, true);
file_put_contents($proyectoTaintCerteza . '/Controller.php', <<<'PHP'
<?php
$sql = 'SELECT * FROM users WHERE id=' . $_GET['id'];
DB::select($sql);
echo $_GET['q'];
PHP);
$hallazgosTaintCerteza = analizar($proyectoTaintCerteza);
$inyeccionProbable = array_filter(
    $hallazgosTaintCerteza,
    fn ($h) => $h['regla'] === 'SQL_INYECCION' && ($h['certeza'] ?? null) === 'probable'
);
$xssProbable = array_filter(
    $hallazgosTaintCerteza,
    fn ($h) => $h['regla'] === 'XSS_SALIDA' && ($h['certeza'] ?? null) === 'probable'
);
comprobar($inyeccionProbable !== [], 'flujo directo de entrada a SQL debe clasificarse como probable');
comprobar($xssProbable !== [], 'flujo directo de entrada a salida HTML debe clasificarse como probable');
unlink($proyectoTaintCerteza . '/Controller.php');
rmdir($proyectoTaintCerteza);


$controlSetActive = array_filter($hallazgosControlCake, fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE' && str_contains($h['descripcion'], "'setActiveUser'"));
comprobar($controlSetActive === [], 'una acción allowlist con comprobación explícita de rol no debe generar aviso');
$avisoRolesSinAutorizacion = array_values(array_filter(
    $hallazgosControlCake,
    fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE'
        && str_contains($h['fichero'], 'RolesController.php')
        && str_contains($h['descripcion'], 'adaptador')
));
comprobar(
    $avisoRolesSinAutorizacion !== []
        && in_array('alta', array_column($avisoRolesSinAutorizacion, 'severidad'), true),
    'el CRUD de roles sin authorize configurado debe generar un aviso ALTO aunque exista isAuthorized()'
);
$avisoAutoedicionRol = array_filter(
    $hallazgosControlCake,
    fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE'
        && str_contains($h['fichero'], 'Admin/UsersController.php')
        && str_contains($h['descripcion'], 'role_id')
);
comprobar(
    $avisoAutoedicionRol !== []
        && in_array('alta', array_column($avisoAutoedicionRol, 'severidad'), true),
    'la autoedición con patchEntity y $_accessible abierto debe detectar escalada de role_id'
);
$avisoCorreccionIdor = array_filter(
    $hallazgosControlCake,
    fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE'
        && str_contains($h['fichero'], 'ActividadController.php')
        && str_contains($h['descripcion'], 'cambiar el propietario')
);
comprobar($avisoCorreccionIdor !== [], 'correct() debe detectar que el payload puede cambiar el propietario tras comprobar la propiedad inicial');
$avisoFichajePublico = array_filter(
    $hallazgosControlCake,
    fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE'
        && str_contains($h['fichero'], 'WebController.php')
        && str_contains($h['descripcion'], 'campos de auditoría')
);
comprobar($avisoFichajePublico !== [], 'el fichaje público no debe asignar metadatos de auditoría desde el POST');
foreach (['getDataFichaje', 'getFichajesContiguos'] as $accionPublica) {
    $aviso = array_filter(
        $hallazgosControlCake,
        fn ($h) => $h['regla'] === 'CONTROL_ACCESO_CAKE'
            && str_contains($h['descripcion'], "'{$accionPublica}'")
    );
    comprobar($aviso !== [], "la acción pública {$accionPublica} debe generar aviso si no comprueba rol o propiedad");
}

verificar('laravel-control', [
    ['CONTROL_ACCESO_LARAVEL', 'app/Services/LdapAuthService.php'],
    ['CONTROL_ACCESO_LARAVEL', 'routes/web.php'],
    ['CONTROL_ACCESO_LARAVEL', 'app/Http/Controllers/Admin/UsersController.php'],
    ['CONTROL_ACCESO_LARAVEL', 'database/seeders/DatabaseSeeder.php'],
], true);

$hallazgosControlLaravelDefault = analizar(__DIR__ . '/fixtures/laravel-control');
comprobar(
    !array_filter($hallazgosControlLaravelDefault, fn ($h) => $h['regla'] === 'CONTROL_ACCESO_LARAVEL'),
    'las heurísticas específicas Laravel tampoco se ejecutan por defecto'
);
$hallazgosControlLaravel = analizar(__DIR__ . '/fixtures/laravel-control', true);
$ldapProbable = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], 'lista fija de usuarios de prueba')
    && ($h['certeza'] ?? null) === 'probable'
);
$escaladaProbable = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], 'asignar el rol administrador')
    && ($h['certeza'] ?? null) === 'probable'
);
$seederRiesgo = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], 'DatabaseSeeder')
    && ($h['tipo'] ?? null) === 'riesgo_configuracion'
);
$loginRecomendacion = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], 'endpoint de login')
    && ($h['tipo'] ?? null) === 'recomendacion'
);
$pinProbable = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], 'PIN de cuatro cifras')
    && ($h['certeza'] ?? null) === 'probable'
);
comprobar($ldapProbable !== [], 'bypass LDAP con login sin contraseña debe ser probable');
comprobar($escaladaProbable !== [], 'asignación de rol administrador por responsable debe ser probable');
comprobar($seederRiesgo !== [], 'credenciales de administrador en seeder deben ser riesgo de configuración');
comprobar($loginRecomendacion !== [], 'falta de rate limit en login debe ser recomendación');
comprobar($pinProbable !== [], 'PIN de cuatro cifras sin throttle debe ser probable');

$idorCorreccion = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/Admin/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'correct'")
    && ($h['certeza'] ?? null) === 'probable'
);
$autenticacionNoEsAutorizacion = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], '/actividad/user/{userId}')
);
comprobar($autenticacionNoEsAutorizacion !== [], 'comprobar que existe un usuario autenticado no sustituye al control de propiedad o rol');
$idorExportacion = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/Admin/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'exportUserPdf'")
);
$correccionPropietariaSegura = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], "acción 'correctOwned'")
);
$pinAleatorioDebil = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CRIPTOGRAFIA_DEBIL'
    && $h['fichero'] === 'app/Services/LdapAuthService.php'
    && str_contains($h['descripcion'], '$pin')
);
comprobar($idorCorreccion !== [], 'corrección dentro de middleware de rol sin ownership debe detectar posible IDOR');
comprobar($idorExportacion !== [], 'exportación por userId sin ownership debe detectar posible IDOR');
$idorApi = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'delete'")
);
$apiPolicyNoIdor = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'routes/api.php'
    && str_contains($h['descripcion'], "acción 'update'")
);
comprobar($idorApi !== [], 'Laravel debe revisar rutas api.php y resolver el controlador importado aunque exista otro candidato');
comprobar($idorApi !== [], 'comparar request.user_id y autorizar viewAny no debe ocultar un IDOR sobre un registro individual');
$idorResource = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'destroy'")
);
comprobar($idorResource !== [], 'Laravel debe expandir apiResource y detectar IDOR en destroy sin policy');
$idorControllerGroup = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'destroy'") && str_contains($h['descripcion'], "/api/actividad-grupo/{id}")
);
comprobar($idorControllerGroup !== [], 'Laravel debe resolver acciones abreviadas dentro de Route::controller, incluso en grupos anidados');
$controllerGroupPolicy = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && str_contains($h['descripcion'], '/api/actividad-grupo-segura/{id}')
);
comprobar($controllerGroupPolicy === [], 'Laravel no debe alertar cuando el grupo anidado aplica middleware can');
comprobar($apiPolicyNoIdor === [], 'una Policy sobre el registro cargado debe evitar el aviso IDOR; authorize(viewAny, Model::class) no debe ocultar IDOR');
$middlewareCanClaseNoOcultaIdor = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
    && $h['fichero'] === 'app/Http/Controllers/ActividadController.php'
    && str_contains($h['descripcion'], "acción 'destroy'")
    && str_contains($h['descripcion'], '/api/actividad/{id}/policy-clase')
);
comprobar($middlewareCanClaseNoOcultaIdor !== [], 'can con autorización de clase, sin parámetro de ruta, no debe ocultar un posible IDOR');
comprobar($correccionPropietariaSegura === [], 'una acción con comprobación explícita de propietario no debe generar IDOR');
comprobar($pinAleatorioDebil !== [], 'PIN construido con mt_rand mediante .= debe generar aviso criptográfico');


$ldapInjection = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'ldap_search')
    && ($h['certeza'] ?? null) === 'probable'
);
$ldapSinTls = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'puerto 389')
    && ($h['tipo'] ?? null) === 'riesgo_configuracion'
);
$sesionSinRegenerar = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'Auth::login')
    && ($h['certeza'] ?? null) === 'potencial'
);
if (count($ldapInjection) < 7) fwrite(STDOUT, '  LDAP debug: ' . count($ldapInjection) . ' hallazgos (' . implode(', ', array_column($ldapInjection, 'fichero')) . ")\n");
comprobar(count($ldapInjection) >= 7, 'Laravel debe detectar filtros LDAP sin escape, parámetros, reasignaciones, .=, propiedades y ámbitos distintos; debe aceptar ldap_escape correcto');
comprobar(count($ldapSinTls) >= 3, 'cada conexión LDAP por puerto 389 debe comprobarse de forma independiente, sin que TLS en otro handle la silencie');
comprobar(count($ldapSinTls) >= 4, 'StartTLS dentro de un if opcional no debe proteger un bind fuera de la rama');
comprobar($sesionSinRegenerar !== [], 'Auth::login sin regeneración visible debe advertir como riesgo potencial');
$sesionCondicional = array_filter($sesionSinRegenerar, fn ($h) =>
    str_contains($h['descripcion'], "loginWithConditionalRegeneration")
);
$sesionGarantizada = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], "loginWithGuaranteedRegeneration")
);
comprobar($sesionCondicional !== [], 'regenerate() dentro de una rama opcional no debe considerarse garantía de rotación de sesión');
comprobar($sesionGarantizada === [], 'una regeneración incondicional posterior a un login condicional debe considerarse segura');
$sesionMismaRama = array_filter($hallazgosControlLaravel, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], "loginAndRegenerateInsideBranch")
);
comprobar($sesionMismaRama === [], 'login y regeneración incondicional dentro de la misma rama deben considerarse seguros');



$identidadCake = analizar(__DIR__ . '/fixtures/cakephp-control', true);
$bypassCake = array_filter($identidadCake, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'LDAP_BYPASS_USERS')
    && ($h['certeza'] ?? null) === 'probable'
);

$ldapInjectionCake = array_filter($identidadCake, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'ldap_search')
    && ($h['certeza'] ?? null) === 'probable'
);
$ldapSinTlsCake = array_filter($identidadCake, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && str_contains($h['descripcion'], 'puerto 389')
    && ($h['tipo'] ?? null) === 'riesgo_configuracion'
);
comprobar($ldapInjectionCake !== [], 'CakePHP debe detectar un filtro LDAP interpolado guardado antes de ldap_search()');
comprobar($ldapSinTlsCake !== [], 'CakePHP debe resolver LDAP_PORT=389 cuando ldap_connect() recibe intval($LDAPPort)');

$envCake = array_filter($identidadCake, fn ($h) =>
    $h['regla'] === 'SEGURIDAD_IDENTIDAD'
    && $h['fichero'] === 'config/.env'
    && str_contains($h['descripcion'], 'fichero .env')
);
comprobar($bypassCake !== [], 'CakePHP con LDAP_BYPASS_USERS y Auth::setUser debe generar aviso');
comprobar($envCake !== [], 'CakePHP con config/.env sensible debe advertir de posible exposición');


$hallazgosPinRutaRota = analizar(__DIR__ . '/fixtures/laravel-pin-route-missing', true);
$avisosPinRutaRota = array_filter(
    $hallazgosPinRutaRota,
    fn ($h) => $h['regla'] === 'CONTROL_ACCESO_LARAVEL'
);
comprobar($avisosPinRutaRota === [], 'una ruta PIN que apunta a un método inexistente no debe generar una vulnerabilidad de fuerza bruta');


// Un callback CSRF vacío no omite la protección, aunque el comentario mencione return true.
$hallazgosCake = analizar(__DIR__ . '/fixtures/cakephp');
$avisosCsrf = array_filter($hallazgosCake, fn ($h) => str_contains($h['descripcion'], 'skipCheckCallback'));
comprobar($avisosCsrf === [], 'skipCheckCallback sin retorno verdadero no debe generar aviso');

// Un callback que puede devolver true sí debe generar aviso.
$proyectoCsrf = sys_get_temp_dir() . '/scaner-csrf-' . bin2hex(random_bytes(5));
mkdir($proyectoCsrf . '/src/Controller', 0777, true);
mkdir($proyectoCsrf . '/config', 0777, true);
file_put_contents($proyectoCsrf . '/config/app.php', '<?php return [];');
file_put_contents($proyectoCsrf . '/src/Application.php', <<<'PHP'
<?php
class Application {
    public function middleware($queue) {
        $csrf = new CsrfProtectionMiddleware();
        $csrf->skipCheckCallback(function ($request) {
            if ($request->getParam('controller') === 'Api') { return true; }
        });
    }
}
PHP);
$hallazgosCsrf = analizar($proyectoCsrf);
$avisoCsrfReal = array_filter($hallazgosCsrf, fn ($h) => str_contains($h['descripcion'], 'skipCheckCallback'));
comprobar($avisoCsrfReal !== [], 'skipCheckCallback con return true debe generar aviso');
$eliminar = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($proyectoCsrf, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($eliminar as $elemento) { $elemento->isDir() ? rmdir($elemento->getPathname()) : unlink($elemento->getPathname()); }
rmdir($proyectoCsrf);

// Plantilla: estas líneas no deben dar hallazgos
$hallazgos = analizar(__DIR__ . '/fixtures/cakephp');
foreach ([1, 3, 5, 8, 9, 11] as $linea) {
    $hay = array_filter($hallazgos, fn ($h) => $h['fichero'] === 'templates/Users/index.php' && $h['linea'] === $linea);
    comprobar($hay === [], "templates/Users/index.php:{$linea} debería ser seguro");
}

comprobar(comprobarIndiceInterprocedimental(), 'el índice interprocedimental propaga parámetros, variables locales y fuentes');
foreach (comprobarFlujoCondicionalTaint() as $nombre => $correcta) {
    comprobar($correcta, "flujo taint: {$nombre}");
}
comprobar(comprobarOperadoresTaint(), 'el clasificador mantiene la semántica esperada de operadores y saneadores');
comprobar(comprobarXssEscapadores(), 'solo se consideran seguros los escapadores HTML adecuados');
comprobar(comprobarXssBladeJsonEncode(), 'Blade no considera json_encode seguro en salida HTML sin escapar');
comprobar(comprobarXssBladeVistasModulares(), 'XSS_BLADE analiza vistas modulares y omite vendor');
comprobar(comprobarControlAccesoLaravelRutasModulares(), 'CONTROL_ACCESO_LARAVEL descubre rutas registradas por módulos');
comprobar(comprobarClavesCondicionCake(), 'CakePHP detecta claves SQL dinámicas y acepta claves literales');
comprobar(comprobarDeserializacionAllowedClasses(), 'unserialize solo se considera protegido con allowed_classes=false');
comprobar(comprobarSqlConexionTaint(), 'las conexiones detectan SQL contaminado sin confundir parámetros de execute');
comprobar(comprobarSqlIdentificadoresLaravel(), 'Laravel detecta tablas, columnas y consultas dinámicas no enlazables');
comprobar(comprobarAsignacionMasivaCake(), 'CakePHP solo acepta listas fields literales como restricción de asignación');
comprobar(comprobarInclusionConBasename(), 'basename no neutraliza una ruta de inclusión controlada por el usuario');
comprobar(comprobarSaneadoresRutaArchivo(), 'basename y pathinfo no neutralizan rutas controladas por el usuario');
comprobar(comprobarSsrfCurlSetoptArray(), 'cURL detecta URLs contaminadas en curl_setopt_array');
comprobar(comprobarSsrfClientesTipados(), 'SSRF reconoce clientes HTTP por su clase y evita heurísticas por nombre de variable');
comprobar(comprobarSsrfTiposLocales(), 'SSRF resuelve clientes Guzzle en variables locales y propiedades tipadas');
comprobar(comprobarEjecucionProcesosArgv(), 'la ejecución con argv distingue argumentos tainted de ejecutables controlados');
comprobar(comprobarCallbacksDinamicos(), 'la ejecución de callbacks dinámicos cubre los sinks nativos más comunes');
comprobar(comprobarAssertPhp8(), 'assert no debe tratarse como eval desde PHP 8');
comprobar(comprobarDepuracionRetorno(), 'print_r y var_export solo se consideran silenciosos con return=true');
comprobar(comprobarArgumentosNombradosCriptografia(), 'las reglas criptográficas resuelven argumentos nombrados');
comprobar(comprobarArgumentosNombradosRedireccion(), 'la regla de redirección resuelve el header nombrado');
comprobar(comprobarMassAssignmentLaravel(), 'Laravel distingue fillable/guarded estáticos, defaults y forceFill');
foreach (comprobarExploradorArchivos() as $nombre => $correcta) {
    comprobar($correcta, "explorador: {$nombre}");
}

foreach (['exposición pública truncada' => comprobarExposicionPublicaTruncada()] as $nombre => $correcta) {
    comprobar($correcta, "infraestructura: {$nombre}");
}
foreach (comprobarInfraestructura() as $nombre => $correcta) {
    comprobar($correcta, "infraestructura: {$nombre}");
}
foreach (comprobarEnvVersionado() as $nombre => $correcta) {
    comprobar($correcta, "secretos .env: {$nombre}");
}
foreach (comprobarSeguimientoPersistente() as $nombre => $correcta) {
    comprobar($correcta, "seguimiento: {$nombre}");
}
foreach (comprobarAislamientoProyecto() as $nombre => $correcta) {
    comprobar($correcta, "aislamiento: {$nombre}");
}
foreach (comprobarRevisionFlujo() as $nombre => $correcta) {
    comprobar($correcta, "revisión, flujo: {$nombre}");
}
foreach (comprobarRevisionInfraestructura() as $nombre => $correcta) {
    comprobar($correcta, "revisión, infraestructura: {$nombre}");
}
foreach (comprobarPremisas() as $nombre => $correcta) {
    comprobar($correcta, "premisas: {$nombre}");
}
comprobar(comprobarEnlacesDirectorioPublico(), 'exposición pública: detecta enlaces simbólicos');


fwrite(STDOUT, sprintf("\n%d comprobaciones, %d fallos\n", $comprobaciones, $fallos));
exit($fallos === 0 ? 0 : 1);
