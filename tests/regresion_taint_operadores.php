<?php
declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use PhpParser\ParserFactory;
use ScanerPhp\Analisis\Alcances;
use ScanerPhp\Analisis\Clasificador;
use ScanerPhp\Analisis\Nivel;

function comprobarOperadoresTaint(): bool
{
    $parser = (new ParserFactory())->createForNewestSupportedVersion();
    $alcances = new Alcances();
    $alcances->asignar('entrada', Nivel::CONTAMINADO);
    $clasificador = new Clasificador($alcances);

    $casos = [
    '$resultado = $entrada + 0;' => Nivel::SEGURO,
    '$resultado = -$entrada;' => Nivel::SEGURO,
    '$resultado = +$entrada;' => Nivel::SEGURO,
    '$resultado = $entrada * 1;' => Nivel::SEGURO,
    '$resultado = $entrada & "x";' => Nivel::CONTAMINADO,
    '$resultado = $entrada | "x";' => Nivel::CONTAMINADO,
    '$resultado = ~$entrada;' => Nivel::CONTAMINADO,
    '$resultado = max($entrada, "fijo");' => Nivel::CONTAMINADO,
    '$resultado = min($entrada, "fijo");' => Nivel::CONTAMINADO,
    '$resultado = $entrada === "admin";' => Nivel::SEGURO,
    '$resultado = $entrada > 0;' => Nivel::SEGURO,
    '$resultado = filter_var_int($entrada);' => Nivel::CONTAMINADO,
    '$resultado = filter_var($entrada, FILTER_SANITIZE_NUMBER_INT);' => Nivel::CONTAMINADO,
    '$resultado = number_format($entrada, 2, ".", $_GET["sep"]);' => Nivel::CONTAMINADO,
    '$resultado = password_hash($entrada, PASSWORD_DEFAULT);' => Nivel::CONTAMINADO,
    '$resultado = hash("sha256", $entrada);' => Nivel::SEGURO,
    '$resultado = hash("sha256", $entrada, true);' => Nivel::CONTAMINADO,
];

    $fallos = 0;
    foreach ($casos as $codigo => $esperado) {
        $ast = $parser->parse('<?php ' . $codigo);
        $actual = $clasificador->nivel($ast[0]->expr);
        if ($actual !== $esperado) {
            fwrite(STDERR, sprintf("FALLO: %s esperado=%s obtenido=%s\n", $codigo, $esperado->name, $actual->name));
            $fallos++;
        }
    }
    return $fallos === 0;
}


function comprobarXssBladeJsonEncode(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-blade-xss-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio . '/resources/views', 0700, true)) {
        return false;
    }

    try {
        file_put_contents($directorio . '/composer.json', json_encode([
            'require' => ['laravel/framework' => '^12.0'],
        ]));
        file_put_contents($directorio . '/artisan', '<?php // Laravel application entry point');
        $vista = <<<'BLADE'
{!! json_encode(request('q')) !!}
{!! Js::from(request('q')) !!}
{{ json_encode(request('q')) }}
{!! $content !!}
{!! $header !!}
{!! $view->render() !!}
{!! $view->toHtml() !!}
{!! $paginator->links() !!}
{!! $slot !!}
{!! $attributes !!}
BLADE;
        file_put_contents($directorio . '/resources/views/test.blade.php', $vista);

        $hallazgos = analizar($directorio);
        $xss = array_values(array_filter($hallazgos, fn ($h) => $h['regla'] === 'XSS_BLADE'));
        $salidasNoConfiables = array_filter($xss, fn ($h) =>
            str_contains($h['descripcion'], 'petición del usuario')
        );
        return count($xss) === 6 && count($salidasNoConfiables) === 1;
    } finally {
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($directorio, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $elemento) {
            $elemento->isDir() ? rmdir($elemento->getPathname()) : unlink($elemento->getPathname());
        }
        rmdir($directorio);
    }
}


function comprobarMetodosRequestTaint(): bool
{
    $parser = (new ParserFactory())->createForNewestSupportedVersion();
    $clasificador = new Clasificador(new Alcances());

    $contaminados = [
        '$request->ip()',
        '$request->method()',
        '$request->getMethod()',
    ];
    foreach ($contaminados as $expresion) {
        $ast = $parser->parse('<?php ' . $expresion . ';');
        $nivel = $clasificador->nivel($ast[0]->expr);
        if ($nivel !== Nivel::CONTAMINADO) {
            fwrite(STDERR, "FALLO Request: {$expresion} debería conservar contaminación, obtenido={$nivel->name}\\n");
            return false;
        }
    }

    $noSeguros = [
        '$request->session()',
        '$request->user()',
    ];
    foreach ($noSeguros as $expresion) {
        $ast = $parser->parse('<?php ' . $expresion . ';');
        if ($clasificador->nivel($ast[0]->expr) === Nivel::SEGURO) {
            fwrite(STDERR, "FALLO Request: {$expresion} no debe clasificarse como universalmente seguro\\n");
            return false;
        }
    }

    $seguros = [
        '$request->isMethod("POST")',
        '$request->ajax()',
        '$request->expectsJson()',
        '$request->has("email")',
    ];
    foreach ($seguros as $expresion) {
        $ast = $parser->parse('<?php ' . $expresion . ';');
        if ($clasificador->nivel($ast[0]->expr) !== Nivel::SEGURO) {
            fwrite(STDERR, "FALLO Request: {$expresion} debería devolver un resultado booleano seguro\\n");
            return false;
        }
    }
    return true;
}

function comprobarXssEscapadores(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-xss-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            'strip_tags($_GET["q"])' => true,
            'json_encode($_GET["q"])' => true,
            'urlencode($_GET["q"])' => true,
            'rawurlencode($_GET["q"])' => true,
            'date("Y", $_GET["q"])' => true,
            'nl2br_h($_GET["q"])' => true,
            'number_format($_GET["q"], 2, ".", $_GET["sep"])' => true,
            'hash("sha256", $_GET["q"], true)' => true,
            'hash("sha256", $_GET["q"])' => false,
            'h($_GET["q"])' => true,
            'e($_GET["q"])' => true,
            'csrf_token()' => false,
            'htmlspecialchars($_GET["q"])' => false,
            'htmlspecialchars($_GET["q"], ENT_QUOTES)' => false,
            'htmlspecialchars($_GET["q"], ENT_COMPAT)' => true,
            'htmlspecialchars($_GET["q"], ENT_NOQUOTES)' => true,
            'htmlentities($_GET["q"])' => false,
            'htmlentities($_GET["q"], ENT_QUOTES | ENT_SUBSTITUTE)' => false,
            'htmlspecialchars(string: $_GET["q"], flags: ENT_QUOTES)' => false,
        ];

        foreach ($casos as $expresion => $debeDetectar) {
            $codigo = "<html><body><?php echo {$expresion};";
            $ast = $parser->parse($codigo);
            $echo = (new \PhpParser\NodeFinder())->findFirstInstanceOf($ast, \PhpParser\Node\Stmt\Echo_::class);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'salida.php', $codigo);
            if ($echo !== null) {
                (new ScanerPhp\Reglas\Codigo\XssSalida())->inspeccionar($echo, $contexto);
            }
            $detectado = $contexto->hallazgos() !== [];
            if ($detectado !== $debeDetectar) {
                fwrite(STDERR, "FALLO XSS: {$expresion}, esperado=" . ($debeDetectar ? 'hallazgo' : 'seguro') . "\n");
                return false;
            }
        }



        $contextos = [
            '<script><?php echo h($_GET["q"]); ?></script>' => true,
            '<a href="<?php echo e($_GET["url"]); ?>">enlace</a>' => true,
            '<div style="<?php echo htmlspecialchars($_GET["css"], ENT_QUOTES); ?>"></div>' => true,
            '<p><?php echo htmlspecialchars($_GET["q"], ENT_QUOTES); ?></p>' => false,
        ];
        foreach ($contextos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $echo = (new \PhpParser\NodeFinder())->findFirstInstanceOf($ast, \PhpParser\Node\Stmt\Echo_::class);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'contexto.php', $codigo);
            if ($echo !== null) {
                (new ScanerPhp\Reglas\Codigo\XssSalida())->inspeccionar($echo, $contexto);
            }
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO contexto XSS: {$codigo}\n");
                return false;
            }
        }
        $proyectoCake = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::CAKEPHP, null);
        $proyectoLaravel = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::LARAVEL, null);
        foreach ([
            [$proyectoCake, '<p><?php echo h($_GET["q"]); ?></p>', false],
            [$proyectoLaravel, '<p><?php echo e($_GET["q"]); ?></p>', false],
            [$proyectoCake, '<p><?php echo e($_GET["q"]); ?></p>', true],
            [$proyectoLaravel, '<p><?php echo h($_GET["q"]); ?></p>', true],
        ] as [$proyectoFramework, $codigo, $esperado]) {
            $ast = $parser->parse($codigo);
            $echo = (new \PhpParser\NodeFinder())->findFirstInstanceOf($ast, \PhpParser\Node\Stmt\Echo_::class);
            $contexto = new ScanerPhp\Analisis\Contexto($proyectoFramework, 'framework.php', $codigo);
            if ($echo !== null) {
                (new ScanerPhp\Reglas\Codigo\XssSalida())->inspeccionar($echo, $contexto);
            }
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO escapador de framework: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}

function comprobarDeserializacionAllowedClasses(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-unserialize-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) return false;

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\Deserializacion();
        $parser = new ParserFactory();
        $casos = [
            '<?php unserialize($_GET["data"]);' => true,
            '<?php unserialize($_GET["data"], ["allowed_classes" => true]);' => true,
            '<?php unserialize($_GET["data"], ["allowed_classes" => ["App\\\\Model"]]);' => true,
            '<?php unserialize($_GET["data"], $opciones);' => true,
            '<?php unserialize($_GET["data"], ["allowed_classes" => false]);' => false,
            '<?php unserialize(options: ["allowed_classes" => true], data: $_GET["data"]);' => true,
            '<?php unserialize(options: ["allowed_classes" => false], data: $_GET["data"]);' => false,
            '<?php unserialize(data: $_GET["data"], options: ["allowed_classes" => false]);' => false,
            '<?php unserialize(data: $_GET["data"], options: ["allowed_classes" => true]);' => true,
            '<?php unserialize("a:0:{}", ["allowed_classes" => false]);' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->createForNewestSupportedVersion()->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'unserialize.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO unserialize: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}

function comprobarClavesCondicionCake(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-cake-sql-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::CAKEPHP, null);
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $regla = new ScanerPhp\Reglas\Codigo\InyeccionSql();

        $codigo = '<?php $query->where([$campo => "fijo"]);';
        $ast = $parser->parse($codigo);
        $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'src/Controller/UsersController.php', $codigo);
        $contexto->alcances->asignar('campo', Nivel::CONTAMINADO);
        $regla->inspeccionar($ast[0]->expr, $contexto);
        if ($contexto->hallazgos() === []) {
            fwrite(STDERR, "FALLO SQL Cake: no detecta una clave dinámica contaminada\n");
            return false;
        }

        $codigoSeguro = '<?php $query->where(["nombre" => $valor]);';
        $astSeguro = $parser->parse($codigoSeguro);
        $contextoSeguro = new ScanerPhp\Analisis\Contexto($proyecto, 'src/Controller/UsersController.php', $codigoSeguro);
        $regla->inspeccionar($astSeguro[0]->expr, $contextoSeguro);
        return $contextoSeguro->hallazgos() === [];
    } finally {
        @rmdir($directorio);
    }
}


function comprobarSqlConexionTaint(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-sql-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\InyeccionSql();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();

        $casos = [
            '<?php $pdo->query($_GET["sql"]);' => true,
            '<?php $pdo->prepare($_GET["sql"]);' => true,
            '<?php $pdo->execute($_GET["sql"]);' => false,
            '<?php $pdo->execute(["id" => $_GET["id"]]);' => false,
            '<?php pg_query($_GET["sql"]);' => true,
            '<?php pg_query($connection, $_GET["sql"]);' => true,
            '<?php pg_query("SELECT 1");' => false,
            '<?php sqlite_query($_GET["sql"]);' => true,
            '<?php mysqli_query($connection, $_GET["sql"]);' => true,
            '<?php $connection->executeQuery($_GET["sql"]);' => true,
            '<?php mysqli_query(query: $_GET["sql"], mysql: $connection);' => true,
            '<?php pg_query(query: $_GET["sql"], connection: $connection);' => true,
            '<?php $connection->executeQuery(params: [], sql: $_GET["sql"]);' => true,
            '<?php $connection->executeStatement(params: [], sql: $_GET["sql"]);' => true,
            '<?php DB::select(bindings: [], query: $_GET["sql"]);' => true,
            '<?php $query->whereRaw(bindings: [], sql: $_GET["sql"]);' => true,
            '<?php $connection->executeQuery(params: [$_GET["id"]], sql: "SELECT * FROM users WHERE id = ?");' => false,
            '<?php $connection->executeStatement($_GET["sql"]);' => true,
            '<?php $connection->executeQuery("SELECT * FROM users WHERE id = ?", [$_GET["id"]]);' => false,
            '<?php $connection->executeStatement("UPDATE users SET name = ?", [$_GET["name"]]);' => false,
        ];

        foreach ($casos as $codigo => $debeDetectar) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'consulta.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            $detectado = $contexto->hallazgos() !== [];
            if ($detectado !== $debeDetectar) {
                fwrite(STDERR, "FALLO SQL conexión: {$codigo}\n");
                return false;
            }
        }

        $codigoVariable = '<?php $data = $request->validated(); $action->execute($data);';
        $astVariable = $parser->parse($codigoVariable);
        $contextoVariable = new ScanerPhp\Analisis\Contexto($proyecto, 'consulta.php', $codigoVariable);
        $contextoVariable->alcances->asignar('data', Nivel::CONTAMINADO);
        $regla->inspeccionar($astVariable[1]->expr, $contextoVariable);
        if ($contextoVariable->hallazgos() !== []) {
            return false;
        }

        $codigoCake = <<<'PHP'
<?php
class ConsultaCakeController {
    public function ejecutar(\Cake\Database\Connection $connection) {
        $sql = $_GET['sql'];
        $connection->execute($sql);
    }
}
PHP;
        file_put_contents($directorio . '/ConsultaCake.php', $codigoCake);
        $proyectoCake = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::CAKEPHP, null);
        $indiceCake = new ScanerPhp\Analisis\IndiceMetodos($proyectoCake, ['ConsultaCake.php']);
        $astCake = $parser->parse($codigoCake);
        $finderCake = new \PhpParser\NodeFinder();
        $llamadaCake = $finderCake->findFirstInstanceOf($astCake, \PhpParser\Node\Expr\MethodCall::class);
        $contextoCake = new ScanerPhp\Analisis\Contexto($proyectoCake, 'ConsultaCake.php', $codigoCake, $indiceCake);
        $contextoCake->entrarClase('ConsultaCakeController', null);
        $contextoCake->entrarMetodo('ejecutar');
        $contextoCake->alcances->asignar('sql', Nivel::CONTAMINADO);
        if ($llamadaCake === null) return false;
        $regla->inspeccionar($llamadaCake, $contextoCake);
        $detectaCakeSqlDirecto = count(array_filter($contextoCake->hallazgos(), fn ($h) =>
            $h->severidad === ScanerPhp\Nucleo\Severidad::CRITICA
        )) === 1;
        @unlink($directorio . '/ConsultaCake.php');
        if (!$detectaCakeSqlDirecto) return false;

        $codigoPdo = '<?php $sql = $_GET["sql"]; $statement->execute($sql);';
        $astPdo = $parser->parse($codigoPdo);
        $contextoPdo = new ScanerPhp\Analisis\Contexto($proyecto, 'consulta.php', $codigoPdo);
        $contextoPdo->alcances->asignar('sql', Nivel::CONTAMINADO);
        $regla->inspeccionar($astPdo[1]->expr, $contextoPdo);
        return $contextoPdo->hallazgos() === [];
    } finally {
        @rmdir($directorio);
    }
}


function comprobarSqlIdentificadoresLaravel(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-sql-ident-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::LARAVEL, null);
        $regla = new ScanerPhp\Reglas\Codigo\InyeccionSql();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php DB::table($_GET["tabla"]);' => true,
            '<?php DB::table("usuarios");' => false,
            '<?php $query->from($_GET["tabla"]);' => true,
            '<?php $query->join($_GET["tabla"], "usuarios.id", "=", "roles.user_id");' => true,
            '<?php $connection->select($_GET["sql"]);' => true,
            '<?php $query->select("nombre", "email");' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'consulta.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO SQL identificadores: {$codigo}\n");
                return false;
            }
        }
        $codigoTipado = <<<'PHP'
<?php
class ConsultaController {
    public function ejecutar(\Illuminate\Database\Connection $connection, \Illuminate\Database\Query\Builder $query) {
        $connection->select($_GET["sql"]);
        $query->select($_GET["columna"]);
    }
}
PHP;
        file_put_contents($directorio . '/Consulta.php', $codigoTipado);
        $proyectoTipado = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::LARAVEL, null);
        $indice = new ScanerPhp\Analisis\IndiceMetodos($proyectoTipado, ['Consulta.php']);
        $astTipado = $parser->parse($codigoTipado);
        $finder = new \PhpParser\NodeFinder();
        $llamadas = $finder->findInstanceOf($astTipado, \PhpParser\Node\Expr\MethodCall::class);
        $contextoTipado = new ScanerPhp\Analisis\Contexto($proyectoTipado, 'Consulta.php', $codigoTipado, $indice);
        $contextoTipado->entrarClase('ConsultaController', null);
        $contextoTipado->entrarMetodo('ejecutar');
        foreach ($llamadas as $llamada) {
            $regla->inspeccionar($llamada, $contextoTipado);
        }
        $hallazgosTipados = $contextoTipado->hallazgos();
        $conexionDetectada = count(array_filter($hallazgosTipados, fn ($h) =>
            str_contains($h->descripcion, 'conexión') && $h->severidad === ScanerPhp\Nucleo\Severidad::CRITICA
        )) === 1;
        $builderDetectado = count(array_filter($hallazgosTipados, fn ($h) =>
            str_contains($h->descripcion, 'nombre de columna') && $h->severidad === ScanerPhp\Nucleo\Severidad::MEDIA
        )) === 1;
        return $conexionDetectada && $builderDetectado;
    } finally {
        @unlink($directorio . '/Consulta.php');
        @rmdir($directorio);
    }
}


function comprobarAsignacionMasivaCake(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-cake-mass-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::CAKEPHP, null);
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $regla = new ScanerPhp\Reglas\Codigo\AsignacionMasiva();
        $casos = [
            '["fields" => ["nombre", "email"]]' => false,
            '["fields" => ["nombre", "email"], "associated" => ["Roles"]]' => true,
            '["fields" => ["nombre", "email"], "associated" => ["Roles" => ["accessibleFields" => ["*" => true]]]]' => true,
            '["fields" => ["nombre", "email"], "associated" => ["Roles" => ["onlyIds" => true]]]' => true,
            '["fields" => ["role_id"]]' => true,
            '["fields" => ["nombre", "owner_id"]]' => true,
            '["accessibleFields" => ["*" => true]]' => true,
            '["fields" => $_GET["fields"]]' => true,
            '["fields" => ["nombre", $_GET["campo"]]]' => true,
            '' => true,
        ];

        foreach ($casos as $opciones => $debeDetectar) {
            $codigo = '<?php $this->Users->newEntity($this->request->getData()'
                . ($opciones === '' ? '' : ', ' . $opciones) . ');';
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'src/Controller/UsersController.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            $detectado = $contexto->hallazgos() !== [];
            if ($detectado !== $debeDetectar) {
                fwrite(STDERR, "FALLO mass assignment Cake: {$opciones}\n");
                return false;
            }
        }

        $casosNombrados = [
            'newEntity(options: [], data: $this->request->getData())' => true,
            'newEntity(options: ["fields" => ["nombre", "email"]], data: $this->request->getData())' => false,
            'patchEntity(options: [], data: $this->request->getData(), entity: $entity)' => true,
            'patchEntity(options: ["fields" => ["nombre", "email"]], data: $this->request->getData(), entity: $entity)' => false,
        ];
        foreach ($casosNombrados as $llamada => $debeDetectar) {
            $codigo = '<?php $this->Users->' . $llamada . ';';
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'src/Controller/UsersController.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $debeDetectar) {
                fwrite(STDERR, "FALLO mass assignment Cake con argumentos nombrados: {$llamada}\n");
                return false;
            }
        }

        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarInclusionConBasename(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-include-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $regla = new ScanerPhp\Reglas\Codigo\InclusionDinamica();
        $casos = [
            '<?php include basename($_GET["fichero"]);' => true,
            '<?php include $_GET["fichero"];' => true,
            '<?php view($_GET["template"]);' => true,
            '<?php view("users.index");' => false,
            '<?php $this->viewBuilder()->setTemplate($_GET["template"]);' => true,
            '<?php $this->viewBuilder()->setLayout($_GET["layout"]);' => true,
            '<?php $this->render($_GET["template"]);' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'include.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO inclusión dinámica: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}

function comprobarSaneadoresRutaArchivo(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-path-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\RutaArchivo();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php file_get_contents("/srv/uploads/" . basename($_GET["file"]));' => true,
            '<?php file_get_contents("/srv/uploads/" . pathinfo($_GET["file"], PATHINFO_DIRNAME));' => true,
            '<?php file_get_contents("/srv/uploads/file.txt");' => false,
            '<?php file_put_contents("/srv/uploads/" . $request->file("avatar")->getClientOriginalExtension(), $_POST["data"]);' => true,
            '<?php file_put_contents(data: $_POST["data"], filename: $_GET["path"]);' => true,
            '<?php file_put_contents(data: $_POST["data"], filename: "/srv/uploads/fixed.txt");' => false,
            '<?php copy(to: "/tmp/dest", from: $_GET["source"]);' => true,
            '<?php rename(to: "/tmp/dest", from: $_GET["source"]);' => true,
            '<?php move_uploaded_file(to: $_GET["path"], from: $temporary);' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'archivo.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO ruta: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarSsrfCurlSetoptArray(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-ssrf-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\Ssrf();
        $parser = new ParserFactory();
        $casos = [
            '<?php curl_setopt_array($ch, [CURLOPT_URL => $_GET["url"]]);' => true,
            '<?php curl_setopt_array($ch, [CURLOPT_URL => "https://example.test"]);' => false,
            '<?php curl_setopt($ch, CURLOPT_URL, $_GET["url"]);' => true,
            '<?php curl_setopt(value: $_GET["url"], option: CURLOPT_URL, handle: $ch);' => true,
            '<?php curl_setopt_array(options: [CURLOPT_URL => $_GET["url"]], handle: $ch);' => true,
            '<?php copy(to: "/tmp/cache", from: $_GET["url"]);' => true,
            '<?php file_get_contents(filename: $_GET["url"]);' => true,
            '<?php curl_setopt_array($ch, [CURLOPT_URL => "https://safe.test", CURLOPT_URL => $_GET["url"]]);' => true,
            '<?php curl_setopt_array($ch, [CURLOPT_URL => $_GET["url"], CURLOPT_URL => "https://safe.test"]);' => false,
            '<?php curl_setopt_array($ch, [$_GET["option"] => $_GET["url"]]);' => true,
            '<?php curl_setopt_array($ch, [...$_GET["options"]]);' => true,
            '<?php file_get_contents($_GET["url"]);' => true,
            '<?php fopen($_GET["url"], "r");' => true,
            '<?php readfile($_GET["url"]);' => true,
            '<?php file_get_contents("" . $_GET["url"]);' => true,
            '<?php file_get_contents("/var/www/" . $_GET["path"]);' => false,
            '<?php file_get_contents("local/" . $_GET["path"]);' => false,
        ];
        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->createForNewestSupportedVersion()->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'http.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarSsrfClientesTipados(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-ssrf-clientes-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\Ssrf();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php (new \GuzzleHttp\Client())->get($_GET["url"]);' => true,
            '<?php (new \GuzzleHttp\Client())->request("GET", $_GET["url"]);' => true,
            '<?php (new \GuzzleHttp\Client())->request(uri: $_GET["url"], method: "GET");' => true,
            '<?php \Symfony\Component\HttpClient\HttpClient::create()->request(url: $_GET["url"], method: "GET");' => true,
            '<?php (new \Cake\Http\Client())->request(url: $_GET["url"]);' => true,
            '<?php \Illuminate\Support\Facades\Http::get(url: $_GET["url"]);' => true,
            '<?php \Symfony\Component\HttpClient\HttpClient::create()->request("GET", $_GET["url"]);' => true,
            '<?php (new \Cake\Http\Client())->get($_GET["url"]);' => true,
            '<?php (new \Cake\Http\Client())->request($_GET["url"]);' => true,
            '<?php \Illuminate\Support\Facades\Http::withOptions([])->get($_GET["url"]);' => true,
            '<?php \Illuminate\Support\Facades\Http::withOptions(["base_uri" => $_GET["host"]]);' => true,
            '<?php \Illuminate\Support\Facades\Http::withOptions(["base_uri" => "https://safe.test"]);' => false,
            '<?php \Http::get($_GET["url"]);' => false,
            '<?php $client->get($_GET["url"]);' => false,
            '<?php $http->request("GET", $_GET["url"]);' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'http.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO SSRF cliente: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarEjecucionProcesosArgv(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-process-argv-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\EjecucionComandos();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php proc_open([$_GET["bin"], "arg"], [], $pipes);' => true,
            '<?php proc_open(["/usr/bin/grep", $_GET["pattern"]], [], $pipes);' => false,
            '<?php \Symfony\Component\Process\Process::fromShellCommandline($_GET["cmd"]);' => true,
            '<?php \Symfony\Component\Process\Process::run(["/usr/bin/grep", $_GET["pattern"]]);' => false,
            '<?php proc_open($_GET["cmd"], [], $pipes);' => true,
            '<?php proc_open(descriptor_spec: [], command: $_GET["cmd"]);' => true,
            '<?php exec(output: $output, command: $_GET["cmd"]);' => true,
            '<?php pcntl_exec(path: $_GET["bin"]);' => true,
            '<?php \Symfony\Component\Process\Process::run(timeout: 10, command: $_GET["cmd"]);' => true,
            '<?php exec("grep " . escapeshellcmd($_GET["pattern"]));' => true,
            '<?php exec("grep " . escapeshellarg($_GET["pattern"]));' => false,
            '<?php exec(escapeshellarg($_GET["cmd"]));' => true,
            '<?php exec(" " . escapeshellarg($_GET["cmd"]));' => true,
            '<?php exec("/usr/bin/" . escapeshellarg($_GET["cmd"]));' => true,
            '<?php exec("grep " . escapeshellarg($_GET["pattern"]) . " --color");' => false,
            '<?php exec(escapeshellcmd($_GET["cmd"]));' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'process.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO proceso argv: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}



function comprobarMassAssignmentLaravel(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-laravel-mass-' . bin2hex(random_bytes(6));
    $modelos = $directorio . '/app/Models';
    $controladores = $directorio . '/app/Http/Controllers';
    if (!mkdir($modelos, 0700, true) || !mkdir($controladores, 0700, true)) {
        return false;
    }

    $fuentes = [
        'SafeUser.php' => <<<'PHP'
<?php namespace App\Models; class SafeUser extends \Illuminate\Database\Eloquent\Model { protected $fillable = ['name', 'email']; }
PHP,
        'UnsafeUser.php' => <<<'PHP'
<?php namespace App\Models; class UnsafeUser extends \Illuminate\Database\Eloquent\Model { protected $fillable = ['name', 'is_admin']; }
PHP,
        'DynamicUser.php' => <<<'PHP'
<?php namespace App\Models; class DynamicUser extends \Illuminate\Database\Eloquent\Model { protected $fillable = self::CAMPOS; }
PHP,
        'DefaultUser.php' => <<<'PHP'
<?php namespace App\Models; class DefaultUser extends \Illuminate\Database\Eloquent\Model {}
PHP,
        'GuardedUser.php' => <<<'PHP'
<?php namespace App\Models; class GuardedUser extends \Illuminate\Database\Eloquent\Model { protected $guarded = ['*']; }
PHP,
        'BaseUser.php' => <<<'PHP'
<?php namespace App\Models; abstract class BaseUser extends \Illuminate\Database\Eloquent\Model { protected $fillable = ['name', 'is_admin']; }
PHP,
        'InheritedUser.php' => <<<'PHP'
<?php namespace App\Models; class InheritedUser extends BaseUser {}
PHP,
        'MassFields.php' => <<<'PHP'
<?php namespace App\Models; trait MassFields { protected $fillable = ['name', 'role']; }
PHP,
        'TraitUser.php' => <<<'PHP'
<?php namespace App\Models; class TraitUser extends \Illuminate\Database\Eloquent\Model { use MassFields; }
PHP,
        'ConflictUser.php' => <<<'PHP'
<?php namespace App\Models; class ConflictUser extends BaseUser { use MassFields; }
PHP,
        'Other.php' => <<<'PHP'
<?php namespace App\Services; class Other { public static function create(array $data): void {} }
PHP,
    ];

    foreach ($fuentes as $nombre => $fuente) {
        if (file_put_contents($modelos . '/' . $nombre, $fuente) === false) {
            return false;
        }
    }
    $fuenteControlador = <<<'PHP'
<?php
namespace App\Http\Controllers;
class TestController
{
    public function safeDefault() { $user = new \App\Models\DefaultUser(); }
    public function unsafe() { $user = new \App\Models\UnsafeUser(); }
}
PHP;
    file_put_contents($controladores . '/TestController.php', $fuenteControlador);

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::LARAVEL, null);
        $ficheros = array_map(fn (string $nombre) => 'app/Models/' . $nombre, array_keys($fuentes));
        $ficheros[] = 'app/Http/Controllers/TestController.php';
        $indice = new ScanerPhp\Analisis\IndiceMetodos($proyecto, $ficheros);
        $regla = new ScanerPhp\Reglas\Codigo\AsignacionMasiva();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php \App\Models\SafeUser::create($_POST);' => true,
            '<?php \App\Models\UnsafeUser::create($_POST);' => true,
            '<?php \App\Models\DynamicUser::create($_POST);' => true,
            '<?php \App\Models\DefaultUser::create($_POST);' => false,
            '<?php \App\Models\GuardedUser::create($_POST);' => false,
            '<?php \App\Models\InheritedUser::create($_POST);' => true,
            '<?php \App\Models\TraitUser::create($_POST);' => true,
            '<?php \App\Models\ConflictUser::create($_POST);' => true,
            '<?php \App\Services\Other::create($_POST);' => false,
            '<?php (new \App\Models\SafeUser())->forceFill($_POST);' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'app/Http/Controllers/TestController.php', $codigo, $indice);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO mass assignment Laravel: {$codigo}\n");
                return false;
            }
        }

        $codigoLocal = '<?php $user->fill($_POST);';
        $astLocal = $parser->parse($codigoLocal);
        $contextoLocal = new ScanerPhp\Analisis\Contexto($proyecto, 'app/Http/Controllers/TestController.php', $codigoLocal, $indice);
        $contextoLocal->entrarClase('App\Http\Controllers\TestController', null);
        $contextoLocal->entrarMetodo('safeDefault');
        $regla->inspeccionar($astLocal[0]->expr, $contextoLocal);
        if ($contextoLocal->hallazgos() !== []) {
            return false;
        }
        $contextoUnsafe = new ScanerPhp\Analisis\Contexto($proyecto, 'app/Http/Controllers/TestController.php', $codigoLocal, $indice);
        $contextoUnsafe->entrarClase('App\Http\Controllers\TestController', null);
        $contextoUnsafe->entrarMetodo('unsafe');
        $regla->inspeccionar($astLocal[0]->expr, $contextoUnsafe);
        if ($contextoUnsafe->hallazgos() === []) {
            return false;
        }
        return true;
    } finally {
        foreach (array_keys($fuentes) as $nombre) {
            @unlink($modelos . '/' . $nombre);
        }
        @rmdir($modelos);
        @unlink($controladores . '/TestController.php');
        @rmdir($controladores);
        @rmdir($directorio . '/app/Http');
        @rmdir($directorio . '/app');
        @rmdir($directorio);
    }
}


function comprobarSsrfTiposLocales(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-ssrf-tipos-' . bin2hex(random_bytes(6));
    $controladores = $directorio . '/app/Http/Controllers';
    if (!mkdir($controladores, 0700, true)) {
        return false;
    }

    $fuente = <<<'PHP'
<?php
namespace App\Http\Controllers;
class HttpController
{
    private \GuzzleHttp\Client $http;
    public function buscar()
    {
        $client = new \GuzzleHttp\Client();
        $client->get($_GET['url']);
        $this->http->get($_GET['url']);
    }
}
PHP;
    file_put_contents($controladores . '/HttpController.php', $fuente);

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $indice = new ScanerPhp\Analisis\IndiceMetodos($proyecto, ['app/Http/Controllers/HttpController.php']);
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $regla = new ScanerPhp\Reglas\Codigo\Ssrf();
        $codigo = '<?php $client->get($_GET["url"]);';
        $ast = $parser->parse($codigo);
        $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'app/Http/Controllers/HttpController.php', $codigo, $indice);
        $contexto->entrarClase('App\Http\Controllers\HttpController', null);
        $contexto->entrarMetodo('buscar');
        $regla->inspeccionar($ast[0]->expr, $contexto);
        if ($contexto->hallazgos() === []) {
            return false;
        }

        $codigoPropiedad = '<?php $this->http->get($_GET["url"]);';
        $astPropiedad = $parser->parse($codigoPropiedad);
        $contextoPropiedad = new ScanerPhp\Analisis\Contexto($proyecto, 'app/Http/Controllers/HttpController.php', $codigoPropiedad, $indice);
        $contextoPropiedad->entrarClase('App\Http\Controllers\HttpController', null);
        $contextoPropiedad->entrarMetodo('buscar');
        $regla->inspeccionar($astPropiedad[0]->expr, $contextoPropiedad);
        return $contextoPropiedad->hallazgos() !== [];
    } finally {
        @unlink($controladores . '/HttpController.php');
        @rmdir($controladores);
        @rmdir($directorio . '/app/Http');
        @rmdir($directorio . '/app');
        @rmdir($directorio);
    }
}


function comprobarCallbacksDinamicos(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-callbacks-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\EjecucionCodigo();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php array_reduce($values, $_GET["callback"]);' => true,
            '<?php array_reduce(callback: $_GET["callback"], array: $values);' => true,
            '<?php array_filter(callback: $_GET["callback"], array: $values);' => true,
            '<?php preg_replace_callback(callback: $_GET["callback"], pattern: "/x/", subject: $input);' => true,
            '<?php register_shutdown_function(callback: $_GET["callback"]);' => true,
            '<?php array_walk_recursive($values, $_GET["callback"]);' => true,
            '<?php preg_replace_callback("/x/", $_GET["callback"], $input);' => true,
            '<?php register_shutdown_function($_GET["callback"]);' => true,
            '<?php set_error_handler($_GET["callback"]);' => true,
            '<?php spl_autoload_register($_GET["callback"]);' => true,
            '<?php iterator_apply($iterator, $_GET["callback"]);' => true,
            '<?php ob_start($_GET["callback"]);' => true,
            '<?php array_map("strtolower", $_GET["values"]);' => false,
            '<?php array_reduce($values, fn ($a, $b) => $a + $b);' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'callback.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO callback dinámico: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarAssertPhp8(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-assert-php8-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\EjecucionCodigo();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php assert($_GET["condition"]);' => false,
            '<?php assert($_GET["condition"], $_GET["message"]);' => false,
            '<?php eval($_GET["code"]);' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'assert.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO assert PHP 8: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarDepuracionRetorno(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-debug-return-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\DepuracionOlvidada();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php print_r($secret);' => true,
            '<?php print_r($secret, true);' => false,
            '<?php print_r($secret, false);' => true,
            '<?php print_r($secret, 1);' => false,
            '<?php print_r($secret, 0);' => true,
            '<?php print_r($secret, $_GET["return"]);' => true,
            '<?php print_r(return: true, value: $secret);' => false,
            '<?php print_r(return: false, value: $secret);' => true,
            '<?php var_export(return: true, expression: $secret);' => false,
            '<?php var_export($secret, true);' => false,
            '<?php var_export($secret, false);' => true,
            '<?php var_dump($secret);' => true,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'debug.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO depuración retorno: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}


function comprobarArgumentosNombradosCriptografia(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-crypto-named-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\CriptografiaDebil();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php hash("md5", $password);' => true,
            '<?php hash(algo: "md5", data: $password);' => true,
            '<?php hash(data: $password, algo: "sha256");' => false,
            '<?php openssl_encrypt($data, "des-cbc", $password, 0, $iv);' => true,
            '<?php openssl_encrypt(cipher_algo: "des-cbc", data: $data, passphrase: $password, iv: $iv);' => true,
            '<?php openssl_encrypt(data: $data, cipher_algo: "aes-256-gcm", passphrase: $password, iv: $iv);' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'crypto.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO criptografía con argumentos nombrados: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}

function comprobarArgumentosNombradosRedireccion(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-redirect-named-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $proyecto = new ScanerPhp\Nucleo\Proyecto($directorio, ScanerPhp\Nucleo\TipoFramework::DESCONOCIDO, null);
        $regla = new ScanerPhp\Reglas\Codigo\RedireccionAbierta();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $casos = [
            '<?php header("Location: " . $_GET["url"]);' => true,
            '<?php header(replace: false, header: "Location: " . $_GET["url"]);' => true,
            '<?php header(header: "X-Test: " . $_GET["value"]);' => false,
        ];

        foreach ($casos as $codigo => $esperado) {
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'redirect.php', $codigo);
            $regla->inspeccionar($ast[0]->expr, $contexto);
            if (($contexto->hallazgos() !== []) !== $esperado) {
                fwrite(STDERR, "FALLO redirección con argumentos nombrados: {$codigo}\n");
                return false;
            }
        }
        return true;
    } finally {
        @rmdir($directorio);
    }
}
