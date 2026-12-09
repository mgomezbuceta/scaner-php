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
            'strip_tags' => true,
            'json_encode' => true,
            'urlencode' => true,
            'rawurlencode' => true,
            'date' => true,
            'nl2br_h' => true,
            'h' => false,
            'e' => false,
            'htmlspecialchars' => false,
            'htmlentities' => false,
            'csrf_token' => false,
        ];

        foreach ($casos as $funcion => $debeDetectar) {
            $codigo = $funcion === 'date'
                ? "<?php echo date('Y', \$_GET['q']);"
                : "<?php echo {$funcion}(\$_GET['q']);";
            $ast = $parser->parse($codigo);
            $contexto = new ScanerPhp\Analisis\Contexto($proyecto, 'salida.php', $codigo);
            (new ScanerPhp\Reglas\Codigo\XssSalida())->inspeccionar($ast[0], $contexto);
            $detectado = $contexto->hallazgos() !== [];
            if ($detectado !== $debeDetectar) {
                fwrite(STDERR, "FALLO XSS: {$funcion}, esperado=" . ($debeDetectar ? 'hallazgo' : 'seguro') . "\n");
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

        $codigoVariable = '<?php $sql = $_GET["sql"]; $pdo->execute($sql);';
        $astVariable = $parser->parse($codigoVariable);
        $contextoVariable = new ScanerPhp\Analisis\Contexto($proyecto, 'consulta.php', $codigoVariable);
        $contextoVariable->alcances->asignar('sql', Nivel::CONTAMINADO);
        $regla->inspeccionar($astVariable[0]->expr->expr, $contextoVariable);
        return $contextoVariable->hallazgos() !== [];
    } finally {
        @rmdir($directorio);
    }
}
