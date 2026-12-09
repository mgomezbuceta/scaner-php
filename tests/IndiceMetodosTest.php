<?php
declare(strict_types=1);

use PhpParser\NodeFinder;
use PhpParser\Node\Expr;
use PhpParser\ParserFactory;
use ScanerPhp\Analisis\Alcances;
use ScanerPhp\Analisis\Clasificador;
use ScanerPhp\Analisis\IndiceMetodos;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\TipoFramework;

/** Comprueba que el índice sigue parámetros a través de variables locales y detecta fuentes. */
function comprobarIndiceInterprocedimental(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-indice-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $codigo = <<<'PHP'
<?php
class ServicioIndice
{
    public function reenviar($entrada)
    {
        $local = $entrada;
        return trim($local);
    }

    public function leerEntrada()
    {
        return $_GET['q'] ?? '';
    }

    public function devolverConstante()
    {
        return 'fijo';
    }
}

class ControladorIndice
{
    public function __construct(private ServicioIndice $servicio)
    {
    }

    public function ejecutar($valor)
    {
        return $this->servicio->reenviar($valor);
    }
}
PHP;
        if (file_put_contents($directorio . '/Servicio.php', $codigo) === false) {
            return false;
        }
        $proyecto = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        $indice = new IndiceMetodos($proyecto, ['Servicio.php']);

        $paso = $indice->obtener('ServicioIndice', 'reenviar');
        $fuente = $indice->obtener('ServicioIndice', 'leerEntrada');
        $constante = $indice->obtener('ServicioIndice', 'devolverConstante');
        $tipoServicio = $indice->tipoPropiedad('ControladorIndice', 'servicio');

        $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
        $llamada = (new NodeFinder())->findFirstInstanceOf($ast, Expr\\MethodCall::class);
        $alcances = new Alcances();
        $alcances->asignar('valor', Nivel::CONTAMINADO);
        $clasificador = new Clasificador($alcances, $indice);
        $clasificador->establecerClaseActual('ControladorIndice');
        $nivelLlamada = $llamada === null ? Nivel::DESCONOCIDO : $clasificador->nivel($llamada);

        return $paso === ['parametros' => [0], 'fuente' => false]
            && $fuente === ['parametros' => [], 'fuente' => true]
            && $constante === ['parametros' => [], 'fuente' => false]
            && $tipoServicio === 'ServicioIndice'
            && $nivelLlamada === Nivel::CONTAMINADO;
    } finally {
        @unlink($directorio . '/Servicio.php');
        @rmdir($directorio);
    }
}
