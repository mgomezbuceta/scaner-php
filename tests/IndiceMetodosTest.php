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
namespace App\Services {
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
}

namespace App\Controllers {
    use App\Services\ServicioIndice as Servicio;

    class ControladorIndice
    {
        public function __construct(private Servicio $servicio)
        {
        }

        public function ejecutar($valor)
        {
            return $this->servicio->reenviar($valor);
        }
    }
}
PHP;
        if (file_put_contents($directorio . '/Servicio.php', $codigo) === false) {
            return false;
        }
        $proyecto = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        $indice = new IndiceMetodos($proyecto, ['Servicio.php']);

        $paso = $indice->obtener('App\Services\ServicioIndice', 'reenviar');
        $fuente = $indice->obtener('App\Services\ServicioIndice', 'leerEntrada');
        $constante = $indice->obtener('App\Services\ServicioIndice', 'devolverConstante');
        $tipoServicio = $indice->tipoPropiedad('App\Controllers\ControladorIndice', 'servicio');

        $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
        $resolutor = new \PhpParser\NodeTraverser();
        $resolutor->addVisitor(new \PhpParser\NodeVisitor\NameResolver());
        $astResuelto = $resolutor->traverse($ast);
        $nodosClase = (new NodeFinder())->findInstanceOf($astResuelto, \PhpParser\Node\Stmt\Class_::class);
        $llamada = (new NodeFinder())->findFirstInstanceOf($ast, Expr\MethodCall::class);
        $alcances = new Alcances();
        $alcances->asignar('valor', Nivel::CONTAMINADO);
        $clasificador = new Clasificador($alcances, $indice);
        $clasificador->establecerClaseActual('App\Controllers\ControladorIndice');
        $nivelLlamada = $llamada === null ? Nivel::DESCONOCIDO : $clasificador->nivel($llamada);

        $correcto = $paso === ['parametros' => [0], 'fuente' => false]
            && $fuente === ['parametros' => [], 'fuente' => true]
            && $constante === ['parametros' => [], 'fuente' => false]
            && $tipoServicio === 'App\Services\ServicioIndice'
            && $nivelLlamada === Nivel::CONTAMINADO;
        if (!$correcto) {
            fwrite(STDERR, var_export(compact('paso', 'fuente', 'constante', 'tipoServicio', 'nivelLlamada'), true) . PHP_EOL);
            fwrite(STDERR, var_export(array_map(fn ($n) => [$n->getAttribute('namespacedName'), $n->name?->getAttribute('namespacedName'), $n->name?->toString()], $nodosClase), true) . PHP_EOL);
        }
        return $correcto;
    } finally {
        @unlink($directorio . '/Servicio.php');
        @rmdir($directorio);
    }
}
