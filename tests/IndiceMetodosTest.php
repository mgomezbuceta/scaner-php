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

/** Comprueba resúmenes parámetro-retorno, fuentes y servicios con propiedades tipadas. */
function comprobarIndiceInterprocedimental(): bool
{
    $directorio = sys_get_temp_dir() . '/scaner-indice-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return false;
    }

    try {
        $codigo = <<<'PHP'
<?php
namespace App\Contracts;

interface ServicioContrato
{
    public function reenviar($entrada);
}

interface CakeServicioContrato
{
    public function reenviar($entrada);
}

namespace App\Traits;

trait Reenvio
{
    public function reenviar($entrada)
    {
        $local = $entrada;
        return trim($local);
    }
}

namespace App\Base;

class ServicioBase
{
    public function heredar($dato)
    {
        $local = $dato;
        return $local;
    }
}

namespace App\Services;

use App\Base\ServicioBase;
use App\Contracts\ServicioContrato;
use App\Traits\Reenvio;

class ServicioIndice extends ServicioBase implements ServicioContrato
{
    use Reenvio;

    public function leerEntrada()
    {
        return $_GET['q'] ?? '';
    }

    public function devolverConstante()
    {
        return 'fijo';
    }
}

namespace App\Services;

class ServicioAlternativo implements \App\Contracts\ServicioContrato
{
    public function reenviar($entrada)
    {
        return 'respuesta fija';
    }
}

class CakeServicioIndice implements \App\Contracts\CakeServicioContrato
{
    public function reenviar($entrada)
    {
        $local = $entrada;
        return $local;
    }
}

class CakeServicioAlternativo implements \App\Contracts\CakeServicioContrato
{
    public function reenviar($entrada)
    {
        return 'respuesta fija';
    }
}

namespace App\Providers;

use App\Contracts\ServicioContrato;
use App\Services\ServicioIndice;

class AppServiceProvider
{
    public function register()
    {
        $this->app->bind(ServicioContrato::class, ServicioIndice::class);
    }

    public function services($container)
    {
        $container->add(\App\Contracts\CakeServicioContrato::class, \App\Services\CakeServicioIndice::class);
    }
}

namespace App\Http\Controllers;

use App\Contracts\ServicioContrato as Servicio;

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
PHP;
        if (file_put_contents($directorio . '/Servicio.php', $codigo) === false) {
            return false;
        }
        $proyecto = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        $indice = new IndiceMetodos($proyecto, ['Servicio.php']);

        $paso = $indice->obtener('App\\Contracts\\ServicioContrato', 'reenviar');
        $cakeBinding = $indice->obtener('App\\Contracts\\CakeServicioContrato', 'reenviar');
        $fuente = $indice->obtener('App\\Services\\ServicioIndice', 'leerEntrada');
        $constante = $indice->obtener('App\\Services\\ServicioIndice', 'devolverConstante');
        $heredado = $indice->obtener('App\\Services\\ServicioIndice', 'heredar');
        $tipoServicio = $indice->tipoPropiedad('App\\Http\\Controllers\\ControladorIndice', 'servicio');

        $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
        $llamada = (new NodeFinder())->findFirst($ast, static fn ($n) => $n instanceof Expr\MethodCall
            && $n->name instanceof \PhpParser\Node\Identifier
            && $n->name->toString() === 'reenviar');
        $alcances = new Alcances();
        $alcances->asignar('valor', Nivel::CONTAMINADO);
        $clasificador = new Clasificador($alcances, $indice);
        $clasificador->establecerClaseActual('App\\Http\\Controllers\\ControladorIndice');
        $nivelLlamada = $llamada === null ? Nivel::DESCONOCIDO : $clasificador->nivel($llamada);

        $correcto = $paso === ['parametros' => [0], 'fuente' => false]
            && $cakeBinding === ['parametros' => [0], 'fuente' => false]
            && $fuente === ['parametros' => [], 'fuente' => true]
            && $constante === ['parametros' => [], 'fuente' => false]
            && $heredado === ['parametros' => [0], 'fuente' => false]
            && $tipoServicio === 'App\\Contracts\\ServicioContrato'
            && $nivelLlamada === Nivel::CONTAMINADO;
        return $correcto;
    } finally {
        @unlink($directorio . '/Servicio.php');
        @rmdir($directorio);
    }
}
