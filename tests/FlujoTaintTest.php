<?php
declare(strict_types=1);

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeVisitorAbstract;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\IndiceMetodos;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Analisis\Visitante;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\TipoFramework;

/** Obtiene el nivel de una variable justo al llegar a sink() en el código analizado. */
function nivelVariableEnSink(string $codigo): ?Nivel
{
    $directorio = sys_get_temp_dir() . '/scaner-flujo-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return null;
    }

    try {
        $proyecto = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        $contexto = new Contexto($proyecto, 'flujo.php', $codigo);
        $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
        if ($ast === null) {
            return null;
        }

        $observador = new class($contexto) extends NodeVisitorAbstract {
            public ?Nivel $nivel = null;

            public function __construct(private readonly Contexto $contexto)
            {
            }

            public function enterNode(Node $nodo)
            {
                if ($nodo instanceof Expr\FuncCall
                    && $nodo->name instanceof Node\Name
                    && $nodo->name->toString() === 'sink') {
                    $this->nivel = $this->contexto->alcances->nivelDe('valor');
                }
                return null;
            }
        };

        $traverser = new NodeTraverser();
        $traverser->addVisitor(new Visitante($contexto, []));
        $traverser->addVisitor($observador);
        $traverser->traverse($ast);
        return $observador->nivel;
    } finally {
        @rmdir($directorio);
    }
}

/** Obtiene el nivel del primer argumento de sink(), incluyendo expresiones de propiedades. */
function nivelArgumentoEnSink(string $codigo): ?Nivel
{
    $directorio = sys_get_temp_dir() . '/scaner-prop-' . bin2hex(random_bytes(6));
    if (!mkdir($directorio, 0700, true)) {
        return null;
    }

    try {
        $proyecto = new Proyecto($directorio, TipoFramework::DESCONOCIDO, null);
        if (file_put_contents($directorio . '/propiedades.php', $codigo) === false) {
            return null;
        }
        $indice = new IndiceMetodos($proyecto, ['propiedades.php']);
        $contexto = new Contexto($proyecto, 'propiedades.php', $codigo, $indice);
        $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
        if ($ast === null) {
            return null;
        }

        $observador = new class($contexto) extends NodeVisitorAbstract {
            public ?Nivel $nivel = null;

            public function __construct(private readonly Contexto $contexto)
            {
            }

            public function enterNode(Node $nodo)
            {
                if ($nodo instanceof Expr\FuncCall
                    && $nodo->name instanceof Node\Name
                    && $nodo->name->toString() === 'sink') {
                    $this->nivel = $this->contexto->nivel($nodo->args[0]->value ?? null);
                }
                return null;
            }
        };

        $resolutor = new NodeTraverser();
        $resolutor->addVisitor(new NameResolver(null, ['replaceNodes' => false]));
        $ast = $resolutor->traverse($ast);

        $traverser = new NodeTraverser();
        $traverser->addVisitor(new Visitante($contexto, []));
        $traverser->addVisitor($observador);
        $traverser->traverse($ast);
        return $observador->nivel;
    } finally {
        @unlink($directorio . '/propiedades.php');
        @rmdir($directorio);
    }
}

/** Regresión de unión de ramas y reasignaciones posteriores. */
function comprobarFlujoCondicionalTaint(): array
{
    $conElse = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion) {
        $valor = $_GET['q'];
    } else {
        $valor = 'tambien fijo';
    }
    sink($valor);
}
PHP;
    $sinElse = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion) {
        $valor = $_GET['q'];
    }
    sink($valor);
}
PHP;
    $ramasSeguras = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion) {
        $valor = 'otro fijo';
    } else {
        $valor = 'tercer fijo';
    }
    sink($valor);
}
PHP;
    $reasignacionSegura = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = $_GET['q'];
    if ($condicion) {
        $valor = 'rama fija';
    } else {
        $valor = 'otra fija';
    }
    $valor = 'valor fijo final';
    sink($valor);
}
PHP;
    $elseif = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion === 1) {
        $valor = 'primera rama';
    } elseif ($condicion === 2) {
        $valor = $_GET['q'];
    } else {
        $valor = 'ultima rama';
    }
    sink($valor);
}
PHP;
    $efectoCondicion = <<<'PHP'
<?php
function prueba() {
    if (($valor = $_GET['q'])) {
        $valor = 'valor fijo';
    }
    sink($valor);
}
PHP;
    $switch = <<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    switch ($opcion) {
        case 1:
            $valor = $_GET['q'];
            break;
        case 2:
            sink($valor);
            break;
        default:
            $valor = 'otro fijo';
    }
    sink($valor);
}
PHP;
    $asignacionCompuesta = <<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    $valor |= $_GET['q'];
    sink($valor);
}
PHP;
    $ternario = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    $condicion ? ($valor = $_GET['q']) : ($valor = 'seguro');
    sink($valor);
}
PHP;
    $ternarioAnidado = <<<'PHP'
<?php
function prueba($a, $b) {
    $valor = 'fijo';
    $a ? ($b ? ($valor = $_GET['q']) : ($valor = 'seguro')) : ($valor = 'tambien seguro');
    sink($valor);
}
PHP;
    $ternarioAbreviado = <<<'PHP'
<?php
function prueba() {
    $valor = $_GET['q'];
    $valor ?: ($valor = 'seguro');
    sink($valor);
}
PHP;
    $coalesce = <<<'PHP'
<?php
function prueba($opcional) {
    $valor = $_GET['q'];
    $opcional ?? ($valor = 'seguro');
    sink($valor);
}
PHP;
    $cortocircuitoAnd = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = $_GET['q'];
    $condicion && ($valor = 'seguro');
    sink($valor);
}
PHP;
    $cortocircuitoOr = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = $_GET['q'];
    $condicion || ($valor = 'seguro');
    sink($valor);
}
PHP;
    $matchRamasSeguras = <<<'PHP'
<?php
function prueba($opcion) {
    $valor = $_GET['q'];
    match ($opcion) {
        1 => ($valor = 'seguro'),
        default => ($valor = 'tambien seguro'),
    };
    sink($valor);
}
PHP;
    $matchRamaContaminada = <<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    match ($opcion) {
        1 => ($valor = $_GET['q']),
        default => ($valor = 'seguro'),
    };
    sink($valor);
}
PHP;
    $matchEfectoCondicion = <<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    match ($opcion) {
        ($valor = $_GET['q']) => 'uno',
        default => sink($valor),
    };
    sink($valor);
}
PHP;

    $while = <<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    while ($condicion) {
        $valor = $_GET['q'];
        $condicion = false;
    }
    sink($valor);
}
PHP;
    $for = <<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    for ($i = 0; $i < 1; $i++) {
        $valor = $_GET['q'];
    }
    sink($valor);
}
PHP;
    $foreach = <<<'PHP'
<?php
function prueba($datos) {
    $valor = 'fijo';
    foreach ($datos as $dato) {
        $valor = $_GET['q'];
    }
    sink($valor);
}
PHP;
    $doWhile = <<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    do {
        $valor = $_GET['q'];
    } while (false);
    sink($valor);
}
PHP;
    $whileIteraciones = <<<'PHP'
<?php
function prueba($condicion) {
    $a = 'fijo';
    $b = 'fijo';
    while ($condicion) {
        $a = $b;
        $b = $_GET['q'];
        $condicion = false;
    }
    $valor = $a;
    sink($valor);
}
PHP;
    $forIteraciones = <<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b = 'fijo';
    for ($i = 0; $i < 2; $i++) {
        $a = $b;
        $b = $_GET['q'];
    }
    $valor = $a;
    sink($valor);
}
PHP;

    $closureReferencia = <<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    $cierre = function () use (&$valor) {
        $valor = $_GET['q'];
    };
    $cierre();
    sink($valor);
}
PHP;

    $comprobaciones = [
        'conElse' => nivelVariableEnSink($conElse) === Nivel::CONTAMINADO,
        'sinElse' => nivelVariableEnSink($sinElse) === Nivel::CONTAMINADO,
        'ramasSeguras' => nivelVariableEnSink($ramasSeguras) === Nivel::SEGURO,
        'reasignacionSegura' => nivelVariableEnSink($reasignacionSegura) === Nivel::SEGURO,
        'elseif' => nivelVariableEnSink($elseif) === Nivel::CONTAMINADO,
        'efectoCondicion' => nivelVariableEnSink($efectoCondicion) === Nivel::CONTAMINADO,
        'switch' => nivelVariableEnSink($switch) === Nivel::CONTAMINADO,
        'asignacionCompuesta' => nivelVariableEnSink($asignacionCompuesta) === Nivel::CONTAMINADO,
        'ternario' => nivelVariableEnSink($ternario) === Nivel::CONTAMINADO,
        'ternarioAnidado' => nivelVariableEnSink($ternarioAnidado) === Nivel::CONTAMINADO,
        'ternarioAbreviado' => nivelVariableEnSink($ternarioAbreviado) === Nivel::CONTAMINADO,
        'coalesce' => nivelVariableEnSink($coalesce) === Nivel::CONTAMINADO,
        'cortocircuitoAnd' => nivelVariableEnSink($cortocircuitoAnd) === Nivel::CONTAMINADO,
        'cortocircuitoOr' => nivelVariableEnSink($cortocircuitoOr) === Nivel::CONTAMINADO,
        'matchRamasSeguras' => nivelVariableEnSink($matchRamasSeguras) === Nivel::SEGURO,
        'matchRamaContaminada' => nivelVariableEnSink($matchRamaContaminada) === Nivel::CONTAMINADO,
        'matchEfectoCondicion' => nivelVariableEnSink($matchEfectoCondicion) === Nivel::CONTAMINADO,
        'while' => nivelVariableEnSink($while) === Nivel::CONTAMINADO,
        'for' => nivelVariableEnSink($for) === Nivel::CONTAMINADO,
        'foreach' => nivelVariableEnSink($foreach) === Nivel::CONTAMINADO,
        'doWhile' => nivelVariableEnSink($doWhile) === Nivel::CONTAMINADO,
        'whileIteraciones' => nivelVariableEnSink($whileIteraciones) === Nivel::CONTAMINADO,
        'forIteraciones' => nivelVariableEnSink($forIteraciones) === Nivel::CONTAMINADO,
        'returnEnRamaNoContaminaContinuacion' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion) {
        $valor = $_GET['q'];
        return;
    }
    sink($valor);
}
PHP) === Nivel::SEGURO,
        'throwEnRamaNoContaminaContinuacion' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    if ($condicion) {
        $valor = $_GET['q'];
        throw new RuntimeException();
    }
    sink($valor);
}
PHP) === Nivel::SEGURO,
        'returnEnTodasLasSubramas' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba($a, $b) {
    $valor = 'fijo';
    if ($a) {
        if ($b) {
            $valor = $_GET['q'];
            return;
        } else {
            throw new RuntimeException();
        }
    }
    sink($valor);
}
PHP) === Nivel::SEGURO,
        'breakNoOcultaTaint' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    while (true) {
        $valor = $_GET['q'];
        break;
        $valor = 'reasignacion inalcanzable';
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'continueNoOcultaTaint' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    while ($condicion) {
        $valor = $_GET['q'];
        continue;
        $valor = 'reasignacion inalcanzable';
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'breakEnSwitchNoSaleDelBucle' => nivelVariableEnSink(<<<'PHP'
<?php
function prueba($condicion, $opcion) {
    $valor = 'fijo';
    while ($condicion) {
        switch ($opcion) {
            case 1:
                break;
        }
        $valor = 'sigue siendo seguro';
    }
    sink($valor);
}
PHP) === Nivel::SEGURO,
        'propiedadEntreMetodos' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    private $valor;
    public function guardar() { $this->valor = $_GET['q']; }
    public function usar() { sink($this->valor); }
}
PHP) === Nivel::CONTAMINADO,
        'propiedadSobrescrita' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    private $valor;
    public function guardar() { $this->valor = $_GET['q']; }
    public function limpiar() { $this->valor = 'fijo'; }
    public function usar() { sink($this->valor); }
}
PHP) === Nivel::CONTAMINADO, // el orden de declaración no garantiza que limpiar() se ejecute antes
        'propiedadOrden' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    private $valor;
    public function usar() { sink($this->valor); }
    public function guardar() { $this->valor = $_GET['q']; }
}
PHP) === Nivel::CONTAMINADO,
        'propiedadArray' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    private $datos = [];
    public function guardar() { $this->datos['q'] = $_GET['q']; }
    public function usar() { sink($this->datos); }
}
PHP) === Nivel::CONTAMINADO,
        'instanciasSeparadas' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $a = new Caja();
    $b = new Caja();
    $b->valor = 'fijo';
    $a->valor = $_GET['q'];
    sink($b->valor);
}
PHP) === Nivel::SEGURO,
        'referenciaPropiedadContaminaAlias' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $caja = new Caja();
    $ref =& $caja->valor;
    $caja->valor = $_GET['q'];
    sink($ref);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaPropiedadLimpiaAlmacenamiento' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $caja = new Caja();
    $caja->valor = $_GET['q'];
    $ref =& $caja->valor;
    $ref = 'fijo';
    sink($caja->valor);
}
PHP) === Nivel::SEGURO,
        'referenciaArrayContaminaAlias' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $datos = ['q' => 'fijo'];
    $ref =& $datos['q'];
    $datos['q'] = $_GET['q'];
    sink($ref);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaArrayLimpiaDimensión' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $datos = ['q' => $_GET['q']];
    $ref =& $datos['q'];
    $ref = 'fijo';
    sink($datos['q']);
}
PHP) === Nivel::SEGURO,
        'referenciaArrayIndiceDinamicoConservadora' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($indice, $otro) {
    $datos = ['q' => 'fijo', 'r' => 'fijo'];
    $ref =& $datos[$indice];
    $datos[$otro] = $_GET['q'];
    sink($ref);
}
PHP) === Nivel::CONTAMINADO,
        'efectoFuncionParametroPorReferencia' => nivelArgumentoEnSink(<<<'PHP'
<?php
function contaminar(&$valor) {
    $valor = $_GET['q'];
}
function probar() {
    $valor = 'fijo';
    contaminar($valor);
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'efectoFuncionPropiedadParametro' => nivelArgumentoEnSink(<<<'PHP'
<?php
function mutar($objeto) {
    $objeto->valor = $_GET['q'];
}
function probar() {
    $caja = new stdClass();
    mutar($caja);
    sink($caja->valor);
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoPropiedadParametro' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function contaminar($objeto) {
        $objeto->valor = $_GET['q'];
    }
    public function probar() {
        $caja = new stdClass();
        $this->contaminar($caja);
        sink($caja->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoReceptorTipadoLocal' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Mutador {
    public function contaminar($objeto) {
        $objeto->valor = $_GET['q'];
    }
}
class Servicio {
    public function probar() {
        $mutador = new Mutador();
        $caja = new stdClass();
        $mutador->contaminar($caja);
        sink($caja->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoHeredadoPropiedadParametro' => nivelArgumentoEnSink(<<<'PHP'
<?php
class BaseServicio {
    public function contaminar($objeto) {
        $objeto->valor = $_GET['q'];
    }
}
class Servicio extends BaseServicio {
    public function probar() {
        $caja = new stdClass();
        $this->contaminar($caja);
        sink($caja->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoPropiedadParametroDependiente' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function asignar($objeto, $valor) {
        $objeto->valor = $valor;
    }
    public function probar() {
        $caja = new stdClass();
        $valor = $_GET['q'];
        $this->asignar($caja, $valor);
        sink($caja->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoParametroPorReferencia' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function contaminar(&$valor) {
        $valor = $_GET['q'];
    }
    public function probar() {
        $valor = 'fijo';
        $this->contaminar($valor);
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoParametroPorReferenciaConcat' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function concatenar(&$valor) {
        $valor .= $_GET['q'];
    }
    public function probar() {
        $valor = 'fijo';
        $this->concatenar($valor);
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoPropiedadParametroConcat' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function concatenar($objeto) {
        $objeto->valor .= $_GET['q'];
    }
    public function probar() {
        $caja = new stdClass();
        $this->concatenar($caja);
        sink($caja->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoMetodoParametroPorReferenciaDependiente' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Servicio {
    public function copiar(&$destino, $origen) {
        $destino = $origen;
    }
    public function probar() {
        $destino = 'fijo';
        $origen = $_GET['q'];
        $this->copiar($destino, $origen);
        sink($destino);
    }
}
PHP) === Nivel::CONTAMINADO,
        'aliasObjeto' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $a = new Caja();
    $b = $a;
    $a->valor = $_GET['q'];
    sink($b->valor);
}
PHP) === Nivel::CONTAMINADO,
        'aliasObjetoArray' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $a = new Caja();
    $b = $a;
    $a->datos['q'] = $_GET['q'];
    sink($b->datos);
}
PHP) === Nivel::CONTAMINADO,
        'aliasPerdidoTrasReasignacion' => nivelArgumentoEnSink(<<<'PHP'
<?php
class Caja {}
function prueba() {
    $a = new Caja();
    $b = $a;
    $a = 'texto';
    $b->valor = $_GET['q'];
    sink($a);
}
PHP) === Nivel::SEGURO,
        'closureReferencia' => nivelVariableEnSink($closureReferencia) === Nivel::CONTAMINADO,
        'aliasReferenciaSobreviveClosure' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b = 'fijo';
    $cierre = function () use (&$a, &$b) {
        $b =& $a;
    };
    $cierre();
    $a = $_GET['q'];
    sink($b);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaContaminaAlias' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b =& $a;
    $a = $_GET['q'];
    sink($b);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaLimpiaAlias' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = $_GET['q'];
    $b =& $a;
    $b = 'fijo';
    sink($a);
}
PHP) === Nivel::SEGURO,
        'referenciaTransitiva' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b =& $a;
    $c =& $b;
    $c = $_GET['q'];
    sink($a);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaSeDesenlaza' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b =& $a;
    $c = 'seguro';
    $a =& $c;
    $b = $_GET['q'];
    sink($a);
}
PHP) === Nivel::SEGURO,
        'referenciaGrupoAnteriorSeConserva' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $a = 'fijo';
    $b =& $a;
    $c = 'seguro';
    $a =& $c;
    $b = $_GET['q'];
    sink($b);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaPosibleTrasFusion' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($condicion) {
    $a = 'fijo';
    $b = 'fijo';
    if ($condicion) {
        $b =& $a;
    }
    $a = $_GET['q'];
    sink($b);
}
PHP) === Nivel::CONTAMINADO,
        'tryNoSeOcultaPorCatchSeguro' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    try {
        $valor = $_GET['q'];
    } catch (Throwable $e) {
        $valor = 'seguro';
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'catchPuedeContaminar' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($condicion) {
    $valor = 'fijo';
    try {
        if ($condicion) {
            throw new RuntimeException();
        }
    } catch (Throwable $e) {
        $valor = $_GET['q'];
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'catchHeredaEscriturasPreviasAlThrow' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    try {
        $valor = $_GET['q'];
        throw new RuntimeException();
    } catch (Throwable $e) {
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'breakSwitchNoPermiteSobrescrituraInalcanzable' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    switch ($opcion) {
        case 1:
            $valor = $_GET['q'];
            break;
            $valor = 'reasignacion inalcanzable';
        default:
            $valor = 'seguro';
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'continueEnSwitchEsSalidaDelSwitch' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($condicion, $opcion) {
    $valor = 'fijo';
    while ($condicion) {
        switch ($opcion) {
            case 1:
                $valor = $_GET['q'];
                continue;
                $valor = 'reasignacion inalcanzable';
            default:
                $valor = 'seguro';
        }
        $condicion = false;
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'breakDosSaleDelBucleExterior' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    while (true) {
        switch ($opcion) {
            case 1:
                $valor = $_GET['q'];
                break 2;
            default:
                $valor = 'seguro';
        }
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'breakSwitchNoContaminaTrasElSwitch' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba($opcion) {
    $valor = 'fijo';
    while (true) {
        switch ($opcion) {
            case 1:
                break;
            default:
                break;
        }
        $valor = 'seguro';
        break;
    }
    sink($valor);
}
PHP) === Nivel::SEGURO,
        'efectoFuncionAliasReferencia' => nivelArgumentoEnSink(<<<'PHP'
<?php
function enlazar(&$destino, &$origen) {
    $destino =& $origen;
}
function probar() {
    $origen = $_GET['q'];
    $valor = 'fijo';
    enlazar($valor, $origen);
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'llamadaFuncionDinamicaContaminaArgumentos' => nivelArgumentoEnSink(<<<'PHP'
<?php
function probar() {
    $valor = 'fijo';
    $callable = 'mutar';
    $callable($valor);
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'llamadaEstaticoDinamicaContaminaArgumentos' => nivelArgumentoEnSink(<<<'PHP'
<?php
function probar() {
    $valor = 'fijo';
    $clase = 'Servicio';
    $clase::ejecutar($valor);
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'llamadaMetodoDinamicaContaminaPropiedades' => nivelArgumentoEnSink(<<<'PHP'
<?php
class ServicioDinamico {
    public function probar() {
        $objeto = new stdClass();
        $objeto->valor = 'fijo';
        $metodo = 'desconocido';
        $objeto->$metodo();
        sink($objeto->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'llamadaMetodoDinamicaContaminaArgumentos' => nivelArgumentoEnSink(<<<'PHP'
<?php
class ServicioDinamico {
    public function probar() {
        $valor = 'fijo';
        $metodo = 'mutar';
        $this->$metodo($valor);
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoPropiedadMetodoHeredado' => nivelArgumentoEnSink(<<<'PHP'
<?php
class BaseMutador {
    public function contaminar($objeto) {
        $objeto->valor = $_GET['q'];
    }
}
class ServicioHijo extends BaseMutador {
    public function probar() {
        $objeto = new stdClass();
        $objeto->valor = 'fijo';
        $this->contaminar($objeto);
        sink($objeto->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoPropiedadMetodoTrait' => nivelArgumentoEnSink(<<<'PHP'
<?php
trait TraitMutador {
    public function contaminar($objeto) {
        $objeto->valor = $_GET['q'];
    }
}
class ServicioConTrait {
    use TraitMutador;
    public function probar() {
        $objeto = new stdClass();
        $objeto->valor = 'fijo';
        $this->contaminar($objeto);
        sink($objeto->valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'referenciaRetornadaPorFuncion' => nivelArgumentoEnSink(<<<'PHP'
<?php
function &referencia(&$valor) {
    return $valor;
}
function probar() {
    $origen = 'fijo';
    $alias =& referencia($origen);
    $alias = $_GET['q'];
    sink($origen);
}
PHP) === Nivel::CONTAMINADO,
        'referenciaRetornadaPorMetodo' => nivelArgumentoEnSink(<<<'PHP'
<?php
class ServicioReferencia {
    public function &referencia(&$valor) {
        return $valor;
    }
    public function probar() {
        $origen = 'fijo';
        $alias =& $this->referencia($origen);
        $alias = $_GET['q'];
        sink($origen);
    }
}
PHP) === Nivel::CONTAMINADO,
        'retornoFuncionGlobalContaminado' => nivelArgumentoEnSink(<<<'PHP'
<?php
function leerEntrada() {
    return $_GET['q'];
}
function probar() {
    $valor = leerEntrada();
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'retornoFuncionNamespaceContaminado' => nivelArgumentoEnSink(<<<'PHP'
<?php
namespace Aplicacion\Servicios;
function leerEntrada() {
    return $_GET['q'];
}
function probar() {
    $valor = leerEntrada();
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'retornoFuncionGlobalFallbackNamespace' => nivelArgumentoEnSink(<<<'PHP'
<?php
namespace {
    function leerEntradaGlobal() {
        return $_GET['q'];
    }
}
namespace Aplicacion\Servicios {
    function probar() {
        $valor = leerEntradaGlobal();
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoFuncionNamespaceLocal' => nivelArgumentoEnSink(<<<'PHP'
<?php
namespace Aplicacion\Servicios;
function mutar(&$valor) {
    $valor = $_GET['q'];
}
function probar() {
    $valor = 'fijo';
    mutar($valor);
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
        'efectoFuncionNamespaceImportada' => nivelArgumentoEnSink(<<<'PHP'
<?php
namespace Aplicacion\Servicios {
    function mutar(&$valor) {
        $valor = $_GET['q'];
    }
}
namespace Aplicacion\Controladores {
    use function Aplicacion\Servicios\mutar as contaminar;
    function probar() {
        $valor = 'fijo';
        contaminar($valor);
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'efectoFuncionNamespaceCalificada' => nivelArgumentoEnSink(<<<'PHP'
<?php
namespace Aplicacion\Servicios {
    function mutar(&$valor) {
        $valor = $_GET['q'];
    }
}
namespace Aplicacion\Controladores {
    function probar() {
        $valor = 'fijo';
        \Aplicacion\Servicios\mutar($valor);
        sink($valor);
    }
}
PHP) === Nivel::CONTAMINADO,
        'finallyConservaTaintDeTry' => nivelArgumentoEnSink(<<<'PHP'
<?php
function prueba() {
    $valor = 'fijo';
    try {
        $valor = $_GET['q'];
    } finally {
        $otra = 'segura';
    }
    sink($valor);
}
PHP) === Nivel::CONTAMINADO,
    ];

    return $comprobaciones;
}
