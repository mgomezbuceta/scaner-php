<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\ParserFactory;
use ScanerPhp\Nucleo\Proyecto;

/**
 * Índice conservador de dependencias parámetro-retorno por clase y método.
 *
 * Resuelve nombres cualificados, herencia simple, traits y contratos con una única
 * implementación local. No intenta resolver despacho dinámico ni contenedores DI.
 */
final class IndiceMetodos
{
    /** @var array<string,array<string,array{parametros:list<int>,fuente:bool}>> */
    private array $metodos = [];

    /** @var array<string,array{parametros:list<int>,fuente:bool}> */
    private array $funciones = [];

    /** @var array<string,array<int,array<string,array{fuente:bool,parametros:list<int>}>>> */
    private array $efectosPropiedadesFunciones = [];

    /** @var array<string,array<int,array{fuente:bool,parametros:list<int>}>> */
    private array $efectosReferenciasFunciones = [];

    /** @var array<string,int> función => índice del parámetro retornado por referencia */
    private array $referenciasRetornoFunciones = [];

    /** @var array<string,true> */
    private array $funcionesAmbiguas = [];

    /** @var array<string,array<string,array<int,array<string,array{fuente:bool,parametros:list<int>}>>>> */
    private array $efectosPropiedadesParametros = [];

    /** @var array<string,array<string,array<int,array{fuente:bool,parametros:list<int>}>>> */
    private array $efectosReferenciasParametros = [];

    /** @var array<string,array<string,int>> clase => método => índice del parámetro retornado por referencia */
    private array $referenciasRetornoMetodos = [];

    /** @var array<string,true> */
    private array $clasesAmbiguas = [];

    /** @var array<string,true> */
    private array $declaraciones = [];

    /** @var array<string,array<string,string>> class/interface/trait => property => FQCN */
    private array $tiposPropiedades = [];

    /** @var array<string,array<string,array<string,string>>> class => method => local variable => FQCN */
    private array $tiposVariables = [];

    /** @var array<string,array{fillableDeclarado:bool,fillable:?list<string>,guardedDeclarado:bool,guarded:?list<string>}> */
    private array $massAssignment = [];

    /** @var array<string,string> */
    private array $padres = [];

    /** @var array<string,list<string>> */
    private array $traits = [];

    /** @var array<string,list<string>> interface => concrete classes */
    private array $implementacionesInterfaces = [];

    /** @var array<string,true> */
    private array $clasesConcretas = [];

    /** @var array<string,string> contratos enlazados explícitamente a una implementación */
    private array $bindings = [];

    /** @var array<string,true> contratos con bindings contradictorios */
    private array $bindingsAmbiguos = [];

    /** @var array<string,true> variables del método en curso tipadas como petición */
    private array $variablesRequest = [];

    /** @var array<string,array{parametros:list<int>,fuente:bool}|null> */
    private array $unicosPorMetodo = [];

    private readonly bool $esLaravel;

    public function __construct(Proyecto $proyecto, iterable $ficheros)
    {
        $this->esLaravel = $proyecto->esLaravel();
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        $finder = new NodeFinder();

        foreach ($ficheros as $relativa) {
            $codigo = $proyecto->leer($relativa);
            if ($codigo === null) {
                continue;
            }

            try {
                $ast = $parser->parse($codigo);
            } catch (\PhpParser\Error) {
                continue; // AnalizadorCodigo informa del error al analizar el fichero
            }
            if ($ast === null) {
                continue;
            }

            $resolutor = new NodeTraverser();
            $resolutor->addVisitor(new NameResolver(null, ['replaceNodes' => false]));
            $ast = $resolutor->traverse($ast);

            $this->indexarBindings($ast, $finder);

            foreach ($finder->findInstanceOf($ast, Stmt\Function_::class) as $funcion) {
                if ($funcion->namespacedName === null) {
                    continue;
                }
                $nombreFuncion = strtolower($funcion->namespacedName->toString());
                if (isset($this->funciones[$nombreFuncion]) || isset($this->funcionesAmbiguas[$nombreFuncion])) {
                    unset(
                        $this->funciones[$nombreFuncion],
                        $this->efectosPropiedadesFunciones[$nombreFuncion],
                        $this->efectosReferenciasFunciones[$nombreFuncion],
                        $this->referenciasRetornoFunciones[$nombreFuncion]
                    );
                    $this->funcionesAmbiguas[$nombreFuncion] = true;
                    continue;
                }
                $resumenFuncion = $this->resumir($funcion, $finder);
                $this->funciones[$nombreFuncion] = $resumenFuncion['resumen'];
                $this->efectosPropiedadesFunciones[$nombreFuncion] = $resumenFuncion['efectos']['propiedades'];
                $this->efectosReferenciasFunciones[$nombreFuncion] = $resumenFuncion['efectos']['referencias'];
                if ($resumenFuncion['referenciaRetorno'] !== null) {
                    $this->referenciasRetornoFunciones[$nombreFuncion] = $resumenFuncion['referenciaRetorno'];
                }
            }

            foreach ($finder->findInstanceOf($ast, Stmt\ClassLike::class) as $clase) {
                if ($clase->name === null || $clase->namespacedName === null) {
                    continue;
                }

                $nombreClase = strtolower($clase->namespacedName->toString());
                if (isset($this->declaraciones[$nombreClase]) || isset($this->clasesAmbiguas[$nombreClase])) {
                    $this->clasesAmbiguas[$nombreClase] = true;
                    continue;
                }
                $this->declaraciones[$nombreClase] = true;

                $this->indexarPropiedades($clase, $nombreClase);
                foreach ($clase->getMethods() as $metodo) {
                    // Los métodos abstractos no aportan un resumen ejecutable.
                    if ($metodo->stmts === null) {
                        continue;
                    }
                    $this->indexarVariablesLocales($metodo, $nombreClase);
                    $nombreMetodo = strtolower($metodo->name->toString());
                    $resumen = $this->resumir($metodo, $finder);
                    $this->metodos[$nombreClase][$nombreMetodo] = $resumen['resumen'];
                    $this->efectosPropiedadesParametros[$nombreClase][$nombreMetodo] = $resumen['efectos']['propiedades'];
                    $this->efectosReferenciasParametros[$nombreClase][$nombreMetodo] = $resumen['efectos']['referencias'];
                    if ($resumen['referenciaRetorno'] !== null) {
                        $this->referenciasRetornoMetodos[$nombreClase][$nombreMetodo] = $resumen['referenciaRetorno'];
                    }
                }

                if ($clase instanceof Stmt\Class_) {
                    if (!$clase->isAbstract()) {
                        $this->clasesConcretas[$nombreClase] = true;
                    }
                    if ($clase->extends !== null) {
                        $this->padres[$nombreClase] = strtolower($this->nombreResuelto($clase->extends));
                    }
                    if (!$clase->isAbstract()) {
                        foreach ($clase->implements as $interfaz) {
                            $nombreInterfaz = strtolower($this->nombreResuelto($interfaz));
                            $this->implementacionesInterfaces[$nombreInterfaz][] = $nombreClase;
                        }
                    }
                }

                foreach ($clase->getTraitUses() as $usoTraits) {
                    foreach ($usoTraits->traits as $trait) {
                        $this->traits[$nombreClase][] = strtolower($this->nombreResuelto($trait));
                    }
                }
            }
        }

        foreach (array_keys($this->clasesAmbiguas) as $clase) {
            unset(
                $this->metodos[$clase],
                $this->tiposPropiedades[$clase],
                $this->tiposVariables[$clase],
                $this->massAssignment[$clase],
                $this->padres[$clase],
                $this->traits[$clase],
                $this->clasesConcretas[$clase],
            );
        }

        foreach ($this->implementacionesInterfaces as $interfaz => $implementaciones) {
            $this->implementacionesInterfaces[$interfaz] = array_values(array_unique(array_filter(
                $implementaciones,
                fn (string $clase): bool => isset($this->clasesConcretas[$clase])
                    && !isset($this->clasesAmbiguas[$clase])
            )));
        }
    }

    private function nombreResuelto(Node\Name $nombre): string
    {
        $resuelto = $nombre->getAttribute('resolvedName');
        return $resuelto instanceof Node\Name ? $resuelto->toString() : $nombre->toString();
    }

    public function tipoPropiedad(string $clase, string $propiedad): ?string
    {
        return $this->tipoPropiedadInterno(strtolower($clase), strtolower($propiedad), []);
    }

    public function tipoVariable(string $clase, string $metodo, string $variable): ?string
    {
        return $this->tiposVariables[strtolower($clase)][strtolower($metodo)][$variable] ?? null;
    }

    /** @return array{fillableDeclarado:bool,fillable:?list<string>,guardedDeclarado:bool,guarded:?list<string>}|null */
    public function proteccionMassAssignment(string $clase): ?array
    {
        return $this->proteccionMassAssignmentInterna(strtolower(ltrim($clase, chr(92))), []);
    }

    private function proteccionMassAssignmentInterna(string $clase, array $visitadas): ?array
    {
        if (isset($visitadas[$clase])) {
            return null;
        }
        $visitadas[$clase] = true;

        if (isset($this->massAssignment[$clase])) {
            return $this->massAssignment[$clase];
        }

        $candidatos = [];
        foreach ($this->traits[$clase] ?? [] as $trait) {
            $proteccion = $this->proteccionMassAssignmentInterna($trait, $visitadas);
            if ($proteccion !== null) {
                $candidatos[] = $proteccion;
            }
        }
        if (isset($this->padres[$clase])) {
            $proteccionPadre = $this->proteccionMassAssignmentInterna($this->padres[$clase], $visitadas);
            if ($proteccionPadre !== null) {
                $candidatos[] = $proteccionPadre;
            }
        }

        $candidatos = array_values(array_unique($candidatos, SORT_REGULAR));
        if (count($candidatos) === 1) {
            return $candidatos[0];
        }
        if (count($candidatos) > 1) {
            return ['fillableDeclarado' => true, 'fillable' => null, 'guardedDeclarado' => false, 'guarded' => null];
        }
        return null;
    }

    /** Comprueba herencia local hasta Illuminate\Database\Eloquent\Model. */
    public function esModeloEloquent(string $clase): bool
    {
        $actual = strtolower(ltrim($clase, chr(92)));
        $visitadas = [];
        while ($actual !== '' && !isset($visitadas[$actual])) {
            if ($actual === 'illuminate\database\eloquent\model') {
                return true;
            }
            $visitadas[$actual] = true;
            $actual = $this->padres[$actual] ?? '';
        }
        return false;
    }

    private function tipoPropiedadInterno(string $clase, string $propiedad, array $visitadas): ?string
    {
        if (isset($visitadas[$clase])) {
            return null;
        }
        $visitadas[$clase] = true;

        if (isset($this->tiposPropiedades[$clase][$propiedad])) {
            return $this->tiposPropiedades[$clase][$propiedad];
        }

        $tiposTraits = [];
        foreach ($this->traits[$clase] ?? [] as $trait) {
            $tipo = $this->tipoPropiedadInterno($trait, $propiedad, $visitadas);
            if ($tipo !== null) {
                $tiposTraits[] = $tipo;
            }
        }
        $tiposTraits = array_values(array_unique($tiposTraits));
        if (count($tiposTraits) === 1) {
            return $tiposTraits[0];
        }
        if (count($tiposTraits) > 1) {
            return null;
        }

        if (isset($this->padres[$clase])) {
            return $this->tipoPropiedadInterno($this->padres[$clase], $propiedad, $visitadas);
        }

        return null;
    }

    /** @return array{parametros:list<int>,fuente:bool}|null */
    public function obtenerFuncion(string $nombre): ?array
    {
        $nombre = strtolower(ltrim($nombre, chr(92)));
        return isset($this->funcionesAmbiguas[$nombre]) ? null : ($this->funciones[$nombre] ?? null);
    }

    /** Indica si una función local está indexada, incluso si su nombre es ambiguo. */
    public function funcionIndexada(string $nombre): bool
    {
        $nombre = strtolower(ltrim($nombre, chr(92)));
        return isset($this->funciones[$nombre]) || isset($this->funcionesAmbiguas[$nombre]);
    }

    /** Devuelve el parámetro del que una función retorna una referencia inequívoca. */
    public function parametroReferenciaRetornoFuncion(string $nombre): ?int
    {
        $nombre = strtolower(ltrim($nombre, chr(92)));
        return $this->referenciasRetornoFunciones[$nombre] ?? null;
    }

    /** @return array<int,array<string,array{fuente:bool,parametros:list<int>}>> */
    public function efectosPropiedadesFuncion(string $nombre): array
    {
        return $this->efectosPropiedadesFunciones[strtolower(ltrim($nombre, chr(92)))] ?? [];
    }

    /** @return array<int,array{fuente:bool,parametros:list<int>}> */
    public function efectosReferenciasFuncion(string $nombre): array
    {
        return $this->efectosReferenciasFunciones[strtolower(ltrim($nombre, chr(92)))] ?? [];
    }

    /** @return array{parametros:list<int>,fuente:bool}|null */
    public function obtener(string $clase, string $metodo): ?array
    {
        return $this->obtenerInterno(strtolower($clase), strtolower($metodo), []);
    }

    /** Devuelve el parámetro retornado por referencia por un método local inequívoco. */
    public function parametroReferenciaRetornoMetodo(string $clase, string $metodo): ?int
    {
        return $this->referenciaRetornoMetodoInterna(strtolower($clase), strtolower($metodo), []);
    }

    private function referenciaRetornoMetodoInterna(string $clase, string $metodo, array $visitadas): ?int
    {
        if (isset($visitadas[$clase])) {
            return null;
        }
        $visitadas[$clase] = true;
        if (isset($this->metodos[$clase][$metodo])) {
            return $this->referenciasRetornoMetodos[$clase][$metodo] ?? null;
        }
        $candidatos = [];
        foreach ($this->traits[$clase] ?? [] as $trait) {
            $indice = $this->referenciaRetornoMetodoInterna($trait, $metodo, $visitadas);
            if ($indice !== null) {
                $candidatos[] = $indice;
            }
        }
        $candidatos = array_values(array_unique($candidatos));
        if (count($candidatos) === 1) {
            return $candidatos[0];
        }
        if (count($candidatos) > 1) {
            return null;
        }
        return isset($this->padres[$clase])
            ? $this->referenciaRetornoMetodoInterna($this->padres[$clase], $metodo, $visitadas)
            : null;
    }

    /** @return array<int,array<string,array{fuente:bool,parametros:list<int>}>> */
    public function efectosPropiedadesParametros(string $clase, string $metodo): array
    {
        return $this->efectosMetodoInterno(strtolower($clase), strtolower($metodo), [])['propiedades'];
    }

    /** @return array<int,array{fuente:bool,parametros:list<int>}> */
    public function efectosReferenciasParametros(string $clase, string $metodo): array
    {
        return $this->efectosMetodoInterno(strtolower($clase), strtolower($metodo), [])['referencias'];
    }

    /**
     * Resuelve los efectos con las mismas reglas conservadoras de herencia y traits
     * que el índice de retornos. Un método declarado directamente prevalece.
     *
     * @return array{propiedades:array<int,array<string,array{fuente:bool,parametros:list<int>}>>,referencias:array<int,array{fuente:bool,parametros:list<int>}>}
     */
    private function efectosMetodoInterno(string $clase, string $metodo, array $visitadas): array
    {
        $vacio = ['propiedades' => [], 'referencias' => []];
        if (isset($visitadas[$clase])) {
            return $vacio;
        }
        $visitadas[$clase] = true;

        if (isset($this->metodos[$clase][$metodo])) {
            return [
                'propiedades' => $this->efectosPropiedadesParametros[$clase][$metodo] ?? [],
                'referencias' => $this->efectosReferenciasParametros[$clase][$metodo] ?? [],
            ];
        }

        $candidatos = [];
        foreach ($this->traits[$clase] ?? [] as $trait) {
            $efectos = $this->efectosMetodoInterno($trait, $metodo, $visitadas);
            if ($efectos !== $vacio) {
                $candidatos[] = $efectos;
            }
        }
        if (count($candidatos) === 1) {
            return $candidatos[0];
        }
        if (count($candidatos) > 1) {
            return $vacio;
        }

        if (isset($this->padres[$clase])) {
            return $this->efectosMetodoInterno($this->padres[$clase], $metodo, $visitadas);
        }
        return $vacio;
    }

    private function obtenerInterno(string $clase, string $metodo, array $visitadas): ?array
    {
        if (isset($visitadas[$clase])) {
            return null;
        }
        $visitadas[$clase] = true;

        if (isset($this->metodos[$clase][$metodo])) {
            return $this->metodos[$clase][$metodo];
        }

        $candidatos = [];
        foreach ($this->traits[$clase] ?? [] as $trait) {
            $resumen = $this->obtenerInterno($trait, $metodo, $visitadas);
            if ($resumen !== null) {
                $candidatos[] = $resumen;
            }
        }
        if (count($candidatos) === 1) {
            return $candidatos[0];
        }
        if (count($candidatos) > 1) {
            return null;
        }

        if (isset($this->padres[$clase])) {
            $heredado = $this->obtenerInterno($this->padres[$clase], $metodo, $visitadas);
            if ($heredado !== null) {
                return $heredado;
            }
        }

        // Un binding explícito del contenedor prevalece sobre la heurística de implementaciones.
        if (isset($this->bindingsAmbiguos[$clase])) {
            return null;
        }
        if (isset($this->bindings[$clase])) {
            return $this->obtenerInterno($this->bindings[$clase], $metodo, $visitadas);
        }

        // Sin binding: solo se resuelve si existe una implementación local inequívoca
        // o si todas las implementaciones conocidas tienen exactamente el mismo resumen.
        $implementaciones = $this->implementacionesInterfaces[$clase] ?? [];
        $resumenComun = null;
        foreach ($implementaciones as $implementacion) {
            $resumen = $this->obtenerInterno($implementacion, $metodo, $visitadas);
            if ($resumen === null) {
                return null;
            }
            if ($resumenComun !== null && $resumenComun !== $resumen) {
                return null;
            }
            $resumenComun = $resumen;
        }

        return $resumenComun;
    }

    /**
     * Resuelve un receptor de tipo desconocido solo si el nombre identifica una única
     * implementación concreta en todo el proyecto.
     *
     * @return array{parametros:list<int>,fuente:bool}|null
     */
    public function obtenerUnicoPorMetodo(string $metodo): ?array
    {
        if (in_array(strtolower($metodo), [
            'get', 'set', 'has', 'all', 'find', 'first', 'save', 'create', 'update',
            'delete', 'remove', 'query', 'where', 'order', 'count', 'map', 'filter',
            'handle', 'render', 'format', 'toarray', 'jsonserialize', '__invoke',
        ], true)) {
            return null;
        }

        $metodo = strtolower($metodo);
        if (!array_key_exists($metodo, $this->unicosPorMetodo)) {
            $this->unicosPorMetodo[$metodo] = $this->buscarUnicoPorMetodo($metodo);
        }
        return $this->unicosPorMetodo[$metodo];
    }

    /** @return array{parametros:list<int>,fuente:bool}|null */
    private function buscarUnicoPorMetodo(string $metodo): ?array
    {
        $encontrado = null;
        foreach (array_keys($this->clasesConcretas) as $clase) {
            $resumen = $this->obtenerInterno($clase, $metodo, []);
            if ($resumen === null) {
                continue;
            }
            if ($encontrado !== null && $encontrado !== $resumen) {
                return null;
            }
            $encontrado = $resumen;
        }

        return $encontrado;
    }

    /**
     * Indexa bindings estáticos inequívocos de Laravel y registros explícitos del contenedor CakePHP:
     * $this->app->bind(Contrato::class, Implementacion::class), singleton() y scoped().
     * No ejecuta closures ni intenta interpretar factories dinámicas.
     *
     * @param list<Node\Stmt> $ast
     */
    private function indexarBindings(array $ast, NodeFinder $finder): void
    {
        foreach ($finder->findInstanceOf($ast, Expr\MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Node\Identifier) {
                continue;
            }
            $metodo = $llamada->name->toLowerString();
            if (!in_array($metodo, ['bind', 'singleton', 'scoped', 'add', 'addshared'], true)
                || !$this->esReceptorContenedor($llamada->var, $metodo)) {
                continue;
            }

            $contrato = $this->nombreClaseConstante($llamada->args[0]->value ?? null);
            $implementacion = $this->nombreClaseConstante($llamada->args[1]->value ?? null);
            if ($contrato === null || $implementacion === null) {
                continue;
            }

            $contrato = strtolower($contrato);
            $implementacion = strtolower($implementacion);
            if (isset($this->bindings[$contrato]) && $this->bindings[$contrato] !== $implementacion) {
                $this->bindingsAmbiguos[$contrato] = true;
                unset($this->bindings[$contrato]);
                continue;
            }
            if (!isset($this->bindingsAmbiguos[$contrato])) {
                $this->bindings[$contrato] = $implementacion;
            }
        }
    }

    private function esReceptorContenedor(Node $receptor, string $metodo): bool
    {
        if (in_array($metodo, ['bind', 'singleton', 'scoped'], true)) {
            if ($receptor instanceof Expr\Variable && is_string($receptor->name)) {
                return strtolower($receptor->name) === 'app';
            }
            return $receptor instanceof Expr\PropertyFetch
                && $receptor->name instanceof Node\Identifier
                && $receptor->name->toLowerString() === 'app';
        }

        if ($receptor instanceof Expr\Variable && is_string($receptor->name)) {
            return strtolower($receptor->name) === 'container';
        }
        if ($receptor instanceof Expr\PropertyFetch && $receptor->name instanceof Node\Identifier) {
            return $receptor->name->toLowerString() === 'container';
        }
        return $receptor instanceof Expr\MethodCall
            && $receptor->name instanceof Node\Identifier
            && $receptor->name->toLowerString() === 'getcontainer';
    }

    private function nombreClaseConstante(?Node $nodo): ?string
    {
        if (!$nodo instanceof Expr\ClassConstFetch
            || !$nodo->name instanceof Node\Identifier
            || strtolower($nodo->name->toString()) !== 'class'
            || !$nodo->class instanceof Node\Name) {
            return null;
        }
        $resuelto = $nodo->class->getAttribute('resolvedName');
        return $resuelto instanceof Node\Name ? $resuelto->toString() : $nodo->class->toString();
    }

    /** Indexa tipos locales solo cuando no hay reasignaciones que vuelvan ambiguo el tipo. */
    private function indexarVariablesLocales(Stmt\ClassMethod $metodo, string $nombreClase): void
    {
        $tipos = [];
        $invalidas = [];
        foreach ($metodo->params as $parametro) {
            if (!$parametro->var instanceof Expr\Variable || !is_string($parametro->var->name)) {
                continue;
            }
            $tipo = $parametro->type;
            if ($tipo instanceof Node\NullableType) {
                $tipo = $tipo->type;
            }
            if ($tipo instanceof Node\Name) {
                $tipos[$parametro->var->name] = $this->nombreResuelto($tipo);
            }
        }

        $visitador = new class extends \PhpParser\NodeVisitorAbstract {
            private int $profundidadFunciones = 0;
            /** @var list<Expr\Assign> */
            public array $asignaciones = [];

            public function enterNode(Node $nodo)
            {
                if ($nodo instanceof Node\FunctionLike) {
                    $this->profundidadFunciones++;
                    return null;
                }
                if ($this->profundidadFunciones === 0 && $nodo instanceof Expr\Assign) {
                    $this->asignaciones[] = $nodo;
                }
                return null;
            }

            public function leaveNode(Node $nodo)
            {
                if ($nodo instanceof Node\FunctionLike) {
                    $this->profundidadFunciones--;
                }
                return null;
            }
        };
        $traverser = new NodeTraverser();
        $traverser->addVisitor($visitador);
        $traverser->traverse($metodo->stmts ?? []);

        foreach ($visitador->asignaciones as $asignacion) {
            if (!$asignacion->var instanceof Expr\Variable || !is_string($asignacion->var->name)) {
                continue;
            }
            $variable = $asignacion->var->name;
            if ($asignacion->expr instanceof Expr\New_ && $asignacion->expr->class instanceof Node\Name) {
                $tipo = $this->nombreResuelto($asignacion->expr->class);
                if (isset($tipos[$variable]) && strtolower($tipos[$variable]) !== strtolower($tipo)) {
                    $invalidas[$variable] = true;
                } else {
                    $tipos[$variable] = $tipo;
                }
            } else {
                $invalidas[$variable] = true;
            }
        }

        foreach (array_keys($invalidas) as $variable) {
            unset($tipos[$variable]);
        }
        if ($tipos !== []) {
            $this->tiposVariables[$nombreClase][strtolower($metodo->name->toString())] = $tipos;
        }
    }

    /** @return list<string>|null null indica una lista dinámica o no literal. */
    private function listaLiteralDeCampos(?Node $valor): ?array
    {
        if (!$valor instanceof Expr\Array_) {
            return null;
        }
        $campos = [];
        foreach ($valor->items as $item) {
            if (!$item instanceof Node\ArrayItem || $item->unpack
                || !$item->value instanceof Node\Scalar\String_) {
                return null;
            }
            $campos[] = strtolower($item->value->value);
        }
        return $campos;
    }

    private function indexarPropiedades(Stmt\ClassLike $clase, string $nombreClase): void
    {
        foreach ($clase->stmts as $sentencia) {
            if (!$sentencia instanceof Stmt\Property) {
                continue;
            }
            $tipo = $sentencia->type instanceof Node\Name ? $this->nombreResuelto($sentencia->type) : null;
            foreach ($sentencia->props as $propiedad) {
                $nombre = strtolower($propiedad->name->toString());
                if ($tipo !== null) {
                    $this->tiposPropiedades[$nombreClase][$nombre] = $tipo;
                }
                if (in_array($nombre, ['fillable', 'guarded'], true)) {
                    $this->massAssignment[$nombreClase][$nombre . 'Declarado'] = true;
                    $this->massAssignment[$nombreClase][$nombre] = $this->listaLiteralDeCampos($propiedad->default);
                }
            }
        }

        foreach ($clase->getMethods() as $metodo) {
            if (strtolower($metodo->name->toString()) !== '__construct') {
                continue;
            }
            foreach ($metodo->params as $parametro) {
                if ($parametro->flags !== 0 && $parametro->type instanceof Node\Name
                    && $parametro->var instanceof Expr\Variable && is_string($parametro->var->name)) {
                    $tipo = $this->nombreResuelto($parametro->type);
                    $this->tiposPropiedades[$nombreClase][strtolower($parametro->var->name)] = $tipo;
                }
            }
        }
    }

    /** @return array{parametros:list<int>,fuente:bool} */
    /** @return array{resumen:array{parametros:list<int>,fuente:bool},efectos:array{propiedades:array<int,array<string,array{fuente:bool,parametros:list<int>}>>,referencias:array<int,array{fuente:bool,parametros:list<int>}>},referenciaRetorno:?int} */
    private function resumir(Node\FunctionLike $metodo, NodeFinder $finder): array
    {
        $parametros = [];
        foreach ($metodo->params as $indice => $parametro) {
            if ($parametro->var instanceof Expr\Variable && is_string($parametro->var->name)) {
                $parametros[$parametro->var->name] = $indice;
            }
        }
        $this->variablesRequest = [];
        foreach ($metodo->params as $parametro) {
            $tipo = $parametro->type instanceof Node\NullableType ? $parametro->type->type : $parametro->type;
            if ($tipo instanceof Node\Name && $parametro->var instanceof Expr\Variable && is_string($parametro->var->name)
                && Clasificador::esTipoRequest($this->nombreResuelto($tipo))) {
                $this->variablesRequest[$parametro->var->name] = true;
            }
        }

        $dependenciasVariables = [];
        $fuentesVariables = [];
        $asignaciones = array_merge(
            $finder->findInstanceOf($metodo->stmts ?? [], Expr\Assign::class),
            $finder->findInstanceOf($metodo->stmts ?? [], Expr\AssignRef::class),
            $finder->findInstanceOf($metodo->stmts ?? [], Expr\AssignOp::class)
        );
        $cambio = true;
        $pasadas = 0;
        while ($cambio && $pasadas++ <= count($asignaciones) + 1) {
            $cambio = false;
            foreach ($asignaciones as $asignacion) {
                if (!$asignacion->var instanceof Expr\Variable || !is_string($asignacion->var->name)) {
                    continue;
                }
                $nombre = $asignacion->var->name;
                $nuevas = $this->dependenciasDe($asignacion->expr, $parametros, $dependenciasVariables, $finder);
                $nuevaFuente = $this->contieneFuente($asignacion->expr, $finder, $fuentesVariables);
                $anteriores = $dependenciasVariables[$nombre] ?? [];
                $combinadas = array_values(array_unique(array_merge($anteriores, $nuevas)));
                sort($combinadas);
                if ($combinadas !== $anteriores || ($nuevaFuente && !($fuentesVariables[$nombre] ?? false))) {
                    $dependenciasVariables[$nombre] = $combinadas;
                    $fuentesVariables[$nombre] = ($fuentesVariables[$nombre] ?? false) || $nuevaFuente;
                    $cambio = true;
                }
            }
        }

        $dependencias = [];
        $fuente = false;
        foreach ($finder->findInstanceOf($metodo->stmts ?? [], Stmt\Return_::class) as $retorno) {
            if ($retorno->expr === null) {
                continue;
            }
            foreach ($this->dependenciasDe($retorno->expr, $parametros, $dependenciasVariables, $finder) as $indice) {
                $dependencias[$indice] = true;
            }
            $fuente = $fuente || $this->contieneFuente($retorno->expr, $finder, $fuentesVariables);
        }
        $indices = array_keys($dependencias);
        sort($indices);

        // Efectos de escritura sobre propiedades de objetos y parámetros por referencia.
        // Solo resumimos escrituras cuyo valor depende de una fuente o de otro parámetro.
        $propiedadesParametros = [];
        $referenciasParametros = [];
        $parametrosReferencia = [];
        foreach ($metodo->params as $indice => $parametro) {
            if ($parametro->byRef && $parametro->var instanceof Expr\Variable && is_string($parametro->var->name)) {
                $parametrosReferencia[$parametro->var->name] = $indice;
            }
        }
        foreach ($asignaciones as $asignacion) {
            $destino = $asignacion->var;
            while ($destino instanceof Expr\ArrayDimFetch) {
                $destino = $destino->var;
            }
            $dependenciasValor = $this->dependenciasDe($asignacion->expr, $parametros, $dependenciasVariables, $finder);
            $fuenteValor = $this->contieneFuente($asignacion->expr, $finder, $fuentesVariables);
            if (!$fuenteValor && $dependenciasValor === []) {
                continue;
            }

            if ($destino instanceof Expr\PropertyFetch
                && $destino->name instanceof Node\Identifier
                && $destino->var instanceof Expr\Variable
                && is_string($destino->var->name)
                && isset($parametros[$destino->var->name])) {
                $indice = $parametros[$destino->var->name];
                $propiedad = strtolower($destino->name->toString());
                $actual = $propiedadesParametros[$indice][$propiedad] ?? ['fuente' => false, 'parametros' => []];
                $dependenciasUnidas = array_values(array_unique(array_merge($actual['parametros'], $dependenciasValor)));
                sort($dependenciasUnidas);
                $propiedadesParametros[$indice][$propiedad] = [
                    'fuente' => $actual['fuente'] || $fuenteValor,
                    'parametros' => $dependenciasUnidas,
                ];
            } elseif ($destino instanceof Expr\Variable && is_string($destino->name)
                && isset($parametrosReferencia[$destino->name])) {
                $indice = $parametrosReferencia[$destino->name];
                $actual = $referenciasParametros[$indice] ?? ['fuente' => false, 'parametros' => []];
                $dependenciasUnidas = array_values(array_unique(array_merge($actual['parametros'], $dependenciasValor)));
                sort($dependenciasUnidas);
                $referenciasParametros[$indice] = [
                    'fuente' => $actual['fuente'] || $fuenteValor,
                    'parametros' => $dependenciasUnidas,
                ];
            }
        }

        $referenciaRetorno = null;
        if ($metodo->returnsByRef()) {
            $indicesRetornados = [];
            $retornoValido = true;
            foreach ($finder->findInstanceOf($metodo->stmts ?? [], Stmt\Return_::class) as $retorno) {
                if (!$retorno->expr instanceof Expr\Variable || !is_string($retorno->expr->name)
                    || !isset($parametros[$retorno->expr->name])) {
                    $retornoValido = false;
                    break;
                }
                $indiceParametro = $parametros[$retorno->expr->name];
                if (!$metodo->params[$indiceParametro]->byRef) {
                    $retornoValido = false;
                    break;
                }
                $indicesRetornados[] = $indiceParametro;
            }
            $indicesRetornados = array_values(array_unique($indicesRetornados));
            if ($retornoValido && count($indicesRetornados) === 1) {
                $referenciaRetorno = $indicesRetornados[0];
            }
        }

        return [
            'resumen' => ['parametros' => $indices, 'fuente' => $fuente],
            'efectos' => ['propiedades' => $propiedadesParametros, 'referencias' => $referenciasParametros],
            'referenciaRetorno' => $referenciaRetorno,
        ];
    }

    /** @param array<string,int> $parametros
     *  @param array<string,list<int>> $dependenciasVariables
     *  @return list<int>
     */
    private function dependenciasDe(Node $nodo, array $parametros, array $dependenciasVariables, NodeFinder $finder): array
    {
        $resultado = [];
        foreach ($this->nodosConDatos($nodo, Expr\Variable::class) as $variable) {
            if (!is_string($variable->name)) {
                continue;
            }
            if (isset($parametros[$variable->name])) {
                $resultado[] = $parametros[$variable->name];
            }
            foreach ($dependenciasVariables[$variable->name] ?? [] as $indice) {
                $resultado[] = $indice;
            }
        }
        $resultado = array_values(array_unique($resultado));
        sort($resultado);
        return $resultado;
    }

    private function esReceptorRequest(Node $nodo): bool
    {
        return match (true) {
            $nodo instanceof Expr\Variable && is_string($nodo->name) => isset($this->variablesRequest[$nodo->name])
                || in_array(strtolower($nodo->name), ['request', 'req', 'serverrequest'], true),
            $nodo instanceof Expr\PropertyFetch => $nodo->name instanceof Node\Identifier
                && $nodo->name->toLowerString() === 'request'
                && $nodo->var instanceof Expr\Variable && $nodo->var->name === 'this',
            $nodo instanceof Expr\FuncCall => $nodo->name instanceof Node\Name
                && strtolower($nodo->name->getLast()) === 'request' && $nodo->args === [],
            $nodo instanceof Expr\MethodCall => $nodo->name instanceof Node\Identifier
                && $nodo->name->toLowerString() === 'getrequest',
            default => false,
        };
    }

    /**
     * Nodos de una clase cuyo valor puede llegar al resultado. Descarta los subárboles que
     * producen un valor inocuo: (int)$x, intval($x), $x === 'a', la condición de un ternario...
     *
     * @template T of Node
     * @param class-string<T> $clase
     * @return list<T>
     */
    private function nodosConDatos(Node $nodo, string $clase): array
    {
        if ($nodo instanceof Expr\Cast\Int_ || $nodo instanceof Expr\Cast\Double || $nodo instanceof Expr\Cast\Bool_
            || $nodo instanceof Expr\Isset_ || $nodo instanceof Expr\Empty_ || $nodo instanceof Expr\BooleanNot
            || $nodo instanceof Expr\Instanceof_
            || $nodo instanceof Expr\BinaryOp\Equal || $nodo instanceof Expr\BinaryOp\Identical
            || $nodo instanceof Expr\BinaryOp\NotEqual || $nodo instanceof Expr\BinaryOp\NotIdentical
            || $nodo instanceof Expr\BinaryOp\Smaller || $nodo instanceof Expr\BinaryOp\SmallerOrEqual
            || $nodo instanceof Expr\BinaryOp\Greater || $nodo instanceof Expr\BinaryOp\GreaterOrEqual
            || $nodo instanceof Expr\BinaryOp\BooleanAnd || $nodo instanceof Expr\BinaryOp\BooleanOr
            || ($nodo instanceof Expr\FuncCall && Clasificador::llamadaNeutraliza($nodo))
            || ($nodo instanceof Expr\ArrayDimFetch && Clasificador::superglobalFiable($nodo))) {
            return [];
        }
        $encontrados = $nodo instanceof $clase ? [$nodo] : [];
        foreach ($nodo->getSubNodeNames() as $nombre) {
            if ($nombre === 'cond' && $nodo instanceof Expr\Ternary && $nodo->if !== null) {
                continue;
            }
            foreach (is_array($nodo->$nombre) ? $nodo->$nombre : [$nodo->$nombre] as $hijo) {
                if ($hijo instanceof Node) {
                    array_push($encontrados, ...$this->nodosConDatos($hijo, $clase));
                }
            }
        }
        return $encontrados;
    }

    /** @param array<string,bool> $fuentesVariables */
    private function contieneFuente(Node $nodo, NodeFinder $finder, array $fuentesVariables): bool
    {
        foreach ($this->nodosConDatos($nodo, Expr\Variable::class) as $variable) {
            if (is_string($variable->name)
                && (in_array($variable->name, Clasificador::SUPERGLOBALES, true) || ($fuentesVariables[$variable->name] ?? false))) {
                return true;
            }
        }
        foreach ($this->nodosConDatos($nodo, Expr\MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Node\Identifier) {
                continue;
            }
            $metodo = $llamada->name->toLowerString();
            // all(), get() o query() también existen en el ORM: solo son entrada si el receptor es la petición.
            if (in_array($metodo, ['input', 'getquery', 'getdata', 'getparam'], true)
                || ($this->esReceptorRequest($llamada->var) && Clasificador::esMetodoEntrada($metodo))) {
                return true;
            }
        }
        if ($this->esLaravel) {
            foreach ($this->nodosConDatos($nodo, Expr\PropertyFetch::class) as $propiedad) {
                if ($this->esReceptorRequest($propiedad->var)) {
                    return true;
                }
            }
        }
        foreach ($this->nodosConDatos($nodo, Expr\FuncCall::class) as $llamada) {
            if (Clasificador::leeCuerpoPeticion($llamada)) {
                return true;
            }
            if ($llamada->name instanceof Node\Name
                && in_array(strtolower($llamada->name->getLast()), ['request', 'old', 'filter_input'], true)) {
                return true;
            }
        }
        return false;
    }
}
