<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeVisitorAbstract;
use ScanerPhp\Reglas\ReglaCodigo;

/** Recorre el AST manteniendo clases, ámbitos y contaminación, y delega en las reglas. */
final class Visitante extends NodeVisitorAbstract
{
    /** Tipos escalares que no permiten inyección. */
    private const TIPOS_SEGUROS = ['int', 'float', 'bool', 'true', 'false'];

    /** Bucles anidados que se refinan hasta converger; más adentro se asume contaminación. */
    private const MAX_BUCLES_ANIDADOS = 8;

    /** Funciones nativas que escriben en un parámetro por referencia: función => [origen, destino]. */
    private const SALIDAS_POR_REFERENCIA = [
        'parse_str' => [0, 1],
        'mb_parse_str' => [0, 1],
        'preg_match' => [1, 2],
        'preg_match_all' => [1, 2],
    ];

    /** @var list<array<string,Nivel>> nivel máximo de las propiedades de cada clase abierta */
    private array $propiedadesClase = [];

    /**
     * @var list<array{
     *   inicial:array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>},
     *   ramas:list<array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}>,
     *   tieneElse:bool,
     *   condicion:?Node
     * }>
     */
    private array $ramasIf = [];

    /**
     * @var list<array{
     *   inicial:array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>},
     *   ramas:list<array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}>,
     *   tieneDefault:bool,
     *   tieneCaso:bool,
     *   condicion:?Node
     * }>
     */
    private array $ramasSwitch = [];

    /** @var list<array{nodo:Stmt\While_|Stmt\Do_|Stmt\For_|Stmt\Foreach_,inicial:array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}}> */
    private array $bucles = [];
    /** @var list<array{nodo:Expr\Ternary,base:array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>},ramas:list<array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}>}> */
    private array $ternarios = [];
    /** @var list<array{nodo:Expr\BinaryOp,base:?array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}}> */
    private array $expresionesRhsOpcional = [];
    /** @var list<array{nodo:Expr\Match_,ramas:list<array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>}>,condiciones:array{variables:array<string,Nivel>,claves:array<string,Nivel>,propiedades:array<string,Nivel>},tieneDefault:bool}> */
    private array $ramasMatch = [];
    /** @var list<array{nodo:Node\MatchArm,indiceMatch:int}> */
    private array $brazosMatch = [];
    /** @var list<array{inicial:array,baseCatch:?array,ramas:list<array>,tieneCatch:bool,finalizado:bool}> */
    private array $ramasTryCatch = [];
    /** @var list<array{tipo:string,indiceSwitch:?int}> pila de estructuras break/continue */
    private array $controles = [];

    /** @param list<ReglaCodigo> $reglas */
    public function __construct(
        private readonly Contexto $contexto,
        private readonly array $reglas,
        private readonly int $buclesExteriores = 0,
        private readonly bool $enRepaso = false,
    ) {
    }

    public function enterNode(Node $nodo)
    {
        $alcances = $this->contexto->alcances;

        if ($nodo instanceof Stmt\TryCatch) {
            $this->ramasTryCatch[] = [
                'inicial' => $alcances->capturar(),
                'baseCatch' => null,
                'ramas' => [],
                'tieneCatch' => false,
                'finalizado' => false,
            ];
        } elseif ($nodo instanceof Stmt\Catch_ && $this->ramasTryCatch !== []) {
            $indiceTry = array_key_last($this->ramasTryCatch);
            $marcoTry = &$this->ramasTryCatch[$indiceTry];
            if (!$marcoTry['tieneCatch']) {
                // El try puede terminar normalmente o lanzar después de cualquiera
                // de sus escrituras: el catch debe recibir ambos estados posibles.
                $estadoTry = $alcances->capturar();
                $marcoTry['ramas'][] = $estadoTry;
                $alcances->fusionar([$marcoTry['inicial'], $estadoTry]);
                $marcoTry['baseCatch'] = $alcances->capturar();
                $marcoTry['tieneCatch'] = true;
            } else {
                $alcances->restaurar($marcoTry['baseCatch'] ?? $marcoTry['inicial']);
            }
            unset($marcoTry);
        } elseif ($nodo instanceof Stmt\Finally_ && $this->ramasTryCatch !== []) {
            $indiceTry = array_key_last($this->ramasTryCatch);
            $marcoTry = &$this->ramasTryCatch[$indiceTry];
            if (!$marcoTry['tieneCatch']) {
                $marcoTry['ramas'][] = $alcances->capturar();
            }
            if ($marcoTry['ramas'] !== []) {
                $alcances->fusionar($marcoTry['ramas']);
            }
            $marcoTry['finalizado'] = true;
            unset($marcoTry);
        }

        if ($nodo instanceof Stmt\While_ || $nodo instanceof Stmt\Do_ || $nodo instanceof Stmt\For_ || $nodo instanceof Stmt\Foreach_) {
            $this->bucles[] = [
                'nodo' => $nodo,
                'inicial' => $alcances->capturar(),
                'salidas' => [],
                'continuaciones' => [],
            ];
            $this->controles[] = [
                'tipo' => 'bucle',
                'indiceSwitch' => null,
                'indiceBucle' => array_key_last($this->bucles),
            ];
        }

        if ($nodo instanceof Expr\Ternary) {
            $this->ternarios[] = ['nodo' => $nodo, 'base' => $alcances->capturar(), 'ramas' => []];
        }

        if ($this->brazosMatch !== []) {
            $indiceBrazo = array_key_last($this->brazosMatch);
            $brazo = $this->brazosMatch[$indiceBrazo];
            if ($brazo['nodo']->body === $nodo) {
                // Los efectos de las condiciones de los brazos anteriores pueden llegar a este.
                $estadoCondiciones = $alcances->capturar();
                $indiceMatch = $brazo['indiceMatch'];
                $alcances->fusionar([$this->ramasMatch[$indiceMatch]['condiciones'], $estadoCondiciones]);
                $this->ramasMatch[$indiceMatch]['condiciones'] = $alcances->capturar();
            }
        }

        if ($nodo instanceof Expr\Match_) {
            $this->ramasMatch[] = [
                'nodo' => $nodo,
                'ramas' => [],
                'condiciones' => $alcances->capturar(),
                'tieneDefault' => false,
            ];
        } elseif ($nodo instanceof Node\MatchArm && $this->ramasMatch !== []) {
            $indiceMatch = array_key_last($this->ramasMatch);
            $alcances->restaurar($this->ramasMatch[$indiceMatch]['condiciones']);
            $this->brazosMatch[] = ['nodo' => $nodo, 'indiceMatch' => $indiceMatch];
        }

        // El operando derecho solo se evalúa en determinadas circunstancias.
        if ($nodo instanceof Expr\BinaryOp\Coalesce
            || $nodo instanceof Expr\BinaryOp\BooleanAnd
            || $nodo instanceof Expr\BinaryOp\LogicalAnd
            || $nodo instanceof Expr\BinaryOp\BooleanOr
            || $nodo instanceof Expr\BinaryOp\LogicalOr) {
            $this->expresionesRhsOpcional[] = ['nodo' => $nodo, 'base' => null];
        }

        if ($nodo instanceof Stmt\Switch_) {
            $this->ramasSwitch[] = [
                'inicial' => $alcances->capturar(),
                'ramas' => [],
                'tieneDefault' => false,
                'tieneCaso' => false,
                'condicion' => $nodo->cond,
                'salidasBreak' => [],
            ];
            $this->controles[] = [
                'tipo' => 'switch',
                'indiceSwitch' => array_key_last($this->ramasSwitch),
                'indiceBucle' => null,
            ];
        } elseif ($nodo instanceof Stmt\Case_) {
            $this->iniciarCasoSwitch($nodo->cond === null);
        }

        if ($nodo instanceof Stmt\If_) {
            $this->ramasIf[] = [
                'inicial' => $alcances->capturar(),
                'ramas' => [],
                'tieneElse' => false,
                'condicion' => $nodo->cond,
            ];
        } elseif ($nodo instanceof Stmt\ElseIf_) {
            $this->iniciarRamaAlternativa(false);
            $indice = array_key_last($this->ramasIf);
            $this->ramasIf[$indice]['condicion'] = $nodo->cond;
        } elseif ($nodo instanceof Stmt\Else_) {
            $this->iniciarRamaAlternativa(true);
            $indice = array_key_last($this->ramasIf);
            $this->ramasIf[$indice]['condicion'] = null;
        }

        if ($nodo instanceof Stmt\ClassLike) {
            $nombreResuelto = $nodo->namespacedName;
            $nombre = $nombreResuelto instanceof Node\Name
                ? $nombreResuelto->toString()
                : ($nodo->name?->toString() ?? 'class@anonymous');
            $padre = null;
            if ($nodo instanceof Stmt\Class_ && $nodo->extends !== null) {
                $padreResuelto = $nodo->extends->getAttribute('resolvedName');
                $padre = $padreResuelto instanceof Node\Name
                    ? $padreResuelto->toString()
                    : $nodo->extends->toString();
            }
            $this->contexto->entrarClase($nombre, $padre);
            $this->preindexarPropiedadesTaint($nodo);
            $this->propiedadesClase[] = $this->propiedadesDeClaseActual();
        }

        if ($nodo instanceof Node\FunctionLike) {
            $this->abrirAmbito($nodo);
        }
        if ($nodo instanceof Stmt\ClassMethod) {
            $this->contexto->entrarMetodo($nodo->name->toString());
            // Los métodos pueden llamarse en cualquier orden: lo que otro método dejó limpio
            // al final del fichero no garantiza el valor que tiene la propiedad al entrar en este.
            foreach ($this->propiedadesClase[array_key_last($this->propiedadesClase)] ?? [] as $clave => $nivel) {
                $alcances->elevarPropiedad($clave, $nivel);
            }
        }

        foreach ($this->reglas as $regla) {
            $regla->inspeccionar($nodo, $this->contexto);
        }

        // Propagación de contaminación tras evaluar las reglas.
        if ($nodo instanceof Expr\Assign || $nodo instanceof Expr\AssignRef) {
            if ($nodo instanceof Expr\AssignRef && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)) {
                $origenReferencia = $nodo->expr;
                if ($origenReferencia instanceof Expr\FuncCall || $origenReferencia instanceof Expr\MethodCall) {
                    $origenReferencia = $this->argumentoReferenciaRetorno($origenReferencia);
                }
                if ($origenReferencia instanceof Expr\Variable && is_string($origenReferencia->name)) {
                    $this->contexto->alcances->enlazarReferencia($nodo->var->name, $origenReferencia->name);
                } elseif ($origenReferencia instanceof Expr\PropertyFetch
                    && ($clavePropiedad = $this->clavePropiedadReferencia($origenReferencia)) !== null) {
                    $this->contexto->alcances->enlazarReferencia($nodo->var->name, '@propiedad:' . $clavePropiedad);
                } elseif ($origenReferencia instanceof Expr\ArrayDimFetch) {
                    $claveArray = $this->claveArrayReferencia($origenReferencia);
                    if ($claveArray !== null) {
                        $this->contexto->alcances->enlazarReferencia($nodo->var->name, '@propiedad:' . $claveArray);
                    } else {
                        // Índice dinámico: asociamos la referencia al contenedor completo.
                        // Es una sobreaproximación deliberada para no perder escrituras por alias.
                        $contenedor = $origenReferencia;
                        while ($contenedor instanceof Expr\ArrayDimFetch) {
                            $contenedor = $contenedor->var;
                        }
                        if ($contenedor instanceof Expr\Variable && is_string($contenedor->name)) {
                            $this->contexto->alcances->enlazarReferencia($nodo->var->name, $contenedor->name);
                        } elseif ($contenedor instanceof Expr\PropertyFetch
                            && ($claveContenedor = $this->clavePropiedadReferencia($contenedor)) !== null) {
                            $this->contexto->alcances->enlazarReferencia($nodo->var->name, '@propiedad:' . $claveContenedor);
                        }
                    }
                }
            }
            $contextos = $this->nivelesPorContexto($nodo->expr);
            $esObjetoDeEntrada = $this->contexto->clasificador->esObjetoDeEntrada($nodo->expr);
            $this->registrarAsignacion($nodo->var, $this->contexto->nivel($nodo->expr), false);
            $this->registrarContextos($nodo->var, $contextos, $esObjetoDeEntrada);
            $this->registrarClaves($nodo->var, $nodo->expr);
            $this->registrarIdentidadObjeto($nodo->var, $nodo->expr);
        } elseif ($nodo instanceof Expr\AssignOp\Concat || $nodo instanceof Expr\AssignOp\Coalesce) {
            $nivel = $this->contexto->nivel($nodo->expr);
            if ($nodo instanceof Expr\AssignOp\Concat && $nivel !== Nivel::SEGURO) {
                $nivel = Nivel::max($nivel, Nivel::DINAMICO);
            }
            $contextos = $nodo instanceof Expr\AssignOp\Concat && $nodo->var instanceof Expr\Variable && is_string($nodo->var->name)
                ? $this->nivelesTrasConcatenar($nodo->var->name, $nodo->expr)
                : [];
            $this->registrarAsignacion($nodo->var, $nivel, true);
            $this->registrarContextos($nodo->var, $contextos, false);
        } elseif ($nodo instanceof Expr\AssignOp) {
            // Los operadores compuestos conservan el valor previo además del operando nuevo.
            $this->registrarAsignacion($nodo->var, $this->contexto->nivel($nodo->expr), true);
        } elseif ($nodo instanceof Stmt\Foreach_) {
            $this->registrarVariablesForeach($nodo);
        }
        return null;
    }

    public function leaveNode(Node $nodo)
    {
        if ($nodo instanceof Stmt\Break_ || $nodo instanceof Stmt\Continue_) {
            $this->registrarSalidaControl($nodo);
        }
        if ($nodo instanceof Expr\CallLike && Clasificador::creaCallable($nodo)) {
            // f(...) no ejecuta nada: no hay efectos que aplicar.
        } elseif ($nodo instanceof Expr\MethodCall) {
            if ($nodo->name instanceof Node\Identifier) {
                $this->aplicarEfectosMetodoSobreParametros($nodo);
            } else {
                $this->contaminarLlamadaDinamica($nodo);
            }
        } elseif ($nodo instanceof Expr\FuncCall) {
            if ($nodo->name instanceof Node\Name) {
                $this->aplicarEfectosFuncionSobreParametros($nodo);
            } else {
                $this->contaminarLlamadaDinamica($nodo);
            }
        } elseif ($nodo instanceof Expr\StaticCall
            && (!$nodo->class instanceof Node\Name || !$nodo->name instanceof Node\Identifier)) {
            $this->contaminarLlamadaDinamica($nodo);
        }
        if ($this->expresionesRhsOpcional !== []) {
            $indiceOpcional = array_key_last($this->expresionesRhsOpcional);
            $marcoOpcional = &$this->expresionesRhsOpcional[$indiceOpcional];
            if ($marcoOpcional['nodo']->left === $nodo) {
                // El lado izquierdo siempre se evalúa; sus efectos forman la base de ambos caminos.
                $marcoOpcional['base'] = $this->contexto->alcances->capturar();
            } elseif ($marcoOpcional['nodo'] === $nodo && $marcoOpcional['base'] !== null) {
                // Unimos el camino en el que el lado derecho no se ejecuta con el que sí se ejecuta.
                $estadoDerecho = $this->contexto->alcances->capturar();
                $this->contexto->alcances->fusionar([$marcoOpcional['base'], $estadoDerecho]);
                array_pop($this->expresionesRhsOpcional);
            }
            unset($marcoOpcional);
        }
        if ($this->ramasMatch !== []) {
            $indiceMatch = array_key_last($this->ramasMatch);
            if ($this->ramasMatch[$indiceMatch]['nodo']->cond === $nodo) {
                $this->ramasMatch[$indiceMatch]['condiciones'] = $this->contexto->alcances->capturar();
            }
        }
        if ($nodo instanceof Stmt\Catch_ && $this->ramasTryCatch !== []) {
            $indiceTry = array_key_last($this->ramasTryCatch);
            $this->ramasTryCatch[$indiceTry]['ramas'][] = $this->contexto->alcances->capturar();
        }
        if ($nodo instanceof Stmt\TryCatch && $this->ramasTryCatch !== []) {
            $indiceTry = array_key_last($this->ramasTryCatch);
            $marcoTry = $this->ramasTryCatch[$indiceTry];
            if (!$marcoTry['finalizado'] && $marcoTry['ramas'] !== []) {
                $this->contexto->alcances->fusionar($marcoTry['ramas']);
            }
            array_pop($this->ramasTryCatch);
        }

        if ($nodo instanceof Node\MatchArm && $this->brazosMatch !== []) {
            $indiceBrazo = array_key_last($this->brazosMatch);
            $brazo = $this->brazosMatch[$indiceBrazo];
            if ($brazo['nodo'] === $nodo) {
                $indiceMatch = $brazo['indiceMatch'];
                $this->ramasMatch[$indiceMatch]['ramas'][] = $this->contexto->alcances->capturar();
                if ($nodo->conds === null) {
                    $this->ramasMatch[$indiceMatch]['tieneDefault'] = true;
                }
                array_pop($this->brazosMatch);
            }
        }
        if ($nodo instanceof Expr\Match_ && $this->ramasMatch !== []) {
            $indiceMatch = array_key_last($this->ramasMatch);
            $marcoMatch = $this->ramasMatch[$indiceMatch];
            if ($marcoMatch['nodo'] === $nodo) {
                $this->contexto->alcances->fusionar($marcoMatch['ramas']);
                array_pop($this->ramasMatch);
            }
        }

        if ($this->ternarios !== []) {
            $indiceTernario = array_key_last($this->ternarios);
            $marcoTernario = &$this->ternarios[$indiceTernario];
            if ($marcoTernario['nodo']->cond === $nodo) {
                // La condición se evalúa en todos los caminos. En el ternario abreviado,
                // su propio valor también representa la rama verdadera sin más efectos.
                $marcoTernario['base'] = $this->contexto->alcances->capturar();
                if ($marcoTernario['nodo']->if === null) {
                    $marcoTernario['ramas'][] = $marcoTernario['base'];
                }
                $this->contexto->alcances->restaurar($marcoTernario['base']);
            } elseif ($marcoTernario['nodo']->if !== null && $marcoTernario['nodo']->if === $nodo) {
                $marcoTernario['ramas'][] = $this->contexto->alcances->capturar();
                $this->contexto->alcances->restaurar($marcoTernario['base']);
            } elseif ($marcoTernario['nodo']->else === $nodo) {
                $marcoTernario['ramas'][] = $this->contexto->alcances->capturar();
                $this->contexto->alcances->fusionar($marcoTernario['ramas']);
                array_pop($this->ternarios);
            }
            unset($marcoTernario);
        }
        if (($nodo instanceof Stmt\While_ || $nodo instanceof Stmt\Do_ || $nodo instanceof Stmt\For_ || $nodo instanceof Stmt\Foreach_)
            && $this->bucles !== []) {
            $indiceBucle = array_key_last($this->bucles);
            $marcoBucle = $this->bucles[$indiceBucle];
            if ($marcoBucle['nodo'] === $nodo) {
                // Una iteración no basta para modelar un bucle: un valor puede llegar desde
                // una iteración anterior. Unimos entrada y salida para no perder ese taint.
                // do-while ejecuta siempre el cuerpo al menos una vez.
                // La salida puede producirse por condición falsa, break o por una
                // iteración posterior a continue. Conservamos cada estado por separado.
                $estados = $nodo instanceof Stmt\Do_
                    ? [$this->contexto->alcances->capturar()]
                    : [$marcoBucle['inicial'], $this->contexto->alcances->capturar()];
                $estados = array_merge($estados, $marcoBucle['salidas'], $marcoBucle['continuaciones']);
                $this->contexto->alcances->fusionar($estados);
                $anidamiento = $this->buclesExteriores + count($this->bucles);
                $this->refinarBucle($nodo, $anidamiento);
                $this->repasarBucle($nodo, $anidamiento);

                array_pop($this->bucles);
                if (($this->controles[array_key_last($this->controles)]['tipo'] ?? null) === 'bucle') {
                    array_pop($this->controles);
                }
            }
        }
        if ($this->ramasIf !== []) {
            $indice = array_key_last($this->ramasIf);
            if ($this->ramasIf[$indice]['condicion'] === $nodo) {
                // Las asignaciones dentro de la condición ocurren en todos los caminos.
                $this->ramasIf[$indice]['inicial'] = $this->contexto->alcances->capturar();
                $this->ramasIf[$indice]['condicion'] = null;
            }
        }
        if ($this->ramasSwitch !== []) {
            $indice = array_key_last($this->ramasSwitch);
            if ($this->ramasSwitch[$indice]['condicion'] === $nodo) {
                $this->ramasSwitch[$indice]['inicial'] = $this->contexto->alcances->capturar();
                $this->ramasSwitch[$indice]['condicion'] = null;
            }
        }

        if ($nodo instanceof Stmt\Switch_ && $this->ramasSwitch !== []) {
            $indice = array_key_last($this->ramasSwitch);
            $marco = $this->ramasSwitch[$indice];
            if ($marco['tieneCaso']) {
                $marco['ramas'][] = $this->contexto->alcances->capturar();
            }
            // Un break/continue que abandona este switch conserva el estado exacto
            // del punto de salida, aunque haya instrucciones inalcanzables después.
            $marco['ramas'] = array_merge($marco['ramas'], $marco['salidasBreak']);
            if (!$marco['tieneDefault']) {
                // Si ningún case coincide, el switch no modifica el estado.
                $marco['ramas'][] = $marco['inicial'];
            }
            $this->contexto->alcances->fusionar($marco['ramas']);
            array_pop($this->ramasSwitch);
            if (($this->controles[array_key_last($this->controles)]['tipo'] ?? null) === 'switch') {
                array_pop($this->controles);
            }
        }

        if ($nodo instanceof Stmt\If_ && $this->ramasIf !== []) {
            $indice = array_key_last($this->ramasIf);
            $marco = $this->ramasIf[$indice];
            $marco['ramas'][] = $this->contexto->alcances->capturar();

            // Una rama que termina incondicionalmente no puede contaminar el estado
            // que alcanza las instrucciones posteriores al if.
            $ramasContinuables = [];
            $indiceRama = 0;
            if (!$this->sentenciasTerminan($nodo->stmts)) {
                $ramasContinuables[] = $marco['ramas'][$indiceRama];
            }
            foreach ($nodo->elseifs as $elseif) {
                $indiceRama++;
                if (!$this->sentenciasTerminan($elseif->stmts)) {
                    $ramasContinuables[] = $marco['ramas'][$indiceRama];
                }
            }
            if ($nodo->else !== null) {
                $indiceRama++;
                if (!$this->sentenciasTerminan($nodo->else->stmts)) {
                    $ramasContinuables[] = $marco['ramas'][$indiceRama];
                }
            } else {
                // La condición puede ser falsa: también existe el camino sin rama.
                $ramasContinuables[] = $marco['inicial'];
            }

            // Si todas las ramas terminan, el código posterior es inalcanzable.
            // Conservamos el estado anterior en ese caso: es más seguro que inventar
            // un estado vacío para código que el analizador todavía recorrerá.
            $this->contexto->alcances->fusionar(
                $ramasContinuables !== [] ? $ramasContinuables : $marco['ramas']
            );
            array_pop($this->ramasIf);
        }

        if ($nodo instanceof Expr\Closure) {
            $estadoLocal = $this->contexto->alcances->capturar();
            $porReferencia = [];
            foreach ($nodo->uses as $uso) {
                if ($uso->byRef && $uso->var instanceof Expr\Variable && is_string($uso->var->name)) {
                    $porReferencia[] = $uso->var->name;
                }
            }
            $this->contexto->alcances->cerrar();
            // Los alias creados dentro de una closure entre capturas por referencia
            // siguen existiendo en el ámbito exterior después de invocarla.
            foreach ($estadoLocal['referencias'] ?? [] as $grupoReferencia) {
                $capturadas = array_values(array_intersect($grupoReferencia, $porReferencia));
                if (count($capturadas) > 1) {
                    $primera = array_shift($capturadas);
                    foreach ($capturadas as $alias) {
                        $this->contexto->alcances->enlazarReferencia($primera, $alias);
                    }
                }
            }
            foreach ($porReferencia as $nombre) {
                if (isset($estadoLocal['variables'][$nombre])) {
                    $this->contexto->alcances->elevar($nombre, $estadoLocal['variables'][$nombre]);
                    $this->contexto->alcances->elevarDimensiones($nombre, $estadoLocal['variables'][$nombre]);
                }
                if (isset($estadoLocal['claves'][$nombre])) {
                    $this->contexto->alcances->elevarClaves($nombre, $estadoLocal['claves'][$nombre]);
                }
                if (isset($estadoLocal['objetos'][$nombre])) {
                    $this->contexto->alcances->asignarObjeto($nombre, $estadoLocal['objetos'][$nombre]);
                } else {
                    $this->contexto->alcances->quitarObjeto($nombre);
                }
            }
        } elseif ($nodo instanceof Node\FunctionLike) {
            $this->contexto->alcances->cerrar();
        }
        if ($nodo instanceof Stmt\ClassMethod) {
            $this->contexto->salirMetodo();
            if ($this->propiedadesClase !== []) {
                $indice = array_key_last($this->propiedadesClase);
                foreach ($this->propiedadesDeClaseActual() as $clave => $nivel) {
                    $this->propiedadesClase[$indice][$clave] = Nivel::max($this->propiedadesClase[$indice][$clave] ?? Nivel::SEGURO, $nivel);
                }
            }
        }
        if ($nodo instanceof Stmt\ClassLike) {
            array_pop($this->propiedadesClase);
            $this->contexto->salirClase();
        }
        return null;
    }

    /** @return array<string,Nivel> */
    private function propiedadesDeClaseActual(): array
    {
        $prefijo = $this->contexto->clavePropiedad('');
        return $prefijo === null ? [] : $this->contexto->alcances->propiedadesConPrefijo($prefijo);
    }

    private function registrarVariablesForeach(Stmt\Foreach_ $nodo): void
    {
        $nivel = $this->contexto->nivel($nodo->expr);
        $contextos = $this->nivelesPorContexto($nodo->expr);
        $esObjetoDeEntrada = $this->contexto->clasificador->esObjetoDeEntrada($nodo->expr);
        $this->registrarAsignacion($nodo->valueVar, $nivel, false);
        $this->registrarContextos($nodo->valueVar, $contextos, $esObjetoDeEntrada);
        if ($nodo->keyVar !== null) {
            $this->registrarAsignacion($nodo->keyVar, $nivel, false);
        }
    }

    /**
     * Nivel de una expresión en cada contexto de escape: h($x) sigue contaminado para SQL,
     * pero no para HTML.
     *
     * @return array<string,Nivel>
     */
    private function nivelesPorContexto(Expr $expr): array
    {
        $niveles = [];
        foreach ($this->contexto->clasificador->saneadoresPorContexto() as $contexto => $saneadores) {
            $niveles[$contexto] = $this->contexto->nivel($expr, $saneadores);
        }
        return $niveles;
    }

    /** @return array<string,Nivel> */
    private function nivelesTrasConcatenar(string $variable, Expr $expr): array
    {
        $alcances = $this->contexto->alcances;
        $niveles = $this->nivelesPorContexto($expr);
        foreach ($niveles as $contexto => $nivel) {
            $previo = $alcances->nivelContexto($variable, $contexto) ?? $alcances->nivelDe($variable) ?? Nivel::SEGURO;
            $niveles[$contexto] = Nivel::max($previo, $nivel === Nivel::SEGURO ? $nivel : Nivel::max($nivel, Nivel::DINAMICO));
        }
        return $niveles;
    }

    /** @param array<string,Nivel> $contextos */
    private function registrarContextos(Node $destino, array $contextos, bool $esObjetoDeEntrada): void
    {
        if (!$destino instanceof Expr\Variable || !is_string($destino->name)) {
            return;
        }
        $alcances = $this->contexto->alcances;
        $general = $alcances->nivelDe($destino->name) ?? Nivel::DESCONOCIDO;
        foreach ($contextos as $contexto => $nivel) {
            if ($nivel->value < $general->value) {
                $alcances->asignarContexto($destino->name, $contexto, $nivel);
            }
        }
        if ($esObjetoDeEntrada) {
            $alcances->asignarContexto($destino->name, 'objeto', Nivel::CONTAMINADO);
        }
    }

    /** Efectos de funciones nativas sobre sus argumentos o sobre el ámbito local. */
    private function aplicarEfectosFuncionNativa(Expr\FuncCall $llamada, string $funcion): void
    {
        $args = Clasificador::argumentos($llamada);
        $alcances = $this->contexto->alcances;
        if ($funcion === 'extract') {
            if ($this->contexto->nivel($args[0] ?? null) !== Nivel::CONTAMINADO) {
                return;
            }
            $opcion = $args[1]->value ?? null;
            $respetaExistentes = $opcion instanceof Expr\ConstFetch
                && strtoupper($opcion->name->getLast()) === 'EXTR_SKIP';
            if (!$respetaExistentes) {
                foreach (array_keys($alcances->actual()) as $variable) {
                    $alcances->elevar((string) $variable, Nivel::CONTAMINADO);
                    $alcances->elevarDimensiones((string) $variable, Nivel::CONTAMINADO);
                }
            }
            $alcances->asignar('*', Nivel::CONTAMINADO);
            return;
        }
        [$origen, $destino] = self::SALIDAS_POR_REFERENCIA[$funcion] ?? [null, null];
        if ($origen === null || !isset($args[$origen], $args[$destino])
            || $this->contexto->nivel($args[$origen]) !== Nivel::CONTAMINADO
            || (str_starts_with($funcion, 'preg_') && !$this->capturaTextoArbitrario($args[0]->value))) {
            return;
        }
        $this->registrarAsignacion($args[$destino]->value, Nivel::CONTAMINADO, false);
        if ($funcion !== 'preg_match' && $args[$destino]->value instanceof Expr\Variable && is_string($args[$destino]->value->name)) {
            $alcances->asignarClaves($args[$destino]->value->name, Nivel::CONTAMINADO);
        }
    }

    /**
     * Un patrón literal sin comodines, como /^(\d+)$/, valida lo que captura. Con patrones
     * dinámicos no hay evidencia suficiente y se conserva el nivel desconocido.
     */
    private function capturaTextoArbitrario(Expr $patron): bool
    {
        if (!$patron instanceof Node\Scalar\String_) {
            return false;
        }
        $sinEscapes = preg_replace('/\\\\[^SDW]/', '', $patron->value) ?? $patron->value;
        return preg_match('/\\\\[SDW]|\[\^/', $sinEscapes) === 1
            || str_contains(preg_replace('/\[[^\]]*\]/', '', $sinEscapes) ?? '', '.');
    }

    /**
     * Propaga escrituras contaminadas a propiedades de objetos pasados a métodos locales.
     * En esta primera versión el despacho se limita a llamadas inequívocas sobre $this.
     */
    private function aplicarEfectosMetodoSobreParametros(Expr\MethodCall $llamada): void
    {
        if (!$llamada->name instanceof Node\Identifier || $this->contexto->indiceMetodos === null) {
            return;
        }
        $claseReceptor = $this->claseReceptorMetodo($llamada->var);
        if ($claseReceptor === null) {
            return;
        }

        $efectos = $this->contexto->indiceMetodos->efectosPropiedadesParametros(
            $claseReceptor,
            $llamada->name->toString()
        );
        foreach ($efectos as $indice => $propiedades) {
            if (!isset($llamada->args[$indice])) {
                continue;
            }
            $argumento = $llamada->args[$indice]->value;
            $identidad = null;
            $esThis = $this->contexto->clasificador->esThis($argumento);
            if ($argumento instanceof Expr\Variable && is_string($argumento->name)) {
                $identidad = $this->contexto->alcances->identidadObjeto($argumento->name);
            }
            if (!$esThis && $identidad === null) {
                continue;
            }

            foreach ($propiedades as $propiedad => $efecto) {
                $nivel = ($efecto['fuente'] ?? false) ? Nivel::CONTAMINADO : Nivel::SEGURO;
                foreach ($efecto['parametros'] ?? [] as $indiceDependencia) {
                    if (isset($llamada->args[$indiceDependencia])) {
                        $nivel = Nivel::max(
                            $nivel,
                            $this->contexto->nivel($llamada->args[$indiceDependencia]->value)
                        );
                    }
                }
                $clave = $esThis
                    ? $this->contexto->clavePropiedad($propiedad)
                    : strtolower($identidad . '::$objeto->' . $propiedad);
                if ($clave !== null) {
                    $this->contexto->alcances->elevarPropiedad($clave, $nivel);
                }
            }
        }

        // Los parámetros declarados por referencia pueden modificar directamente
        // la variable (o ubicación) del llamador.
        $efectosReferencia = $this->contexto->indiceMetodos->efectosReferenciasParametros(
            $claseReceptor,
            $llamada->name->toString()
        );
        foreach ($efectosReferencia as $indice => $efecto) {
            if (!isset($llamada->args[$indice])) {
                continue;
            }
            $nivel = ($efecto['fuente'] ?? false) ? Nivel::CONTAMINADO : Nivel::SEGURO;
            foreach ($efecto['parametros'] ?? [] as $indiceDependencia) {
                if (isset($llamada->args[$indiceDependencia])) {
                    $nivel = Nivel::max(
                        $nivel,
                        $this->contexto->nivel($llamada->args[$indiceDependencia]->value)
                    );
                }
            }
            $this->registrarAsignacion($llamada->args[$indice]->value, $nivel, true);
        }
    }

    /** Aplica efectos resumidos de funciones locales sobre argumentos y referencias. */
    /**
     * Una llamada dinámica puede apuntar a cualquier callable y aceptar parámetros
     * por referencia. Contaminamos argumentos y propiedades de objetos alcanzables.
     */
    private function contaminarLlamadaDinamica(Expr\FuncCall|Expr\MethodCall|Expr\StaticCall $llamada): void
    {
        foreach ($llamada->args as $argumento) {
            $valor = $argumento->value;
            $this->registrarAsignacion($valor, Nivel::CONTAMINADO, true);
            if ($valor instanceof Expr\Variable && is_string($valor->name)
                && ($identidad = $this->contexto->alcances->identidadObjeto($valor->name)) !== null) {
                $this->contexto->alcances->contaminarPropiedadesObjeto($identidad);
            }
        }

        if ($llamada instanceof Expr\MethodCall) {
            if ($this->contexto->clasificador->esThis($llamada->var)) {
                $this->contexto->alcances->contaminarPropiedades();
            } elseif ($llamada->var instanceof Expr\Variable && is_string($llamada->var->name)
                && ($identidad = $this->contexto->alcances->identidadObjeto($llamada->var->name)) !== null) {
                $this->contexto->alcances->contaminarPropiedadesObjeto($identidad);
            }
        }
    }

    private function aplicarEfectosFuncionSobreParametros(Expr\FuncCall $llamada): void
    {
        if (!$llamada->name instanceof Node\Name) {
            return;
        }
        $this->aplicarEfectosFuncionNativa($llamada, strtolower($llamada->name->getLast()));
        if ($this->contexto->indiceMetodos === null) {
            return;
        }
        $nombre = $llamada->name->getAttribute('resolvedName');
        if ($nombre instanceof Node\Name) {
            $nombreFuncion = $nombre->toString();
        } else {
            // NameResolver deja namespacedName cuando una función no cualificada
            // puede resolverse primero en el namespace y después en el global.
            $candidatoNamespace = $llamada->name->getAttribute('namespacedName');
            $nombreFuncion = $candidatoNamespace instanceof Node\Name
                ? $candidatoNamespace->toString()
                : $llamada->name->toString();
            if ($candidatoNamespace instanceof Node\Name
                && !$this->contexto->indiceMetodos->funcionIndexada($nombreFuncion)) {
                $nombreFuncion = $llamada->name->toString();
            }
        }

        $efectos = $this->contexto->indiceMetodos->efectosPropiedadesFuncion($nombreFuncion);
        foreach ($efectos as $indice => $propiedades) {
            if (!isset($llamada->args[$indice])) {
                continue;
            }
            $argumento = $llamada->args[$indice]->value;
            $identidad = null;
            $esThis = $this->contexto->clasificador->esThis($argumento);
            if ($argumento instanceof Expr\Variable && is_string($argumento->name)) {
                $identidad = $this->contexto->alcances->identidadObjeto($argumento->name);
            }
            if (!$esThis && $identidad === null) {
                continue;
            }
            foreach ($propiedades as $propiedad => $efecto) {
                $nivel = ($efecto['fuente'] ?? false) ? Nivel::CONTAMINADO : Nivel::SEGURO;
                foreach ($efecto['parametros'] ?? [] as $indiceDependencia) {
                    if (isset($llamada->args[$indiceDependencia])) {
                        $nivel = Nivel::max($nivel, $this->contexto->nivel($llamada->args[$indiceDependencia]->value));
                    }
                }
                $clave = $esThis
                    ? $this->contexto->clavePropiedad($propiedad)
                    : strtolower($identidad . '::$objeto->' . $propiedad);
                if ($clave !== null) {
                    $this->contexto->alcances->elevarPropiedad($clave, $nivel);
                }
            }
        }

        $efectosReferencia = $this->contexto->indiceMetodos->efectosReferenciasFuncion($nombreFuncion);
        foreach ($efectosReferencia as $indice => $efecto) {
            if (!isset($llamada->args[$indice])) {
                continue;
            }
            $nivel = ($efecto['fuente'] ?? false) ? Nivel::CONTAMINADO : Nivel::SEGURO;
            foreach ($efecto['parametros'] ?? [] as $indiceDependencia) {
                if (isset($llamada->args[$indiceDependencia])) {
                    $nivel = Nivel::max($nivel, $this->contexto->nivel($llamada->args[$indiceDependencia]->value));
                }
            }
            $this->registrarAsignacion($llamada->args[$indice]->value, $nivel, true);
        }
    }

    /**
     * Resuelve el argumento real al que apunta una función/método que devuelve
     * una referencia directa a uno de sus parámetros.
     */
    private function argumentoReferenciaRetorno(Expr\FuncCall|Expr\MethodCall $llamada): ?Expr
    {
        $indice = $this->contexto->indiceMetodos;
        if ($indice === null) {
            return null;
        }

        $indiceParametro = null;
        if ($llamada instanceof Expr\FuncCall && $llamada->name instanceof Node\Name) {
            $resuelto = $llamada->name->getAttribute('resolvedName');
            if ($resuelto instanceof Node\Name) {
                $nombre = $resuelto->toString();
            } else {
                $candidato = $llamada->name->getAttribute('namespacedName');
                $nombre = $candidato instanceof Node\Name ? $candidato->toString() : $llamada->name->toString();
                if ($candidato instanceof Node\Name && !$indice->funcionIndexada($nombre)) {
                    $nombre = $llamada->name->toString();
                }
            }
            $indiceParametro = $indice->parametroReferenciaRetornoFuncion($nombre);
        } elseif ($llamada instanceof Expr\MethodCall
            && $llamada->name instanceof Node\Identifier
            && ($clase = $this->claseReceptorMetodo($llamada->var)) !== null) {
            $indiceParametro = $indice->parametroReferenciaRetornoMetodo($clase, $llamada->name->toString());
        }

        if ($indiceParametro === null || !($llamada->args[$indiceParametro] ?? null) instanceof Node\Arg) {
            return null;
        }
        $argumento = $llamada->args[$indiceParametro]->value;
        return $argumento instanceof Expr ? $argumento : null;
    }

    /** Resuelve el tipo del receptor solo con información local inequívoca. */
    private function claseReceptorMetodo(Expr $receptor): ?string
    {
        $indice = $this->contexto->indiceMetodos;
        $claseActual = $this->contexto->claseActual();
        if ($indice === null || $claseActual === null) {
            return null;
        }
        if ($this->contexto->clasificador->esThis($receptor)) {
            return $claseActual;
        }

        $tipoReceptor = null;
        if ($receptor instanceof Expr\Variable && is_string($receptor->name)
            && $this->contexto->metodoActual() !== null) {
            $tipoReceptor = $indice->tipoVariable($claseActual, $this->contexto->metodoActual(), $receptor->name);
        } elseif ($receptor instanceof Expr\PropertyFetch
            && $receptor->name instanceof Node\Identifier) {
            if ($this->contexto->clasificador->esThis($receptor->var)) {
                $tipoReceptor = $indice->tipoPropiedad($claseActual, $receptor->name->toString());
            } elseif ($receptor->var instanceof Expr\Variable && is_string($receptor->var->name)
                && $this->contexto->metodoActual() !== null) {
                $tipoBase = $indice->tipoVariable($claseActual, $this->contexto->metodoActual(), $receptor->var->name);
                if ($tipoBase !== null) {
                    $tipoReceptor = $indice->tipoPropiedad($tipoBase, $receptor->name->toString());
                }
            }
        }

        return $tipoReceptor;
    }

    /**
     * Registra el estado de cada estructura abandonada por break/continue.
     * El índice de control sigue el orden exterior-interior de las estructuras activas.
     */
    private function registrarSalidaControl(Stmt\Break_|Stmt\Continue_ $nodo): void
    {
        $nivel = $nodo->num === null
            ? 1
            : ($nodo->num instanceof Node\Scalar\Int_ ? $nodo->num->value : null);

        if ($nivel === null || $nivel < 1) {
            $objetivos = array_slice($this->controles, 0);
        } else {
            $indiceObjetivo = count($this->controles) - $nivel;
            $objetivos = $indiceObjetivo < 0
                ? array_slice($this->controles, 0)
                : array_slice($this->controles, $indiceObjetivo);
        }

        $estado = $this->contexto->alcances->capturar();
        $indiceObjetivo = $nivel === null || $nivel < 1
            ? 0
            : count($this->controles) - $nivel;
        $objetivoEsSwitch = ($this->controles[$indiceObjetivo]['tipo'] ?? null) === 'switch';

        foreach ($objetivos as $desplazamiento => $control) {
            if ($control['tipo'] === 'switch' && $control['indiceSwitch'] !== null
                && isset($this->ramasSwitch[$control['indiceSwitch']])) {
                $this->ramasSwitch[$control['indiceSwitch']]['salidasBreak'][] = $estado;
            }

            if ($control['tipo'] === 'bucle' && $control['indiceBucle'] !== null
                && isset($this->bucles[$control['indiceBucle']])) {
                $esObjetivo = $desplazamiento === 0;
                if ($nivel === null || $nivel < 1) {
                    $this->bucles[$control['indiceBucle']]['salidas'][] = $estado;
                    $this->bucles[$control['indiceBucle']]['continuaciones'][] = $estado;
                } elseif ($esObjetivo && $nodo instanceof Stmt\Continue_ && !$objetivoEsSwitch) {
                    $this->bucles[$control['indiceBucle']]['continuaciones'][] = $estado;
                } else {
                    $this->bucles[$control['indiceBucle']]['salidas'][] = $estado;
                }
            }
        }
    }

    /**
     * Reaplica el cuerpo del bucle hasta estabilizar el estado abstracto.
     *
     * La primera pasada ya la realizó el recorrido principal. Las siguientes propagan
     * dependencias entre iteraciones (por ejemplo, $a = $b; $b = $_GET['q']).
     */
    private function refinarBucle(Stmt\While_|Stmt\Do_|Stmt\For_|Stmt\Foreach_ $bucle, int $anidamiento): void
    {
        if ($bucle instanceof Stmt\While_) {
            $nodos = array_merge([$bucle->cond], $bucle->stmts);
        } elseif ($bucle instanceof Stmt\Do_) {
            $nodos = array_merge($bucle->stmts, [$bucle->cond]);
        } elseif ($bucle instanceof Stmt\For_) {
            $nodos = array_merge($bucle->cond, $bucle->stmts, $bucle->loop);
        } else {
            // La expresión iterable y la asignación de variables foreach ya se evaluaron.
            $nodos = $bucle->stmts;
        }

        if ($nodos === []) {
            return;
        }
        // Cada nivel de anidamiento multiplica las pasadas: sin límite, un fichero con muchos
        // bucles anidados bloquearía el análisis.
        if ($anidamiento > self::MAX_BUCLES_ANIDADOS) {
            $this->contexto->alcances->contaminarTodo();
            return;
        }

        for ($iteracion = 0; $iteracion < 32; $iteracion++) {
            $antes = $this->contexto->alcances->capturar();
            $recorredor = new NodeTraverser();
            // Sin reglas: solo recalculamos el flujo de taint, sin duplicar hallazgos.
            $recorredor->addVisitor(new self($this->contexto, [], $anidamiento));
            $recorredor->traverse($nodos);

            $salida = $this->contexto->alcances->capturar();
            $this->contexto->alcances->fusionar([$antes, $salida]);
            $despues = $this->contexto->alcances->capturar();

            if ($despues === $antes) {
                return;
            }
        }

        // Si no converge dentro del límite, preferimos falsos positivos a falsos negativos.
        $this->contexto->alcances->contaminarTodo();
    }

    /**
     * Vuelve a aplicar las reglas al cuerpo con el estado ya convergido. Sin este repaso no se
     * detecta un sink que solo recibe datos contaminados a partir de la segunda iteración.
     */
    private function repasarBucle(Stmt\While_|Stmt\Do_|Stmt\For_|Stmt\Foreach_ $bucle, int $anidamiento): void
    {
        if ($this->reglas === [] || $this->enRepaso || $anidamiento > self::MAX_BUCLES_ANIDADOS) {
            return;
        }
        $alcances = $this->contexto->alcances;
        $convergido = $alcances->capturar();
        if ($bucle instanceof Stmt\Foreach_) {
            $this->registrarVariablesForeach($bucle);
        }
        $nodos = $bucle->stmts;
        if ($bucle instanceof Stmt\While_) {
            array_unshift($nodos, $bucle->cond);
        } elseif ($bucle instanceof Stmt\For_) {
            $nodos = array_merge($bucle->cond, $nodos, $bucle->loop);
        }

        $anterior = $this->contexto->establecerRepaso(true);
        try {
            $recorredor = new NodeTraverser();
            $recorredor->addVisitor(new self($this->contexto, $this->reglas, $anidamiento, true));
            $recorredor->traverse($nodos);
        } finally {
            $this->contexto->establecerRepaso($anterior);
        }
        $alcances->restaurar($convergido);
    }

    /**
     * Preindexa escrituras directas desde fuentes contaminadas para que la propagación entre
     * métodos no dependa de que el setter aparezca antes que el getter en el fichero.
     */
    private function preindexarPropiedadesTaint(Stmt\ClassLike $clase): void
    {
        $finder = new NodeFinder();
        foreach ($clase->getMethods() as $metodo) {
            foreach ([Expr\Assign::class, Expr\AssignRef::class, Expr\AssignOp::class] as $tipoAsignacion) {
                foreach ($finder->findInstanceOf($metodo->stmts ?? [], $tipoAsignacion) as $asignacion) {
                    $destino = $asignacion->var;
                    while ($destino instanceof Expr\ArrayDimFetch) {
                        $destino = $destino->var;
                    }
                    if (!$destino instanceof Expr\PropertyFetch
                        || !$this->contexto->clasificador->esThis($destino->var)
                        || !$destino->name instanceof Node\Identifier) {
                        continue;
                    }
                    $clave = $this->contexto->clavePropiedad($destino->name->toString());
                    if ($clave !== null && $this->contexto->nivel($asignacion->expr) !== Nivel::SEGURO) {
                        $this->contexto->alcances->elevarPropiedad($clave, $this->contexto->nivel($asignacion->expr));
                    }
                }
            }
        }
    }

    /**
     * Indica si una secuencia termina siempre mediante return/throw o mediante
     * un if completo cuyas ramas terminan. Es deliberadamente conservador:
     * no intenta demostrar terminación de bucles, switches ni try/catch.
     *
     * @param list<Stmt> $sentencias
     */
    private function sentenciasTerminan(array $sentencias): bool
    {
        foreach ($sentencias as $sentencia) {
            if ($sentencia instanceof Stmt\Return_ || $sentencia instanceof Stmt\Throw_
                || ($sentencia instanceof Stmt\Expression
                    && ($sentencia->expr instanceof Expr\Throw_ || $sentencia->expr instanceof Expr\Exit_))) {
                return true;
            }

            if ($sentencia instanceof Stmt\If_ && $sentencia->else !== null) {
                $termina = $this->sentenciasTerminan($sentencia->stmts);
                foreach ($sentencia->elseifs as $elseif) {
                    $termina = $termina && $this->sentenciasTerminan($elseif->stmts);
                }
                $termina = $termina && $this->sentenciasTerminan($sentencia->else->stmts);
                if ($termina) {
                    return true;
                }
            }
        }

        return false;
    }

    private function iniciarCasoSwitch(bool $esDefault): void
    {
        if ($this->ramasSwitch === []) {
            return;
        }

        $indice = array_key_last($this->ramasSwitch);
        $marco = &$this->ramasSwitch[$indice];
        if ($marco['tieneCaso']) {
            // Un case puede alcanzarse directamente o por caída desde el anterior.
            $anterior = $this->contexto->alcances->capturar();
            $marco['ramas'][] = $anterior;
            $this->contexto->alcances->fusionar([$marco['inicial'], $anterior]);
        } else {
            // El estado actual ya incluye los efectos de evaluar la expresión del switch.
            $marco['inicial'] = $this->contexto->alcances->capturar();
        }
        $marco['tieneCaso'] = true;
        if ($esDefault) {
            $marco['tieneDefault'] = true;
        }
        unset($marco);
    }

    private function iniciarRamaAlternativa(bool $esElse): void
    {
        if ($this->ramasIf === []) {
            return;
        }

        $indice = array_key_last($this->ramasIf);
        $this->ramasIf[$indice]['ramas'][] = $this->contexto->alcances->capturar();
        if ($esElse) {
            $this->ramasIf[$indice]['tieneElse'] = true;
        }
        // Cada rama parte del estado previo al if, no de la rama anterior.
        $this->contexto->alcances->restaurar($this->ramasIf[$indice]['inicial']);
    }

    private function abrirAmbito(Node\FunctionLike $funcion): void
    {
        $alcances = $this->contexto->alcances;
        $heredadas = [];
        $clavesHeredadas = [];
        $objetosHeredados = [];
        $referenciasHeredadas = [];
        $contextosHeredados = $funcion instanceof Expr\ArrowFunction || $funcion instanceof Expr\Closure
            ? $alcances->capturar()['contextos']
            : [];
        if ($funcion instanceof Expr\ArrowFunction) {
            $heredadas = $alcances->actual();
            $clavesHeredadas = $alcances->clavesActuales();
            $objetosHeredados = $alcances->capturar()['objetos'];
        } elseif ($funcion instanceof Expr\Closure) {
            $capturadas = array_filter(array_map(fn ($uso) => is_string($uso->var->name) ? $uso->var->name : null, $funcion->uses));
            $contextosHeredados = array_intersect_key($contextosHeredados, array_flip($capturadas));
            $capturadasPorReferencia = [];
            foreach ($funcion->uses as $uso) {
                if (!is_string($uso->var->name)) {
                    continue;
                }
                if ($uso->byRef) {
                    $capturadasPorReferencia[] = $uso->var->name;
                }
                if (($nivel = $alcances->nivelDe($uso->var->name)) !== null) {
                    $heredadas[$uso->var->name] = $nivel;
                }
                if (($nivel = $alcances->nivelClavesDe($uso->var->name)) !== null) {
                    $clavesHeredadas[$uso->var->name] = $nivel;
                }
                if (($identidad = $alcances->identidadObjeto($uso->var->name)) !== null) {
                    $objetosHeredados[$uso->var->name] = $identidad;
                }
            }
            foreach ($alcances->capturar()['referencias'] ?? [] as $grupoReferencia) {
                $capturadas = array_values(array_intersect($grupoReferencia, $capturadasPorReferencia));
                if (count($capturadas) > 1) {
                    $referenciasHeredadas[] = $capturadas;
                }
            }
        }
        $alcances->abrir($heredadas, $clavesHeredadas, $objetosHeredados, $referenciasHeredadas, $contextosHeredados);

        // Los parámetros escalares de las acciones públicas de un controlador llegan desde la URL.
        $esAccion = $funcion instanceof Stmt\ClassMethod
            && $funcion->isPublic()
            && !$funcion->isStatic()
            && !str_starts_with($funcion->name->toString(), '__')
            && !in_array($funcion->name->toLowerString(), ['initialize', 'beforefilter', 'afterfilter', 'beforerender', 'middleware', 'implementedevents'], true)
            && $this->contexto->enControlador();

        foreach ($funcion->getParams() as $param) {
            if (!$param->var instanceof Expr\Variable || !is_string($param->var->name)) {
                continue;
            }
            $tipo = $this->tipoSimple($param->type);
            // Un parámetro con el mismo nombre que una variable exterior es otra variable.
            $alcances->olvidarContextos($param->var->name);
            if ($esAccion && $tipo !== 'objeto' && !in_array($tipo, self::TIPOS_SEGUROS, true)) {
                $alcances->asignar($param->var->name, Nivel::CONTAMINADO);
            } elseif (in_array($tipo, self::TIPOS_SEGUROS, true)) {
                $alcances->asignar($param->var->name, Nivel::SEGURO);
            }
        }
    }

    private function tipoSimple(?Node $tipo): ?string
    {
        if ($tipo === null) {
            return null;
        }
        if ($tipo instanceof Node\NullableType) {
            return $this->tipoSimple($tipo->type);
        }
        if ($tipo instanceof Node\Identifier) {
            return $tipo->toLowerString();
        }
        if ($tipo instanceof Node\Name) {
            return 'objeto';
        }
        return 'mixto'; // tipos unión/intersección
    }

    /** Sigue la contaminación de las claves de los arrays por separado de la de sus valores. */
    private function registrarClaves(Node $destino, Expr $origen): void
    {
        $alcances = $this->contexto->alcances;
        $clasificador = $this->contexto->clasificador;
        if ($destino instanceof Expr\Variable && is_string($destino->name)) {
            $alcances->asignarClaves($destino->name, $clasificador->nivelClaves($origen));
            return;
        }
        if ($destino instanceof Expr\ArrayDimFetch) {
            // $a['literal'] = x  -> no cambia el nivel de las claves; $a[$k] = x -> depende de $k
            $base = $destino;
            $nivel = Nivel::SEGURO;
            while ($base instanceof Expr\ArrayDimFetch) {
                if ($base->dim !== null) {
                    $nivel = Nivel::max($nivel, $this->contexto->nivel($base->dim));
                }
                $base = $base->var;
            }
            if ($origen instanceof Expr\Array_) {
                $nivel = Nivel::max($nivel, $clasificador->nivelClaves($origen));
            }
            if ($base instanceof Expr\Variable && is_string($base->name)) {
                $alcances->elevarClaves($base->name, $nivel);
            }
        }
    }

    /**
     * Sigue alias locales de objetos creados con new. La identidad se pierde si la
     * asignación procede de una expresión cuyo objeto no puede resolverse estáticamente.
     */
    private function registrarIdentidadObjeto(Node $destino, Expr $origen): void
    {
        if (!$destino instanceof Expr\Variable || !is_string($destino->name)) {
            return;
        }

        $alcances = $this->contexto->alcances;
        if ($origen instanceof Expr\New_) {
            $alcances->asignarObjeto($destino->name, 'objeto@' . spl_object_id($origen));
            return;
        }
        if ($origen instanceof Expr\Variable && is_string($origen->name)) {
            $identidad = $alcances->identidadObjeto($origen->name);
            if ($identidad !== null) {
                $alcances->asignarObjeto($destino->name, $identidad);
                return;
            }
        }
        $alcances->quitarObjeto($destino->name);
    }

    /** Devuelve una ubicación estable para una dimensión de array con clave literal. */
    private function claveArrayReferencia(Expr\ArrayDimFetch $nodo): ?string
    {
        $dimensiones = [];
        $base = $nodo;
        while ($base instanceof Expr\ArrayDimFetch) {
            if ($base->dim instanceof Node\Scalar\String_) {
                $dimensiones[] = ['s', $base->dim->value];
            } elseif ($base->dim instanceof Node\Scalar\Int_) {
                $dimensiones[] = ['i', $base->dim->value];
            } else {
                return null;
            }
            $base = $base->var;
        }
        if (!$base instanceof Expr\Variable || !is_string($base->name)) {
            return null;
        }
        return '@array:' . $base->name . ':' . json_encode(array_reverse($dimensiones), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    /** Devuelve la clave abstracta de una propiedad que puede ser referenciada con =&. */
    private function clavePropiedadReferencia(Expr\PropertyFetch $nodo): ?string
    {
        if (!$nodo->name instanceof Node\Identifier) {
            return null;
        }
        if ($this->contexto->clasificador->esThis($nodo->var)) {
            return $this->contexto->clavePropiedad($nodo->name->toString());
        }
        if ($nodo->var instanceof Expr\Variable && is_string($nodo->var->name)) {
            $identidad = $this->contexto->alcances->identidadObjeto($nodo->var->name);
            if ($identidad !== null) {
                return strtolower($identidad . '::$objeto->' . $nodo->name->toString());
            }
        }
        return null;
    }

    private function registrarAsignacion(Node $destino, Nivel $nivel, bool $acumular): void
    {
        $alcances = $this->contexto->alcances;
        if ($destino instanceof Expr\Variable && is_string($destino->name)) {
            if ($acumular) {
                $alcances->elevar($destino->name, $nivel);
                $alcances->elevarDimensiones($destino->name, $nivel);
            } else {
                $alcances->olvidarDimensiones($destino->name);
                $alcances->asignar($destino->name, $nivel);
            }
            return;
        }
        // $this->propiedad = valor -> conserva el estado entre métodos de la misma clase.
        if ($destino instanceof Expr\PropertyFetch
            && $this->contexto->clasificador->esThis($destino->var)
            && $destino->name instanceof Node\Identifier
            && ($clave = $this->contexto->clavePropiedad($destino->name->toString())) !== null) {
            $acumular ? $alcances->elevarPropiedad($clave, $nivel) : $alcances->asignarPropiedad($clave, $nivel);
            return;
        }
        if ($destino instanceof Expr\PropertyFetch
            && $destino->var instanceof Expr\Variable
            && is_string($destino->var->name)
            && $destino->name instanceof Node\Identifier
            && ($identidad = $alcances->identidadObjeto($destino->var->name)) !== null) {
            $clave = strtolower($identidad . '::$objeto->' . $destino->name->toString());
            $acumular ? $alcances->elevarPropiedad($clave, $nivel) : $alcances->asignarPropiedad($clave, $nivel);
            return;
        }
        // $this->propiedad['x'] = valor y $datos['x'] = valor.
        if ($destino instanceof Expr\ArrayDimFetch) {
            $base = $destino;
            while ($base instanceof Expr\ArrayDimFetch) {
                $base = $base->var;
            }
            if ($base instanceof Expr\Variable && is_string($base->name)) {
                if (($claveArray = $this->claveArrayReferencia($destino)) !== null) {
                    $acumular
                        ? $alcances->elevarPropiedad($claveArray, $nivel)
                        : $alcances->asignarPropiedad($claveArray, $nivel);
                    $alcances->propagarDimension($claveArray, $nivel, $acumular);
                } else {
                    $alcances->elevarDimensiones($base->name, $nivel);
                }
                $alcances->elevar($base->name, $nivel);
            } elseif ($base instanceof Expr\PropertyFetch
                && $base->var instanceof Expr\Variable
                && is_string($base->var->name)
                && $base->name instanceof Node\Identifier
                && ($identidad = $alcances->identidadObjeto($base->var->name)) !== null) {
                $clave = strtolower($identidad . '::$objeto->' . $base->name->toString());
                $acumular ? $alcances->elevarPropiedad($clave, $nivel) : $alcances->asignarPropiedad($clave, $nivel);
            } elseif ($base instanceof Expr\PropertyFetch
                && $this->contexto->clasificador->esThis($base->var)
                && $base->name instanceof Node\Identifier
                && ($clave = $this->contexto->clavePropiedad($base->name->toString())) !== null) {
                $acumular ? $alcances->elevarPropiedad($clave, $nivel) : $alcances->asignarPropiedad($clave, $nivel);
            }
            return;
        }
        // list($a, $b) = ... / [$a, $b] = ...
        if ($destino instanceof Expr\List_ || $destino instanceof Expr\Array_) {
            foreach ($destino->items as $item) {
                if ($item !== null) {
                    $this->registrarAsignacion($item->value, $nivel, false);
                }
            }
        }
    }
}
