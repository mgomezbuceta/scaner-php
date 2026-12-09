<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\ParserFactory;
use ScanerPhp\Nucleo\Proyecto;

/**
 * Índice conservador de dependencias parámetro-retorno por clase y método.
 *
 * Solo registra dependencias sintácticas demostrables. No infiere tipos de propiedades
 * ni intenta resolver dispatch dinámico.
 */
final class IndiceMetodos
{
    /** @var array<string,array<string,array{parametros:list<int>,fuente:bool}>> */
    private array $metodos = [];

    /** @var array<string,true> */
    private array $clasesAmbiguas = [];

    /** @var array<string,array<string,string>> short class name => property => short type name */
    private array $tiposPropiedades = [];

    public function __construct(Proyecto $proyecto, iterable $ficheros)
    {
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
                continue;
            }
            if ($ast === null) {
                continue;
            }
            $resolutor = new NodeTraverser();
            $resolutor->addVisitor(new NameResolver());
            $ast = $resolutor->traverse($ast);
            foreach ($finder->findInstanceOf($ast, Stmt\ClassLike::class) as $clase) {
                if (!$clase instanceof Stmt\Class_ || $clase->name === null) {
                    continue;
                }
                $nombreResuelto = $clase->getAttribute('namespacedName');
                $nombreClase = strtolower($nombreResuelto instanceof Node\Name
                    ? $nombreResuelto->toString()
                    : $clase->name->toString());
                if (isset($this->metodos[$nombreClase])) {
                    $this->clasesAmbiguas[$nombreClase] = true;
                    continue;
                }
                $this->indexarPropiedades($clase, $nombreClase);
                foreach ($clase->getMethods() as $metodo) {
                    $this->metodos[$nombreClase][strtolower($metodo->name->toString())] =
                        $this->resumir($metodo, $finder);
                }
            }
        }
        foreach (array_keys($this->clasesAmbiguas) as $clase) {
            unset($this->metodos[$clase]);
        }
    }

    public function tipoPropiedad(string $clase, string $propiedad): ?string
    {
        return $this->tiposPropiedades[strtolower($clase)][strtolower($propiedad)] ?? null;
    }

    /** @return array{parametros:list<int>,fuente:bool}|null */
    public function obtener(string $clase, string $metodo): ?array
    {
        return $this->metodos[strtolower($clase)][strtolower($metodo)] ?? null;
    }

    /**
     * Resuelve una llamada sobre un receptor de tipo desconocido solo si el nombre del
     * método identifica una única implementación en todo el proyecto.
     *
     * @return array{parametros:list<int>,fuente:bool}|null
     */
    public function obtenerUnicoPorMetodo(string $metodo): ?array
    {
        // Evita asociar métodos genéricos de librerías/frameworks a una implementación local.
        if (in_array(strtolower($metodo), [
            'get', 'set', 'has', 'all', 'find', 'first', 'save', 'create', 'update',
            'delete', 'remove', 'query', 'where', 'order', 'count', 'map', 'filter',
            'handle', 'render', 'format', 'toarray', 'jsonserialize', '__invoke',
        ], true)) {
            return null;
        }
        $encontrado = null;
        foreach ($this->metodos as $metodos) {
            if (!isset($metodos[strtolower($metodo)])) {
                continue;
            }
            if ($encontrado !== null) {
                return null;
            }
            $encontrado = $metodos[strtolower($metodo)];
        }
        return $encontrado;
    }

    private function indexarPropiedades(Stmt\Class_ $clase, string $nombreClase): void
    {
        foreach ($clase->stmts as $sentencia) {
            if (!$sentencia instanceof Stmt\Property || !$sentencia->type instanceof Node\Name) {
                continue;
            }
            $tipoResuelto = $sentencia->type->getAttribute('resolvedName');
            $tipo = $tipoResuelto instanceof Node\Name ? $tipoResuelto->toString() : $sentencia->type->toString();
            foreach ($sentencia->props as $propiedad) {
                $this->tiposPropiedades[$nombreClase][strtolower($propiedad->name->toString())] = $tipo;
            }
        }

        // Las propiedades promovidas del constructor también declaran su tipo.
        foreach ($clase->getMethods() as $metodo) {
            if (strtolower($metodo->name->toString()) !== '__construct') {
                continue;
            }
            foreach ($metodo->params as $parametro) {
                if ($parametro->flags !== 0 && $parametro->type instanceof Node\Name
                    && $parametro->var instanceof Expr\Variable && is_string($parametro->var->name)) {
                    $tipoResuelto = $parametro->type->getAttribute('resolvedName');
                    $tipo = $tipoResuelto instanceof Node\Name ? $tipoResuelto->toString() : $parametro->type->toString();
                    $this->tiposPropiedades[$nombreClase][strtolower($parametro->var->name)] = $tipo;
                }
            }
        }
    }

    /** @return array{parametros:list<int>,fuente:bool} */
    private function resumir(Stmt\ClassMethod $metodo, NodeFinder $finder): array
    {
        $parametros = [];
        foreach ($metodo->params as $indice => $parametro) {
            if ($parametro->var instanceof Expr\Variable && is_string($parametro->var->name)) {
                $parametros[$parametro->var->name] = $indice;
            }
        }

        // Propaga dependencias por asignaciones locales: $local = $param; return $local.
        $dependenciasVariables = [];
        $fuentesVariables = [];
        $asignaciones = $finder->findInstanceOf($metodo->stmts ?? [], Expr\Assign::class);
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
        return ['parametros' => $indices, 'fuente' => $fuente];
    }

    /** @param array<string,int> $parametros
     *  @param array<string,list<int>> $dependenciasVariables
     *  @return list<int>
     */
    private function dependenciasDe(Node $nodo, array $parametros, array $dependenciasVariables, NodeFinder $finder): array
    {
        $resultado = [];
        foreach ($finder->findInstanceOf($nodo, Expr\Variable::class) as $variable) {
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

    /** @param array<string,bool> $fuentesVariables */
    private function contieneFuente(Node $nodo, NodeFinder $finder, array $fuentesVariables): bool
    {
        foreach ($finder->findInstanceOf($nodo, Expr\Variable::class) as $variable) {
            if (is_string($variable->name)
                && (in_array($variable->name, Clasificador::SUPERGLOBALES, true) || ($fuentesVariables[$variable->name] ?? false))) {
                return true;
            }
        }
        foreach ($finder->findInstanceOf($nodo, Expr\MethodCall::class) as $llamada) {
            if ($llamada->name instanceof Node\Identifier
                && in_array($llamada->name->toLowerString(), ['input', 'getquery', 'getdata', 'getparam', 'all', 'getcontent'], true)) {
                return true;
            }
        }
        foreach ($finder->findInstanceOf($nodo, Expr\FuncCall::class) as $llamada) {
            if ($llamada->name instanceof Node\Name
                && in_array(strtolower($llamada->name->getLast()), ['request', 'old', 'filter_input'], true)) {
                return true;
            }
        }
        return false;
    }
}
