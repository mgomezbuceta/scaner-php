<?php
declare(strict_types=1);

namespace ScanerPhp\\Analisis;

use PhpParser\\Node;
use PhpParser\\NodeFinder;
use PhpParser\\Node\\Expr;
use PhpParser\\Node\\Stmt;
use PhpParser\\ParserFactory;
use ScanerPhp\\Nucleo\\Proyecto;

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
            } catch (\\PhpParser\\Error) {
                continue;
            }
            if ($ast === null) {
                continue;
            }
            foreach ($finder->findInstanceOf($ast, Stmt\\ClassLike::class) as $clase) {
                if (!$clase instanceof Stmt\\Class_ || $clase->name === null) {
                    continue;
                }
                $nombreClase = strtolower($clase->name->toString());
                if (isset($this->metodos[$nombreClase])) {
                    $this->clasesAmbiguas[$nombreClase] = true;
                    continue;
                }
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

    /** @return array{parametros:list<int>,fuente:bool}|null */
    public function obtener(string $clase, string $metodo): ?array
    {
        return $this->metodos[strtolower($clase)][strtolower($metodo)] ?? null;
    }

    /** @return array{parametros:list<int>,fuente:bool} */
    private function resumir(Stmt\\ClassMethod $metodo, NodeFinder $finder): array
    {
        $parametros = [];
        foreach ($metodo->params as $indice => $parametro) {
            if ($parametro->var instanceof Expr\\Variable && is_string($parametro->var->name)) {
                $parametros[$parametro->var->name] = $indice;
            }
        }
        $dependencias = [];
        $fuente = false;
        foreach ($finder->findInstanceOf($metodo->stmts ?? [], Stmt\\Return_::class) as $retorno) {
            if ($retorno->expr === null) {
                continue;
            }
            foreach ($finder->findInstanceOf($retorno->expr, Expr\\Variable::class) as $variable) {
                if (is_string($variable->name) && array_key_exists($variable->name, $parametros)) {
                    $dependencias[$parametros[$variable->name]] = true;
                }
                if (is_string($variable->name) && in_array($variable->name, Clasificador::SUPERGLOBALES, true)) {
                    $fuente = true;
                }
            }
            foreach ($finder->findInstanceOf($retorno->expr, Expr\\MethodCall::class) as $llamada) {
                if ($llamada->name instanceof Node\\Identifier
                    && in_array($llamada->name->toLowerString(), ['input', 'getquery', 'getdata', 'getparam', 'all', 'getcontent'], true)) {
                    $fuente = true;
                }
            }
            foreach ($finder->findInstanceOf($retorno->expr, Expr\\FuncCall::class) as $llamada) {
                if ($llamada->name instanceof Node\\Name
                    && in_array(strtolower($llamada->name->getLast()), ['request', 'old', 'filter_input'], true)) {
                    $fuente = true;
                }
            }
        }
        $indices = array_keys($dependencias);
        sort($indices);
        return ['parametros' => $indices, 'fuente' => $fuente];
    }
}
