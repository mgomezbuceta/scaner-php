<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas;

use PhpParser\Node;
use PhpParser\Node\Expr;

/** Utilidades comunes para inspeccionar llamadas en el AST. */
abstract class ReglaBase implements ReglaCodigo
{
    protected function funcion(Node $nodo): ?string
    {
        return ($nodo instanceof Expr\FuncCall && $nodo->name instanceof Node\Name)
            ? strtolower($nodo->name->getLast())
            : null;
    }

    protected function metodo(Node $nodo): ?string
    {
        if (($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall || $nodo instanceof Expr\StaticCall)
            && $nodo->name instanceof Node\Identifier) {
            return $nodo->name->toLowerString();
        }
        return null;
    }

    protected function claseEstatica(Node $nodo): ?string
    {
        return ($nodo instanceof Expr\StaticCall && $nodo->class instanceof Node\Name)
            ? strtolower($nodo->class->getLast())
            : null;
    }

    protected function arg(Node $llamada, int $indice): ?Expr
    {
        if (!$llamada instanceof Expr\CallLike || $llamada->isFirstClassCallable()) {
            return null;
        }
        $arg = $llamada->getArgs()[$indice] ?? null;
        return $arg?->value;
    }

    /**
     * Obtiene un argumento por nombre PHP 8 o, si no está nombrado, por posición.
     */
    protected function argPorNombre(Node $llamada, string $nombre, int $indice): ?Expr
    {
        if (!$llamada instanceof Expr\CallLike || $llamada->isFirstClassCallable()) {
            return null;
        }
        foreach ($llamada->getArgs() as $arg) {
            if ($arg->name instanceof Node\Identifier && $arg->name->toLowerString() === strtolower($nombre)) {
                return $arg->value;
            }
        }
        return $this->arg($llamada, $indice);
    }

    /** @return list<Expr> */
    protected function args(Node $llamada): array
    {
        if (!$llamada instanceof Expr\CallLike || $llamada->isFirstClassCallable()) {
            return [];
        }
        return array_map(fn (Node\Arg $a) => $a->value, $llamada->getArgs());
    }

    /** Devuelve true si la cadena de llamadas contiene una llamada estática a la clase indicada. */
    protected function cadenaContieneEstatica(Node $nodo, string $clase): bool
    {
        while ($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall) {
            $nodo = $nodo->var;
        }
        return $this->claseEstatica($nodo) === $clase;
    }
}
