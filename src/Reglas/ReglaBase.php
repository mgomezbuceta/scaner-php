<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Clasificador;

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
        if (!$llamada instanceof Expr\CallLike || Clasificador::creaCallable($llamada)) {
            return null;
        }
        $arg = Clasificador::argumentos($llamada)[$indice] ?? null;
        return $arg?->value;
    }

    /**
     * Obtiene un argumento por nombre PHP 8 o, si no está nombrado, por posición.
     */
    protected function argPorNombre(Node $llamada, string $nombre, int $indice): ?Expr
    {
        if (!$llamada instanceof Expr\CallLike || Clasificador::creaCallable($llamada)) {
            return null;
        }
        foreach (Clasificador::argumentos($llamada) as $arg) {
            if ($arg->name instanceof Node\Identifier && $arg->name->toLowerString() === strtolower($nombre)) {
                return $arg->value;
            }
        }
        return $this->arg($llamada, $indice);
    }

    /** @return list<Expr> */
    protected function args(Node $llamada): array
    {
        if (!$llamada instanceof Expr\CallLike || Clasificador::creaCallable($llamada)) {
            return [];
        }
        return array_map(fn (Node\Arg $a) => $a->value, Clasificador::argumentos($llamada));
    }

    /**
     * Primera parte no vacía de una cadena concatenada o interpolada: la que decide el
     * esquema, el host o el directorio.
     */
    protected function primeraParte(Expr $expresion): Node
    {
        $partes = $this->partesCadena($expresion);
        foreach ($partes as $parte) {
            if (!($parte instanceof Node\Scalar\String_ || $parte instanceof Node\InterpolatedStringPart)
                || trim($parte->value) !== '') {
                return $parte;
            }
        }
        return $partes[0] ?? $expresion;
    }

    /** @return list<Node> partes de una cadena, en orden de escritura */
    protected function partesCadena(Node $expresion): array
    {
        if ($expresion instanceof Expr\BinaryOp\Concat) {
            return array_merge($this->partesCadena($expresion->left), $this->partesCadena($expresion->right));
        }
        return $expresion instanceof Node\Scalar\InterpolatedString ? array_values($expresion->parts) : [$expresion];
    }

    /** La URL empieza por un esquema HTTP(S) literal. */
    protected function esUrlHttp(Expr $expresion): bool
    {
        $primera = $this->primeraParte($expresion);
        return ($primera instanceof Node\Scalar\String_ || $primera instanceof Node\InterpolatedStringPart)
            && preg_match('#^\s*https?://#i', $primera->value) === 1;
    }

    /** El host es literal y está cerrado por '/': el dato externo solo puede elegir la ruta. */
    protected function esUrlConHostFijo(Expr $expresion): bool
    {
        $primera = $this->primeraParte($expresion);
        return ($primera instanceof Node\Scalar\String_ || $primera instanceof Node\InterpolatedStringPart)
            && preg_match('#^\s*https?://[^/\\\\?\#\s]+/#i', $primera->value) === 1;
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
