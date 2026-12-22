<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class EjecucionCodigo extends ReglaBase
{
    /** Nombre de función => [índice, nombre] del argumento callable. */
    private const CALLBACKS = [
        'call_user_func' => [0, 'callback'],
        'call_user_func_array' => [0, 'callback'],
        'forward_static_call' => [0, 'callback'],
        'forward_static_call_array' => [0, 'callback'],
        'array_map' => [0, 'callback'],
        'array_filter' => [1, 'callback'],
        'usort' => [1, 'callback'],
        'uasort' => [1, 'callback'],
        'uksort' => [1, 'callback'],
        'array_walk' => [1, 'callback'],
        'array_walk_recursive' => [1, 'callback'],
        'array_reduce' => [1, 'callback'],
        'preg_replace_callback' => [1, 'callback'],
        'preg_replace_callback_array' => [0, 'pattern'],
        'register_shutdown_function' => [0, 'callback'],
        'set_error_handler' => [0, 'callback'],
        'set_exception_handler' => [0, 'callback'],
        'spl_autoload_register' => [0, 'callback'],
        'register_tick_function' => [0, 'callback'],
        'iterator_apply' => [1, 'callback'],
        'ob_start' => [0, 'callback'],
    ];

    public function id(): string
    {
        return 'CODIGO_EJECUCION';
    }

    public function titulo(): string
    {
        return 'Ejecución dinámica de código PHP';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        if ($nodo instanceof Expr\Eval_) {
            $contaminado = $ctx->nivel($nodo->expr) === Nivel::CONTAMINADO;
            $ctx->reportar($this, $contaminado ? Severidad::CRITICA : Severidad::ALTA, $nodo,
                $contaminado ? 'eval() ejecuta código procedente de la petición del usuario.' : 'Uso de eval().',
                'Elimina eval(); reescribe la lógica con estructuras de datos o un mapa de callbacks permitidos.');
            return;
        }

        $funcion = $this->funcion($nodo);
        if ($funcion === 'create_function') {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'create_function() equivale a eval() (y no existe desde PHP 8).', 'Sustitúyelo por una closure.');
            return;
        }
        if (in_array($funcion, ['preg_replace', 'preg_filter'], true) && ($patron = $this->arg($nodo, 0)) instanceof Node\Scalar\String_
            && preg_match('/^(.).*\1([a-zA-Z]*)$/s', $patron->value, $m) && str_contains($m[2], 'e')) {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'preg_replace() con el modificador /e (ejecuta código).', 'Usa preg_replace_callback().');
            return;
        }
        if ($funcion !== null && array_key_exists($funcion, self::CALLBACKS)) {
            [$indice, $nombre] = self::CALLBACKS[$funcion];
            if ($ctx->nivel($this->argPorNombre($nodo, $nombre, $indice)) === Nivel::CONTAMINADO) {
                $ctx->reportar($this, Severidad::CRITICA, $nodo,
                    "{$funcion}() invoca una función cuyo nombre controla el usuario.",
                    'Usa una lista blanca (match/array) de funciones permitidas.');
            }
            return;
        }
        // $funcion() / new $clase / $obj->$metodo() con nombre controlado por el usuario
        if ($nodo instanceof Expr\FuncCall && !$nodo->name instanceof Node\Name && $ctx->nivel($nodo->name) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::CRITICA, $nodo, 'Llamada a una función cuyo nombre controla el usuario.', 'Usa una lista blanca de funciones permitidas.');
        } elseif ($nodo instanceof Expr\New_ && $nodo->class instanceof Expr && $ctx->nivel($nodo->class) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'Se instancia una clase cuyo nombre controla el usuario.', 'Usa una lista blanca de clases permitidas.');
        } elseif ($nodo instanceof Expr\StaticCall
            && (($nodo->class instanceof Expr && $ctx->nivel($nodo->class) === Nivel::CONTAMINADO)
                || ($nodo->name instanceof Expr && $ctx->nivel($nodo->name) === Nivel::CONTAMINADO))) {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'Se invoca un método estático cuya clase o nombre controla el usuario.', 'Usa una lista blanca de clases y métodos permitidos.');
        } elseif (($nodo instanceof Expr\MethodCall || $nodo instanceof Expr\NullsafeMethodCall) && $nodo->name instanceof Expr && $ctx->nivel($nodo->name) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::ALTA, $nodo, 'Se invoca un método cuyo nombre controla el usuario.', 'Usa una lista blanca de métodos permitidos.');
        }
    }
}
