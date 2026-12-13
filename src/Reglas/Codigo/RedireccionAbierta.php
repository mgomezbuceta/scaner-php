<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class RedireccionAbierta extends ReglaBase
{
    public function id(): string
    {
        return 'REDIRECCION_ABIERTA';
    }

    public function titulo(): string
    {
        return 'Redirección abierta';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $destino = null;
        $metodo = $this->metodo($nodo);
        if ($this->funcion($nodo) === 'redirect') {
            $destino = $this->arg($nodo, 0);
        } elseif ($this->funcion($nodo) === 'header') {
            $cabecera = $this->argPorNombre($nodo, 'header', 0);
            if ($cabecera !== null && preg_match('/^\s*location\s*:/i', $this->prefijoLiteral($cabecera))) {
                $destino = $cabecera;
            }
        } elseif ($this->claseEstatica($nodo) === 'redirect' && in_array($metodo, ['to', 'away'], true)) {
            $destino = $this->arg($nodo, 0);
        } elseif ($nodo instanceof Expr\MethodCall && in_array($metodo, ['to', 'away'], true) && $this->funcion($nodo->var) === 'redirect') {
            $destino = $this->arg($nodo, 0);
        } elseif ($nodo instanceof Expr\MethodCall && $metodo === 'redirect' && $ctx->clasificador->esThis($nodo->var)) {
            $destino = $this->arg($nodo, 0); // CakePHP: $this->redirect($url)
        }
        // En CakePHP un array ['action' => ..., $id] es una ruta interna: no hay redirección abierta.
        if ($destino instanceof Expr\Array_) {
            return;
        }
        if ($destino !== null && $ctx->nivel($destino) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::MEDIA, $nodo,
                'Se redirige a una URL que procede de la petición del usuario (útil para phishing).',
                'Redirige solo a rutas internas: valida que la URL es relativa o que su host está en una lista blanca.');
        }
    }

    private function prefijoLiteral(Expr $expr): string
    {
        while ($expr instanceof Expr\BinaryOp\Concat) {
            $expr = $expr->left;
        }
        if ($expr instanceof Node\Scalar\String_) {
            return $expr->value;
        }
        if ($expr instanceof Node\Scalar\InterpolatedString && ($expr->parts[0] ?? null) instanceof Node\InterpolatedStringPart) {
            return $expr->parts[0]->value;
        }
        return '';
    }
}
