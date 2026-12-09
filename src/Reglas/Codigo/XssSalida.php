<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

/** XSS por salida sin escapar: echo/print en código PHP y en plantillas de CakePHP. */
final class XssSalida extends ReglaBase
{
    private const ESCAPADORES = ['h', 'e', 'htmlspecialchars', 'htmlentities', 'strip_tags', 'json_encode', 'urlencode', 'rawurlencode', 'date', 'nl2br_h', 'csrf_token'];

    public function id(): string
    {
        return 'XSS_SALIDA';
    }

    public function titulo(): string
    {
        return 'Salida sin escapar (XSS)';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $expresiones = match (true) {
            $nodo instanceof Stmt\Echo_ => $nodo->exprs,
            $nodo instanceof Expr\Print_ => [$nodo->expr],
            $nodo instanceof Expr\Exit_ && $nodo->expr !== null && !$nodo->expr instanceof Node\Scalar\Int_ => [$nodo->expr],
            default => [],
        };
        if ($expresiones === []) {
            return;
        }
        $plantilla = $ctx->esPlantilla();
        foreach ($expresiones as $expr) {
            $nivel = $ctx->clasificador->nivel($expr, self::ESCAPADORES, $plantilla);
            if ($nivel === Nivel::CONTAMINADO) {
                $ctx->reportar($this, Severidad::ALTA, $nodo,
                    'Se imprime sin escapar un dato que procede de la petición del usuario.',
                    $plantilla ? 'Envuélvelo con h().' : 'Escápalo con htmlspecialchars()/e() o devuélvelo a través de una vista que escape.');
            } elseif ($plantilla && $nivel !== Nivel::SEGURO) {
                $ctx->reportar($this, Severidad::MEDIA, $nodo,
                    'La plantilla imprime una variable sin h(). CakePHP no escapa automáticamente.',
                    'Usa <?= h($variable) ?>; si contiene HTML confiable generado por el servidor, documenta por qué es seguro.');
            }
        }
    }
}
