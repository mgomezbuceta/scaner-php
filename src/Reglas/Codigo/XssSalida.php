<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

/** XSS por salida sin escapar: echo/print en código PHP y en plantillas de CakePHP. */
final class XssSalida extends ReglaBase
{
    private const ESCAPADORES = ['h', 'e', 'csrf_token'];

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
            $propiedadPersistidaDesconocida = $plantilla && $nivel === Nivel::DESCONOCIDO && $expr instanceof Expr\PropertyFetch;
            if ($nivel === Nivel::CONTAMINADO || $propiedadPersistidaDesconocida) {
                $ctx->reportar($this, Severidad::ALTA, $nodo,
                    $propiedadPersistidaDesconocida
                        ? 'Se imprime una propiedad de objeto en una plantilla sin evidencia de escape. Si procede de una entidad o dato persistido controlable por usuarios, puede producir XSS almacenado.'
                        : 'Se imprime sin escapar un dato que procede de la petición del usuario.',
                    $plantilla ? 'Envuélvelo con h().' : 'Escápalo con htmlspecialchars()/e() o devuélvelo a través de una vista que escape.',
                    $propiedadPersistidaDesconocida ? Certeza::POTENCIAL : Certeza::PROBABLE, identidad: $expr);
            }
        }
    }
}
