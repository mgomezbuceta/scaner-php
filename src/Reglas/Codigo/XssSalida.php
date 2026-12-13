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
    private function escapadores(Contexto $ctx): array
    {
        $escapadores = [];
        if ($ctx->proyecto->esCake()) $escapadores[] = 'h';
        if ($ctx->proyecto->esLaravel()) $escapadores[] = 'e';
        return $escapadores;
    }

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
            $nivel = $ctx->clasificador->nivel($expr, $this->escapadores($ctx), $plantilla);
            $contextoSalida = $ctx->contextoSalida($nodo->getStartFilePos());
            $escapeHtmlEnContextoInseguro = !in_array($contextoSalida, ['html', 'atributo'], true)
                && $this->contieneEscapeHtmlConEntrada($expr, $ctx);
            $propiedadPersistidaDesconocida = $plantilla && $nivel === Nivel::DESCONOCIDO && $expr instanceof Expr\PropertyFetch;
            if ($nivel === Nivel::CONTAMINADO || $propiedadPersistidaDesconocida || $escapeHtmlEnContextoInseguro) {
                $ctx->reportar($this, Severidad::ALTA, $nodo,
                    $escapeHtmlEnContextoInseguro
                        ? "Se usa un escapador HTML en contexto {$contextoSalida}; htmlspecialchars()/e() no protegen por sí solos JavaScript, CSS ni esquemas URL."
                        : ($propiedadPersistidaDesconocida
                            ? 'Se imprime una propiedad de objeto en una plantilla sin evidencia de escape. Si procede de una entidad o dato persistido controlable por usuarios, puede producir XSS almacenado.'
                            : 'Se imprime sin escapar un dato que procede de la petición del usuario.'),
                    $plantilla ? 'Envuélvelo con h().' : 'Escápalo con htmlspecialchars()/e() o devuélvelo a través de una vista que escape.',
                    ($propiedadPersistidaDesconocida || $escapeHtmlEnContextoInseguro) ? Certeza::POTENCIAL : Certeza::PROBABLE, identidad: $expr);
            }
        }
    }
    private function contieneEscapeHtmlConEntrada(Expr $expresion, Contexto $ctx): bool
    {
        $finder = new \PhpParser\NodeFinder();
        foreach ($finder->findInstanceOf($expresion, Expr\FuncCall::class) as $llamada) {
            $funcion = $this->funcion($llamada);
            if (!in_array($funcion, ['h', 'e', 'htmlspecialchars', 'htmlentities'], true)) {
                continue;
            }
            $argumento = $this->arg($llamada, 0);
            if ($argumento !== null && $ctx->nivel($argumento) === Nivel::CONTAMINADO) {
                return true;
            }
        }
        return false;
    }


}
