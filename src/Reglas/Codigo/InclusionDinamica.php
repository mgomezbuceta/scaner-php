<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

final class InclusionDinamica extends ReglaBase
{
    public function id(): string
    {
        return 'INCLUSION_FICHEROS';
    }

    public function titulo(): string
    {
        return 'Inclusión de ficheros controlada por el usuario (LFI/RFI)';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $ruta = null;
        if ($nodo instanceof Expr\Include_) {
            $ruta = $nodo->expr;
        } elseif (in_array($this->metodo($nodo), ['render', 'element', 'view', 'make', 'settemplate', 'setlayout', 'settemplatepath', 'setlayoutpath'], true)
            && ($nodo instanceof Expr\MethodCall || $this->funcion($nodo) === 'view')) {
            $ruta = $this->arg($nodo, 0);
        } elseif ($this->funcion($nodo) === 'view') {
            $ruta = $this->arg($nodo, 0);
        }
        if ($ruta !== null && $ctx->nivel($ruta) === Nivel::CONTAMINADO) {
            $ctx->reportar($this, Severidad::CRITICA, $nodo,
                'La ruta del fichero/plantilla que se incluye procede de la petición del usuario.',
                'Resuelve el nombre contra una lista blanca fija; nunca uses la entrada directamente como ruta.');
        }
    }
}
