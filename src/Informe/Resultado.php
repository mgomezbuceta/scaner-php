<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;

final class Resultado
{
    /**
     * @param list<Hallazgo> $hallazgos visibles (tras baseline y filtro de severidad)
     * @param list<string> $avisos
     */
    public function __construct(
        public readonly Proyecto $proyecto,
        public readonly array $hallazgos,
        public readonly int $ficherosAnalizados,
        public readonly int $ocultosPorBaseline,
        public readonly int $ocultosPorSeveridad,
        public readonly array $avisos,
        public readonly float $segundos,
        public readonly array $seguimiento = [],
        public readonly bool $auditoriaCompleta = true,
    ) {
    }
}
