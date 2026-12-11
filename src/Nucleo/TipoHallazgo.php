<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Naturaleza del hallazgo; no representa su certeza ni su severidad. */
enum TipoHallazgo: string
{
    case VULNERABILIDAD = 'vulnerabilidad';
    case RIESGO_CONFIGURACION = 'riesgo_configuracion';
    case RECOMENDACION = 'recomendacion';
}
