<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/**
 * Grado de certeza del hallazgo, independiente de su severidad.
 *
 * El análisis estático no demuestra por sí solo la explotabilidad en runtime.
 * Por eso POTENCIAL es el valor predeterminado; CONFIRMADA requiere validación
 * adicional y no debe asignarse únicamente por encontrar un patrón sintáctico.
 */
enum Certeza: string
{
    case CONFIRMADA = 'confirmada';
    case PROBABLE = 'probable';
    case POTENCIAL = 'potencial';
    case ENDURECIMIENTO = 'endurecimiento';

    public function etiqueta(): string
    {
        return match ($this) {
            self::CONFIRMADA => 'CONFIRMADA (validada)',
            self::PROBABLE => 'PROBABLE (requiere contraste)',
            self::POTENCIAL => 'POTENCIAL (requiere validación)',
            self::ENDURECIMIENTO => 'ENDURECIMIENTO (recomendación)',
        };
    }
}
