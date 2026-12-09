<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

/** Grado de confianza sobre el origen de un valor. */
enum Nivel: int
{
    /** Literal o valor saneado (cast a entero, escapado...). */
    case SEGURO = 0;
    /** Origen no determinable (parámetro, propiedad, retorno de método...). */
    case DESCONOCIDO = 1;
    /** Construido dinámicamente (concatenación/interpolación) con partes no literales. */
    case DINAMICO = 2;
    /** Procede directamente de la entrada del usuario. */
    case CONTAMINADO = 3;

    public static function max(self ...$niveles): self
    {
        $max = self::SEGURO;
        foreach ($niveles as $nivel) {
            if ($nivel->value > $max->value) {
                $max = $nivel;
            }
        }
        return $max;
    }

    public function alMenos(self $otro): bool
    {
        return $this->value >= $otro->value;
    }
}
