<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

final class Hallazgo
{
    public function __construct(
        public readonly string $regla,
        public readonly string $titulo,
        public readonly Severidad $severidad,
        public readonly string $fichero,
        public readonly int $linea,
        public readonly string $descripcion,
        public readonly string $recomendacion,
        public readonly string $fragmento = '',
        public readonly Certeza $certeza = Certeza::POTENCIAL,
        public readonly TipoHallazgo $tipo = TipoHallazgo::VULNERABILIDAD,
    ) {
    }

    /** Huella independiente del número de línea, para la baseline. */
    public function huella(): string
    {
        $fragmento = preg_replace('/\s+/', ' ', trim($this->fragmento)) ?? '';
        return sha1($this->regla . '|' . $this->fichero . '|' . $fragmento . '|' . $this->descripcion);
    }

    public function aArray(): array
    {
        return [
            'regla' => $this->regla,
            'titulo' => $this->titulo,
            'severidad' => strtolower($this->severidad->name),
            'certeza' => $this->certeza->value,
            'tipo' => $this->tipo->value,
            'fichero' => $this->fichero,
            'linea' => $this->linea,
            'descripcion' => $this->descripcion,
            'recomendacion' => $this->recomendacion,
            'fragmento' => $this->fragmento,
            'huella' => $this->huella(),
        ];
    }
}
