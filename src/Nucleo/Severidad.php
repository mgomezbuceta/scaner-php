<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

enum Severidad: int
{
    case BAJA = 1;
    case MEDIA = 2;
    case ALTA = 3;
    case CRITICA = 4;

    public static function desdeTexto(string $texto): self
    {
        return match (strtolower(trim($texto))) {
            'baja', 'low' => self::BAJA,
            'media', 'medium', 'moderate' => self::MEDIA,
            'alta', 'high' => self::ALTA,
            'critica', 'crítica', 'critical' => self::CRITICA,
            default => throw new \InvalidArgumentException("Severidad desconocida: {$texto}"),
        };
    }

    public function etiqueta(): string
    {
        return match ($this) {
            self::BAJA => 'BAJA',
            self::MEDIA => 'MEDIA',
            self::ALTA => 'ALTA',
            self::CRITICA => 'CRÍTICA',
        };
    }

    public function rebajar(): self
    {
        return self::from(max(1, $this->value - 1));
    }
}
