<?php

namespace App\Services;

class PathNormalizer
{
    public function normalizarCarpeta(string $ruta): string
    {
        return $this->normalizar($ruta);
    }

    public function normalizar(string $ruta): string
    {
        if (str_contains($ruta, '..')) {
            throw new InvalidArgumentException('Ruta no válida');
        }
        $ruta = str_replace('\\', '/', $ruta);
        $this->verifyContainment($ruta);
        return $ruta;
    }

    private function verifyContainment(string $ruta): void
    {
        $real = realpath($ruta);
        if ($real === false || !str_starts_with($real, '/srv/app/storage/')) {
            throw new InvalidArgumentException('Fuera del almacenamiento');
        }
    }
}
