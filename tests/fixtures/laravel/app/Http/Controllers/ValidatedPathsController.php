<?php

namespace App\Http\Controllers;

use App\Services\PathNormalizer;

class ValidatedPathsController
{
    private PathNormalizer $normalizer;

    private function rutaTemporal($ruta): ?string
    {
        if (!is_string($ruta)
            || !str_starts_with($ruta, 'tmp/uploads/')
            || str_contains($ruta, '..')) {
            return null;
        }

        $real = realpath(storage_path($ruta));
        if ($real === false || !str_starts_with($real, storage_path('tmp/uploads/'))) {
            return null;
        }

        return $ruta;
    }

    public function leerRutaTemporal($request)
    {
        $path = $this->rutaTemporal($request->input('path'));
        unlink($path); // seguro: helper local exige prefijo y rechaza traversal
    }

    public function leerRutaNormalizada($request)
    {
        $path = $this->normalizer->normalizarCarpeta($request->input('path'));
        unlink($path); // seguro: el normalizador rechaza traversal y verifica contención
    }

    private function rutaSinValidar($ruta): ?string
    {
        return $ruta;
    }

    public function leerRutaSinValidar($request)
    {
        $path = $this->rutaSinValidar($request->input('path'));
        unlink($path); // RUTA_TRAVERSAL: el helper no valida la ruta
    }
}
