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

        return Storage::exists($ruta) ? $ruta : null;
    }

    public function leerRutaTemporal($request)
    {
        $path = $this->rutaTemporal($request->input('path'));
        file_get_contents($path); // seguro: helper local exige prefijo y rechaza traversal
    }

    public function leerRutaNormalizada($request)
    {
        $path = $this->normalizer->normalizarCarpeta($request->input('path'));
        file_get_contents($path); // seguro: el normalizador rechaza traversal y verifica contención
    }

    private function rutaSinValidar($ruta): ?string
    {
        return $ruta;
    }

    public function leerRutaSinValidar($request)
    {
        $path = $this->rutaSinValidar($request->input('path'));
        file_get_contents($path); // RUTA_TRAVERSAL: el helper no valida la ruta
    }
}
