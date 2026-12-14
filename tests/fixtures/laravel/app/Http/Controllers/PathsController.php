<?php

namespace App\Http\Controllers;

class PathsController
{
    public function downloadLog(string $filename)
    {
        $path = storage_path('logs/imports/' . ltrim(basename($filename), '.'));
        return response()->download($path); // seguro: basename y directorio fijo acotan la ruta
    }


    public function downloadLogBasenameOnly(string $filename)
    {
        $path = storage_path('logs/imports/' . basename($filename));
        return response()->download($path); // RUTA_TRAVERSAL: basename('..') conserva el segmento padre
    }

    public function downloadRequestedFile($request)
    {
        $path = $request->input('path');
        return response()->download($path); // RUTA_TRAVERSAL: ruta completa controlada por la petición
    }
}
