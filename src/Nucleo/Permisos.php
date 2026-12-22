<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Comprobación de permisos sin depender de la caché de stat de PHP. */
final class Permisos
{
    /** true si grupo y otros no tienen ningún permiso sobre la ruta. */
    public static function privados(string $ruta): bool
    {
        // Algunas versiones de PHP 8.3 no invalidan la caché de lstat() tras chmod().
        clearstatcache(true, $ruta);
        $permisos = fileperms($ruta);
        return $permisos !== false && ($permisos & 0077) === 0;
    }
}
