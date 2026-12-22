<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Permisos;

/** Escritura atómica de informes sin permisos de lectura para grupo/otros. */
final class EscritorSeguro
{
    public static function escribir(string $destino, string $contenido): void
    {
        if (file_exists($destino) && !is_file($destino)) {
            // rename() sustituiría un dispositivo o una tubería (p. ej. /dev/null como root).
            throw new \RuntimeException('El destino del informe existe y no es un fichero regular.');
        }
        $directorio = dirname($destino);
        if (!is_dir($directorio) || !is_writable($directorio)) {
            throw new \RuntimeException('El directorio de destino del informe no existe o no permite escritura.');
        }
        $temporal = tempnam($directorio, '.scaner-');
        if ($temporal === false) {
            throw new \RuntimeException('No se pudo crear un fichero temporal para el informe.');
        }
        try {
            if (@chmod($temporal, 0600) === false
                || file_put_contents($temporal, $contenido, LOCK_EX) === false
                || !@chmod($temporal, 0600)) {
                throw new \RuntimeException('No se pudo escribir el informe con permisos restrictivos.');
            }
            if (!@rename($temporal, $destino) || !Permisos::privados($destino)) {
                throw new \RuntimeException('No se pudo publicar el informe con permisos privados.');
            }
        } finally {
            if (is_file($temporal) || is_link($temporal)) {
                @unlink($temporal);
            }
        }
    }
}
