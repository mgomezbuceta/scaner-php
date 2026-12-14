<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;

/** Salida sin escapar en plantillas Blade: {!! ... !!} */
final class XssBlade extends ReglaProyectoBase
{
    private const DIRECTORIOS_EXCLUIDOS = [
        '.git',
        'vendor',
        'node_modules',
        'storage',
        'tests',
    ];

    /** Expresiones habituales que devuelven HTML generado por el propio framework. */
    private const SEGURAS = [
        '/^csrf_field\(\)$/', '/^method_field\(/', '/^\$slot$/',
        '/^\$attributes/', '/^\$__env/', '/^Js::from\(/', '/^(nl2br\()?e\(/',
        '/^Vite::/', '/^vite\(/',
        '/^__\(\s*[\'"][^\'"]*[\'"]\s*\)$/', '/^trans\(\s*[\'"][^\'"]*[\'"]\s*\)$/', '/^QrCode::/',
    ];

    public function id(): string
    {
        return 'XSS_BLADE';
    }

    public function titulo(): string
    {
        return 'Salida sin escapar en Blade (XSS)';
    }

    protected function revisar(): void
    {
        if (!$this->proyecto->esLaravel()) {
            return;
        }

        // Laravel permite registrar vistas desde cualquier directorio mediante
        // loadViewsFrom(). No limitar el análisis a resources/views: las
        // aplicaciones modulares suelen alojarlas en app/Modules/*/Views.
        $raiz = $this->proyecto->ruta;
        $directorio = new \RecursiveDirectoryIterator($raiz, \FilesystemIterator::SKIP_DOTS);
        $filtro = new \RecursiveCallbackFilterIterator(
            $directorio,
            static function (\SplFileInfo $actual) use ($raiz): bool {
                if ($actual->isLink()) {
                    return false;
                }

                $relativa = trim(substr($actual->getPathname(), strlen($raiz)), DIRECTORY_SEPARATOR);
                $segmentos = explode(DIRECTORY_SEPARATOR, $relativa);

                if ($actual->isDir()) {
                    return !array_intersect($segmentos, self::DIRECTORIOS_EXCLUIDOS);
                }

                return $actual->isFile() && str_ends_with($actual->getFilename(), '.blade.php');
            }
        );
        $iterador = new \RecursiveIteratorIterator($filtro);

        foreach ($iterador as $fichero) {
            $relativa = str_replace(
                DIRECTORY_SEPARATOR,
                '/',
                ltrim(substr($fichero->getPathname(), strlen($raiz)), DIRECTORY_SEPARATOR)
            );
            $contenido = (string) $this->proyecto->leer($relativa);
            if (!preg_match_all('/\{!!\s*(.+?)\s*!!\}/s', $contenido, $coincidencias, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            foreach ($coincidencias[1] as [$expresion, $offset]) {
                if ($this->esSegura($expresion)) {
                    continue;
                }
                $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
                $usuario = preg_match('/\brequest\(|\bold\(|\$_(GET|POST|REQUEST|COOKIE)|\$request->/', $expresion) === 1;
                $this->reportar($usuario ? Severidad::ALTA : Severidad::MEDIA, $relativa, $linea,
                    $usuario
                        ? 'Se imprime sin escapar ({!! !!}) un dato de la petición del usuario.'
                        : 'Salida sin escapar ({!! !!}). Si el contenido puede venir del usuario o de la BD, permite XSS.',
                    'Usa {{ }} (escapa con e()). Si necesitas HTML, sanéalo antes (p. ej. con HTMLPurifier) y documenta por qué es seguro.');
            }
        }
    }

    private function esSegura(string $expresion): bool
    {
        $expresion = trim($expresion);
        foreach (self::SEGURAS as $patron) {
            if (preg_match($patron, $expresion)) {
                return true;
            }
        }
        return false;
    }
}
