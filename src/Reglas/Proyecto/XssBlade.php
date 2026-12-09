<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;

/** Salida sin escapar en plantillas Blade: {!! ... !!} */
final class XssBlade extends ReglaProyectoBase
{
    /** Expresiones habituales que devuelven HTML generado por el propio framework. */
    private const SEGURAS = [
        '/^csrf_field\(\)$/', '/^method_field\(/', '/->links\(/', '/->render\(\)$/', '/^\$slot$/',
        '/^\$attributes/', '/^\$__env/', '/^Js::from\(/', '/^json_encode\(/', '/^(nl2br\()?e\(/',
        '/^Vite::/', '/^vite\(/', '/^\$paginator/', '/->toHtml\(\)$/', '/^\$(header|footer|title|content)$/',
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
        $vistas = $this->proyecto->rutaAbsoluta('resources/views');
        if (!is_dir($vistas)) {
            return;
        }
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($vistas, \FilesystemIterator::SKIP_DOTS)) as $fichero) {
            if (!str_ends_with($fichero->getFilename(), '.blade.php')) {
                continue;
            }
            $relativa = 'resources/views/' . ltrim(substr($fichero->getPathname(), strlen($vistas)), '/');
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
