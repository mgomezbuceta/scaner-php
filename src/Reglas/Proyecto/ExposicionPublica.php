<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;

/** Ficheros sensibles dentro del directorio público (public/ en Laravel, webroot/ en CakePHP). */
final class ExposicionPublica extends ReglaProyectoBase
{
    private const LIMITE_FICHEROS = 50000;

    /** patrón => [severidad, descripción] */
    private const PATRONES = [
        '/(^|\/)\.env(\..*)?$/' => [Severidad::CRITICA, 'Fichero de entorno con credenciales'],
        '/(^|\/)\.git(\/|$)/' => [Severidad::CRITICA, 'Repositorio git (permite descargar el código fuente)'],
        '/\.(sql|sql\.gz|sql\.zip|dump|sqlite|db)$/i' => [Severidad::CRITICA, 'Volcado o base de datos'],
        '/\.(bak|old|orig|save|swp|swo|tmp|~)$|~$/i' => [Severidad::ALTA, 'Copia de seguridad o temporal de un fichero'],
        '/\.(zip|tar|tgz|tar\.gz|rar|7z)$/i' => [Severidad::MEDIA, 'Archivo comprimido (posible copia del proyecto)'],
        '/\.log$/i' => [Severidad::MEDIA, 'Fichero de log'],
        '/(^|\/)(phpinfo|info|test|adminer[^\/]*|phpmyadmin)\.php$/i' => [Severidad::ALTA, 'Script de diagnóstico/administración'],
        '/(^|\/)(\.htpasswd|id_rsa|id_ed25519|[^\/]*\.pem|[^\/]*\.key)$/i' => [Severidad::ALTA, 'Fichero de credenciales o clave privada'],
        '/^[^\/]+\/(composer\.(json|lock)|package(-lock)?\.json|yarn\.lock)$/i' => [Severidad::BAJA, 'Manifiesto de dependencias en la raíz pública (revela versiones)'],
    ];

    public function id(): string
    {
        return 'EXPOSICION_PUBLICA';
    }

    public function titulo(): string
    {
        return 'Fichero sensible accesible desde la web';
    }

    protected function revisar(): void
    {
        $publico = match (true) {
            $this->proyecto->esLaravel() => 'public',
            $this->proyecto->esCake() => 'webroot',
            default => is_dir($this->proyecto->rutaAbsoluta('public')) ? 'public' : null,
        };
        if ($publico === null || !is_dir($this->proyecto->rutaAbsoluta($publico))) {
            return;
        }
        $raiz = $this->proyecto->rutaAbsoluta($publico);
        $iterador = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($raiz, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST
        );
        $vistos = 0;
        $gitReportado = false;
        foreach ($iterador as $fichero) {
            if (++$vistos > self::LIMITE_FICHEROS) {
                break;
            }
            $relativa = $publico . '/' . ltrim(substr($fichero->getPathname(), strlen($raiz)), '/');
            if (str_contains($relativa, '/.git/')) {
                continue; // basta con reportar el directorio .git una vez
            }
            foreach (self::PATRONES as $patron => [$severidad, $descripcion]) {
                if (preg_match($patron, $relativa)) {
                    if (str_ends_with($relativa, '/.git')) {
                        if ($gitReportado) {
                            continue 2;
                        }
                        $gitReportado = true;
                    }
                    $this->reportar($severidad, $relativa, 0,
                        "{$descripcion} dentro del directorio público ({$publico}/): se puede descargar por HTTP.",
                        "Elimínalo de {$publico}/ o bloquea su acceso en el servidor web.", '');
                    continue 2;
                }
            }
        }
    }
}
