<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\TipoHallazgo;

/** Ficheros sensibles dentro del directorio público (public/ en Laravel, webroot/ en CakePHP). */
final class ExposicionPublica extends ReglaProyectoBase
{
    private const LIMITE_FICHEROS = 50000;

    /** @var list<string> */
    public array $avisos = [];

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
        $this->avisos = [];
        $publico = match (true) {
            $this->proyecto->esLaravel() => 'public',
            $this->proyecto->esCake() => 'webroot',
            default => is_dir($this->proyecto->rutaAbsoluta('public')) ? 'public' : null,
        };
        if ($publico === null || !is_dir($this->proyecto->rutaAbsoluta($publico))) {
            return;
        }
        $raiz = $this->proyecto->rutaAbsoluta($publico);
        $truncado = false;
        $enlaces = [];
        $vistos = 0;
        $gitReportado = false;
        try {
            $filtro = new \\RecursiveCallbackFilterIterator(
                new \\RecursiveDirectoryIterator($raiz, \\FilesystemIterator::SKIP_DOTS),
                function (\\SplFileInfo $actual) use (&$truncado, &$enlaces, $raiz): bool {
                    if ($actual->isLink()) {
                        $enlaces[] = $actual->getPathname();
                    }
                    $relativa = substr($actual->getPathname(), strlen($raiz));
                    if (substr_count(str_replace(DIRECTORY_SEPARATOR, '/', $relativa), '/') > 32) {
                        $truncado = true;
                        return false;
                    }
                    return true;
                }
            );
            $iterador = new \\RecursiveIteratorIterator($filtro, \\RecursiveIteratorIterator::SELF_FIRST);
            foreach ($iterador as $fichero) {
                if (++$vistos > self::LIMITE_FICHEROS) {
                    $truncado = true;
                    break;
                }
                $relativa = $publico . '/' . ltrim(substr($fichero->getPathname(), strlen($raiz)), '/');
                if (str_contains($relativa, '/.git/')) {
                    continue;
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
        } catch (\\UnexpectedValueException) {
            $truncado = true;
            $this->avisos[] = "No se pudo completar la revisión de {$publico}/ por un error de acceso al directorio.";
            $this->reportar(Severidad::MEDIA, $publico, 0,
                "No se pudo completar la revisión de {$publico}/ por un error de acceso; pueden quedar ficheros sensibles sin detectar.",
                'Revisa los permisos de lectura del directorio público y vuelve a ejecutar el análisis.', '');
        }
        if ($enlaces !== []) {
            $this->avisos[] = "La revisión de {$publico}/ ha omitido enlaces simbólicos; no se puede certificar la ausencia de ficheros sensibles en sus destinos.";
            $this->reportar(
                Severidad::MEDIA,
                $publico,
                0,
                sprintf('Se han encontrado %d enlaces simbólicos dentro de %s/. Pueden apuntar a ficheros externos que el servidor web llegue a servir si sigue enlaces.', count($enlaces), $publico),
                'Elimina los enlaces simbólicos del directorio público o verifica explícitamente su destino y la configuración del servidor web.',
                '',
                Certeza::POTENCIAL,
                TipoHallazgo::RIESGO_CONFIGURACION
            );
        }
        if ($truncado) {
            $this->avisos[] = "La revisión de {$publico}/ quedó incompleta por alcanzar los límites de recorrido.";
            $this->reportar(Severidad::MEDIA, $publico, 0,
                "La revisión de {$publico}/ se ha truncado por alcanzar el límite de 50.000 entradas o 32 niveles; pueden quedar ficheros sensibles sin detectar.",
                'Reduce el número de ficheros y la profundidad del directorio público y vuelve a ejecutar el análisis.',
                '');
        }

    }
}
