<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Descarga temporal de un repositorio remoto para analizarlo sin tocar ninguna copia de trabajo. */
final class Repositorio
{
    private const PROTOCOLOS = 'https:ssh';

    public static function esUrl(string $origen): bool
    {
        return str_contains($origen, '://') || preg_match('/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:/', $origen) === 1;
    }

    /** Valida la URL sin repetirla en los errores: podría contener una credencial. */
    public static function validar(string $url): void
    {
        if (preg_match('#^https://[^/\s]*@#i', $url) || preg_match('#^ssh://[^/\s@]*:[^/\s@]*@#i', $url)) {
            throw new \InvalidArgumentException('No incluyas credenciales en la URL: quedarían visibles en el historial y en la lista de procesos. Usa SSH o el gestor de credenciales de Git.');
        }
        $valida = preg_match('#^https://[A-Za-z0-9][A-Za-z0-9.-]*(?::\d+)?/[^\s?\#]+$#Di', $url)
            || preg_match('#^ssh://(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*(?::\d+)?/[^\s?\#]+$#Di', $url)
            || preg_match('#^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[^\s:-][^\s]*$#D', $url);
        if (!$valida) {
            throw new \InvalidArgumentException('URL de repositorio no admitida. Usa https://servidor/ruta.git, ssh://git@servidor/ruta.git o git@servidor:ruta.git.');
        }
    }

    /** Identidad estable del repositorio para la baseline y el seguimiento. */
    public static function identidad(string $url): string
    {
        $url = preg_replace('#^(?:ssh://)?(?:[A-Za-z0-9._-]+@)([^/:]+)[:/]#', 'https://$1/', $url) ?? $url;
        $url = preg_replace('#(?:\.git)?/*$#D', '', $url) ?? $url;
        return preg_replace_callback('#^https://[^/]+#i', static fn (array $m): string => strtolower($m[0]), $url) ?? $url;
    }

    /** Clona solo la última revisión en un directorio temporal privado y devuelve su ruta. */
    public static function clonar(string $url, ?string $rama = null, bool $interactivo = false, string $protocolos = self::PROTOCOLOS): string
    {
        if ($protocolos === self::PROTOCOLOS) {
            self::validar($url);
        }
        if ($rama !== null && !preg_match('#^[A-Za-z0-9_][A-Za-z0-9._/-]*$#D', $rama)) {
            throw new \InvalidArgumentException('El nombre de la rama no es válido.');
        }
        if (!function_exists('proc_open')) {
            throw new \RuntimeException('Para descargar un repositorio hace falta proc_open().');
        }
        $destino = sys_get_temp_dir() . '/scaner-php-repo-' . bin2hex(random_bytes(8));
        if (!mkdir($destino, 0700)) {
            throw new \RuntimeException('No se pudo crear el directorio temporal.');
        }
        $orden = Git::orden(
            // Los enlaces simbólicos del repositorio se escriben como texto: no pueden apuntar fuera.
            '-c', 'core.symlinks=false',
            'clone', '--quiet', '--depth=1', '--single-branch', '--no-tags', '--no-recurse-submodules', '--template=',
            ...($rama === null ? [] : ["--branch={$rama}"]),
            ...['--', $url, $destino]
        );
        $nulo = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        try {
            $proceso = @proc_open(
                $orden,
                [0 => $interactivo ? STDIN : ['file', $nulo, 'r'], 1 => ['file', $nulo, 'w'], 2 => $interactivo ? STDERR : ['file', $nulo, 'w']],
                $tuberias,
                null,
                Git::entorno($protocolos, $interactivo)
            );
            if (!is_resource($proceso) || proc_close($proceso) !== 0) {
                throw new \RuntimeException('No se pudo descargar el repositorio. Comprueba la URL, la rama y que tienes acceso con Git.');
            }
        } catch (\Throwable $e) {
            self::eliminar($destino);
            throw $e;
        }
        return $destino;
    }

    public static function eliminar(string $ruta): void
    {
        if (!str_starts_with(basename($ruta), 'scaner-php-repo-') || !is_dir($ruta) || is_link($ruta)) {
            return;
        }
        $elementos = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($ruta, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($elementos as $elemento) {
            $elemento->isDir() && !$elemento->isLink() ? @rmdir($elemento->getPathname()) : @unlink($elemento->getPathname());
        }
        @rmdir($ruta);
    }
}
