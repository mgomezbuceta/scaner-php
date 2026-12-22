<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Invocación de Git sin confiar en la configuración del repositorio analizado. */
final class Git
{
    /** @return list<string> */
    public static function orden(string ...$argumentos): array
    {
        // core.fsmonitor y los hooks permiten ejecutar programas con órdenes de solo lectura.
        return [
            'git', '--no-pager', '-c', 'core.fsmonitor=false',
            '-c', 'core.hooksPath=' . (PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null'),
            ...$argumentos,
        ];
    }

    /** @return array<string,string> */
    public static function entorno(string $protocolos = 'none', bool $interactivo = false): array
    {
        return [
            'GIT_ALLOW_PROTOCOL' => $protocolos,
            'GIT_NO_LAZY_FETCH' => '1',
            'GIT_OPTIONAL_LOCKS' => '0', // no reescribe el índice del proyecto
            'GIT_LFS_SKIP_SMUDGE' => '1',
            'GIT_TERMINAL_PROMPT' => $interactivo ? '1' : '0',
        ] + array_diff_key(getenv(), array_flip(['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT']));
    }
}
