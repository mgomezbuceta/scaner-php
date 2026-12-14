<?php
declare(strict_types=1);

function comprobarXssBladeVistasModulares(): bool
{
    $base = sys_get_temp_dir() . '/scaner-xss-blade-modulos-' . bin2hex(random_bytes(5));
    $modulos = $base . '/app/Modules/Demo/Views';
    $recursos = $base . '/resources/views';
    $vendor = $base . '/vendor/paquete/resources/views';

    if (!mkdir($modulos, 0700, true) || !mkdir($recursos, 0700, true) || !mkdir($vendor, 0700, true)) {
        return false;
    }

    try {
        file_put_contents($modulos . '/ficha.blade.php', "<div>{!! \$registro->comentario !!}</div>\n");
        file_put_contents($recursos . '/segura.blade.php', "<div>{{ \$registro->comentario }}</div>\n");
        file_put_contents($vendor . '/tercero.blade.php', "<div>{!! \$paquete->html !!}</div>\n");

        $proyecto = new ScanerPhp\Nucleo\Proyecto($base, ScanerPhp\Nucleo\TipoFramework::LARAVEL, null);
        $regla = new ScanerPhp\Reglas\Proyecto\XssBlade();
        $hallazgos = $regla->analizar($proyecto);

        $modular = array_filter(
            $hallazgos,
            fn ($hallazgo) => $hallazgo->fichero === 'app/Modules/Demo/Views/ficha.blade.php'
                && $hallazgo->linea === 1
        );
        $vendor = array_filter(
            $hallazgos,
            fn ($hallazgo) => str_contains($hallazgo->fichero, 'vendor/')
        );

        return count($modular) === 1 && $vendor === [] && count($hallazgos) === 1;
    } finally {
        $iterador = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterador as $elemento) {
            $elemento->isDir() ? @rmdir($elemento->getPathname()) : @unlink($elemento->getPathname());
        }
        @rmdir($base);
    }
}
