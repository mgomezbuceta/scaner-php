<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

enum TipoFramework: string
{
    case LARAVEL = 'Laravel';
    case CAKEPHP = 'CakePHP';
    case DESCONOCIDO = 'Desconocido';
}
