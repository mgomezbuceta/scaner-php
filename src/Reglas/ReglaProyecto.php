<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas;

use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;

/** Regla que analiza el proyecto completo (configuración, dependencias, ficheros expuestos...). */
interface ReglaProyecto
{
    public function id(): string;

    public function titulo(): string;

    /** @return list<Hallazgo> */
    public function analizar(Proyecto $proyecto): array;
}
