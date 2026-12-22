<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas;

use ScanerPhp\Reglas\Codigo;
use ScanerPhp\Reglas\Proyecto;

final class Registro
{
    /** @return list<ReglaCodigo> */
    public static function reglasCodigo(): array
    {
        return [
            new Codigo\InyeccionSql(),
            new Codigo\EjecucionComandos(),
            new Codigo\EjecucionCodigo(),
            new Codigo\Deserializacion(),
            new Codigo\Xxe(),
            new Codigo\InclusionDinamica(),
            new Codigo\RutaArchivo(),
            new Codigo\Ssrf(),
            new Codigo\RedireccionAbierta(),
            new Codigo\XssSalida(),
            new Codigo\AsignacionMasiva(),
            new Codigo\SecretosEnCodigo(),
            new Codigo\CriptografiaDebil(),
            new Codigo\DepuracionOlvidada(),
        ];
    }

    /** @return list<ReglaProyecto> */
    public static function reglasProyecto(bool $conRed, bool $incluirTests = false, array $excluidos = []): array
    {
        return [
            new Proyecto\ConfiguracionLaravel(),
            new Proyecto\ConfiguracionCake(),
            new Proyecto\ControlAccesoCake(),
            new Proyecto\ControlAccesoLaravel(),
            new Proyecto\SeguridadIdentidad($incluirTests, $excluidos),
            new Proyecto\ExposicionPublica(),
            new Proyecto\XssBlade($excluidos),
            new Proyecto\Dependencias($conRed),
        ];
    }
}
