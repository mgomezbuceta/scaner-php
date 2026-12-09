<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;

final class InformeJson
{
    public function generar(Resultado $r): string
    {
        $resumen = [];
        foreach (Severidad::cases() as $s) {
            $resumen[strtolower($s->name)] = count(array_filter($r->hallazgos, fn (Hallazgo $h) => $h->severidad === $s));
        }
        $datos = [
            'herramienta' => 'scaner-php',
            'version' => \ScanerPhp\Aplicacion::VERSION,
            'fecha' => date(DATE_ATOM),
            'proyecto' => [
                'ruta' => $r->proyecto->ruta,
                'framework' => $r->proyecto->framework->value,
                'version' => $r->proyecto->versionFramework,
            ],
            'ficheros_analizados' => $r->ficherosAnalizados,
            'resumen' => $resumen,
            'ocultos_por_baseline' => $r->ocultosPorBaseline,
            'avisos' => $r->avisos,
            'hallazgos' => array_map(fn (Hallazgo $h) => $h->aArray(), $r->hallazgos),
        ];
        return json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    }
}
