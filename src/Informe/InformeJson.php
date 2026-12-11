<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;

final class InformeJson
{
    public function generar(Resultado $r): string
    {
        $resumen = [];
        foreach (Severidad::cases() as $s) {
            $resumen[strtolower($s->name)] = count(array_filter($r->hallazgos, fn (Hallazgo $h) => $h->severidad === $s));
        }
        $resumenCerteza = [];
        foreach (Certeza::cases() as $certeza) {
            $resumenCerteza[$certeza->value] = count(array_filter(
                $r->hallazgos,
                fn (Hallazgo $h) => $h->certeza === $certeza
            ));
        }
        $resumenTipo = [];
        foreach (TipoHallazgo::cases() as $tipo) {
            $resumenTipo[$tipo->value] = count(array_filter(
                $r->hallazgos,
                fn (Hallazgo $h) => $h->tipo === $tipo
            ));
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
            'resumen_certeza' => $resumenCerteza,
            'resumen_tipo' => $resumenTipo,
            'ocultos_por_baseline' => $r->ocultosPorBaseline,
            'avisos' => $r->avisos,
            'hallazgos' => array_map(fn (Hallazgo $h) => $h->aArray(), $r->hallazgos),
        ];
        return json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    }
}
