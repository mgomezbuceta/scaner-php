<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Nucleo\SanitizadorSalida;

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
                'framework' => $r->proyecto->framework->value,
                'version' => $r->proyecto->versionFramework === null ? null : SanitizadorSalida::texto($r->proyecto->versionFramework),
            ],
            'ficheros_analizados' => $r->ficherosAnalizados,
            'duracion_segundos' => round($r->segundos, 3),
            'resumen' => $resumen,
            'resumen_certeza' => $resumenCerteza,
            'resumen_tipo' => $resumenTipo,
            'ocultos_por_baseline' => $r->ocultosPorBaseline,
            'ocultos_por_severidad' => $r->ocultosPorSeveridad,
            'avisos' => array_map([SanitizadorSalida::class, 'texto'], $r->avisos),
            'auditoria_completa' => $r->auditoriaCompleta,
            'resumen_ejecutivo' => [
                'hallazgos_visibles' => count($r->hallazgos),
                'pendientes' => count(array_filter($r->seguimiento, fn (array $h) => in_array($h['estado'] ?? '', ['abierto', 'en_curso', 'reabierto'], true))),
                'corregidos' => count(array_filter($r->seguimiento, fn (array $h) => ($h['estado'] ?? '') === 'corregido')),
                'aceptados' => count(array_filter($r->seguimiento, fn (array $h) => ($h['estado'] ?? '') === 'aceptado')),
                'auditoria_completa' => $r->auditoriaCompleta,
            ],
            'seguimiento' => [
                'total_registrados' => count($r->seguimiento),
                'estados' => array_count_values(array_column($r->seguimiento, 'estado')),
            ],
            'hallazgos' => array_map(function (Hallazgo $h) use ($r): array {
                $datos = $h->aArray();
                $seguimiento = $r->seguimiento[$datos['id']] ?? null;
                if (is_array($seguimiento)) {
                    // El informe no necesita duplicar el hallazgo persistido ni su fragmento.
                    unset($seguimiento['hallazgo']);
                    array_walk_recursive($seguimiento, static function (&$valor): void {
                        if (is_string($valor)) $valor = SanitizadorSalida::texto($valor);
                    });
                }
                $datos['seguimiento'] = $seguimiento;
                return $datos;
            }, $r->hallazgos),
        ];
        return json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
    }
}
