<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Nucleo\SanitizadorSalida;
use ScanerPhp\Nucleo\Seguimiento;

/** Informe legible en terminal, agrupado por severidad y con certeza/tipo explícitos. */
final class InformeConsola
{
    public function __construct(private readonly bool $color)
    {
    }

    public function generar(Resultado $r): string
    {
        $p = $r->proyecto;
        $salida = [];
        $salida[] = $this->estilo('scaner-php ' . \ScanerPhp\Aplicacion::VERSION, '1');
        $salida[] = 'Proyecto:  análisis local';
        $salida[] = sprintf('Framework: %s %s', $p->framework->value, $p->versionFramework === null ? '(versión no detectada)' : SanitizadorSalida::texto($p->versionFramework));
        $salida[] = sprintf('Ficheros PHP analizados: %d  ·  %.1f s', $r->ficherosAnalizados, $r->segundos);
        if (!$r->auditoriaCompleta) $salida[] = $this->estilo('⚠ Auditoría parcial: los hallazgos ausentes no se marcarán como corregidos.', '33');
        foreach ($r->avisos as $aviso) {
            $salida[] = $this->estilo('⚠ ' . SanitizadorSalida::texto($aviso), '33');
        }
        $salida[] = '';

        $grupos = [];
        foreach ($r->hallazgos as $h) {
            $grupos[$h->severidad->value][] = $h;
        }
        krsort($grupos);

        foreach ($grupos as $valor => $hallazgos) {
            $severidad = Severidad::from($valor);
            $salida[] = $this->estilo(sprintf('━━ %s (%d) ', $severidad->etiqueta(), count($hallazgos)) . str_repeat('━', 50), $this->colorDe($severidad) . ';1');
            usort($hallazgos, fn (Hallazgo $a, Hallazgo $b) => [$a->regla, $a->fichero, $a->linea] <=> [$b->regla, $b->fichero, $b->linea]);
            $reglaAnterior = null;
            foreach ($hallazgos as $h) {
                if ($h->regla !== $reglaAnterior) {
                    $salida[] = '';
                    $salida[] = $this->estilo('  [' . SanitizadorSalida::texto($h->regla) . '] ' . SanitizadorSalida::texto($h->titulo), '1');
                    $reglaAnterior = $h->regla;
                }
                $ficheroSeguro = $h->ficheroInforme();
                $ubicacion = $h->linea > 0 ? "{$ficheroSeguro}:{$h->linea}" : $ficheroSeguro;
                $salida[] = '  ' . $this->estilo('● ', $this->colorDe($h->severidad)) . $this->estilo($ubicacion, '36');
                $salida[] = '      Severidad: ' . $h->severidad->etiqueta();
                $salida[] = '      Certeza:   ' . $h->certeza->etiqueta();
                $salida[] = '      Tipo:      ' . $h->tipo->value;
                $id = Seguimiento::idHallazgo($h);
                $registro = $r->seguimiento[$id] ?? null;
                if (is_array($registro)) {
                    $salida[] = '      ID:        ' . $id;
                    $salida[] = '      Estado:    ' . ($registro['estado'] ?? 'abierto');
                    if (!empty($registro['responsable'])) $salida[] = '      Responsable: ' . SanitizadorSalida::texto((string) $registro['responsable']);
                }
                $salida[] = '      Escenario:  ' . SanitizadorSalida::texto($h->descripcion);
                $salida[] = '      Impacto:    ' . SanitizadorSalida::texto($h->impacto !== '' ? $h->impacto : $h->impactoInforme());
                $salida[] = '      Validación: ' . SanitizadorSalida::texto($h->validacion !== '' ? $h->validacion : $h->validacionInforme());
                $salida[] = '      ' . $this->estilo('Solución: ' . SanitizadorSalida::texto($h->recomendacion), '32');
            }
            $salida[] = '';
        }

        $salida[] = $this->resumen($r);
        return implode("\n", $salida) . "\n";
    }

    private function resumen(Resultado $r): string
    {
        if ($r->hallazgos === []) {
            $texto = $this->estilo('✔ Sin hallazgos', '32;1');
        } else {
            $partes = [];
            foreach (array_reverse(Severidad::cases()) as $s) {
                $n = count(array_filter($r->hallazgos, fn (Hallazgo $h) => $h->severidad === $s));
                if ($n > 0) {
                    $partes[] = $this->estilo("{$n} {$s->etiqueta()}", $this->colorDe($s) . ';1');
                }
            }
            $texto = 'Resumen: ' . implode(' · ', $partes) . sprintf('  (total %d)', count($r->hallazgos));
        }
        $resumenCerteza = [];
        foreach (Certeza::cases() as $certeza) {
            $n = count(array_filter($r->hallazgos, fn (Hallazgo $h) => $h->certeza === $certeza));
            if ($n > 0) {
                $resumenCerteza[] = "{$n} {$certeza->value}";
            }
        }
        $resumenTipo = [];
        foreach (TipoHallazgo::cases() as $tipo) {
            $n = count(array_filter($r->hallazgos, fn (Hallazgo $h) => $h->tipo === $tipo));
            if ($n > 0) {
                $resumenTipo[] = "{$n} {$tipo->value}";
            }
        }
        if ($resumenCerteza !== []) {
            $texto .= "\nCerteza: " . implode(' · ', $resumenCerteza);
        }
        if ($resumenTipo !== []) {
            $texto .= "\nTipo: " . implode(' · ', $resumenTipo);
        }
        if ($r->seguimiento !== []) {
            $estados = array_count_values(array_column($r->seguimiento, 'estado'));
            $partesEstados = [];
            foreach (['abierto', 'en_curso', 'reabierto', 'corregido', 'aceptado'] as $estado) {
                if (($estados[$estado] ?? 0) > 0) $partesEstados[] = $estados[$estado] . ' ' . $estado;
            }
            if ($partesEstados !== []) $texto .= "\nSeguimiento: " . implode(' · ', $partesEstados);
        }

        $extra = [];
        if ($r->ocultosPorBaseline > 0) {
            $extra[] = "{$r->ocultosPorBaseline} ocultos por la baseline (--sin-baseline para verlos)";
        }
        if ($r->ocultosPorSeveridad > 0) {
            $extra[] = "{$r->ocultosPorSeveridad} por debajo de --minima";
        }
        return $texto . ($extra === [] ? '' : "\n" . $this->estilo(implode(' · ', $extra), '2'));
    }

    private function colorDe(Severidad $s): string
    {
        return match ($s) {
            Severidad::CRITICA => '35',
            Severidad::ALTA => '31',
            Severidad::MEDIA => '33',
            Severidad::BAJA => '34',
        };
    }

    private function estilo(string $texto, string $codigo): string
    {
        return $this->color ? "\033[{$codigo}m{$texto}\033[0m" : $texto;
    }
}
