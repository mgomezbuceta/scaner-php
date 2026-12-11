<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;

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
        $salida[] = sprintf('Proyecto:  %s', $p->ruta);
        $salida[] = sprintf('Framework: %s %s', $p->framework->value, $p->versionFramework ?? '(versión no detectada)');
        $salida[] = sprintf('Ficheros PHP analizados: %d  ·  %.1f s', $r->ficherosAnalizados, $r->segundos);
        foreach ($r->avisos as $aviso) {
            $salida[] = $this->estilo('⚠ ' . $aviso, '33');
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
                    $salida[] = $this->estilo("  [{$h->regla}] {$h->titulo}", '1');
                    $reglaAnterior = $h->regla;
                }
                $ubicacion = $h->linea > 0 ? "{$h->fichero}:{$h->linea}" : $h->fichero;
                $salida[] = '  ' . $this->estilo('● ', $this->colorDe($h->severidad)) . $this->estilo($ubicacion, '36');
                if ($h->fragmento !== '') {
                    $salida[] = '      ' . $this->estilo($h->fragmento, '2');
                }
                $salida[] = '      Severidad: ' . $h->severidad->etiqueta();
                $salida[] = '      Certeza:   ' . $h->certeza->etiqueta();
                $salida[] = '      Tipo:      ' . $h->tipo->value;
                $salida[] = '      ' . $h->descripcion;
                $salida[] = '      ' . $this->estilo('→ ' . $h->recomendacion, '32');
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
