<?php
declare(strict_types=1);

namespace ScanerPhp\Informe;

use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\SanitizadorSalida;
use ScanerPhp\Nucleo\Seguimiento;
use ScanerPhp\Nucleo\Severidad;

/**
 * Informe en un único fichero HTML, sin scripts ni recursos externos: resumen para decidir,
 * plan de corrección ordenado y guía para corregir cada problema. No incluye código del proyecto.
 */
final class InformeHtml
{
    public function generar(Resultado $r): string
    {
        $grupos = $this->agrupar($r->hallazgos);
        $titulo = 'Informe de seguridad: ' . $r->proyecto->nombre();
        $framework = trim($r->proyecto->framework->value . ' ' . ($r->proyecto->versionFramework ?? ''));

        return '<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            . '<title>' . $this->e($titulo) . '</title><style>' . self::CSS . '</style></head><body><main>'
            . '<header><h1>' . $this->e($titulo) . '</h1><p>' . $this->e(sprintf(
                '%s · Framework: %s · %d ficheros PHP analizados · scaner-php %s',
                date('d/m/Y H:i'), $framework, $r->ficherosAnalizados, \ScanerPhp\Aplicacion::VERSION
            )) . '</p></header>'
            . $this->decision($r)
            . $this->plan($grupos)
            . $this->guia($grupos, $r)
            . $this->alcance($r)
            . "</main></body></html>\n";
    }

    /**
     * @param list<Hallazgo> $hallazgos
     * @return array<string,list<Hallazgo>> por regla, de más a menos grave
     */
    private function agrupar(array $hallazgos): array
    {
        usort($hallazgos, static fn (Hallazgo $a, Hallazgo $b): int =>
            [$b->severidad->value, $a->fichero, $a->linea] <=> [$a->severidad->value, $b->fichero, $b->linea]);
        $grupos = [];
        foreach ($hallazgos as $h) {
            $grupos[$h->regla][] = $h; // el primero de cada regla es el más grave
        }
        uasort($grupos, static fn (array $a, array $b): int =>
            [$b[0]->severidad->value, count($b)] <=> [$a[0]->severidad->value, count($a)]);
        return $grupos;
    }

    private function decision(Resultado $r): string
    {
        $total = [];
        foreach (Severidad::cases() as $s) {
            $total[$s->value] = count(array_filter($r->hallazgos, static fn (Hallazgo $h): bool => $h->severidad === $s));
        }
        [$clase, $veredicto, $motivo] = match (true) {
            $total[Severidad::CRITICA->value] > 0 => ['critica', 'No publicar hasta revisar los hallazgos críticos',
                'Hay problemas que, si se confirman, permitirían tomar el control de datos o del servidor.'],
            $total[Severidad::ALTA->value] > 0 => ['alta', 'Corregir los hallazgos altos antes de la próxima entrega',
                'No hay hallazgos críticos, pero sí riesgos importantes.'],
            $total[Severidad::MEDIA->value] > 0 => ['media', 'Se puede continuar, planificando las correcciones',
                'No hay hallazgos críticos ni altos. Los medios dependen del contexto y conviene revisarlos.'],
            default => ['baja', 'Sin hallazgos relevantes en lo analizado',
                'No equivale a una garantía de seguridad: consulta el alcance al final del informe.'],
        };
        $plazos = [
            Severidad::CRITICA->value => 'Antes de publicar; de inmediato si ya está en producción',
            Severidad::ALTA->value => 'Antes de la próxima entrega',
            Severidad::MEDIA->value => 'Planificar en las próximas iteraciones',
            Severidad::BAJA->value => 'Mantenimiento habitual',
        ];
        $filas = '';
        foreach (array_reverse(Severidad::cases()) as $s) {
            $filas .= '<tr><td>' . $this->etiqueta($s) . "</td><td class=\"n\">{$total[$s->value]}</td><td>{$plazos[$s->value]}</td></tr>";
        }
        return "<section><h2>1. Resumen para decidir</h2><div class=\"veredicto {$clase}\"><strong>{$veredicto}</strong><p>{$motivo}</p></div>"
            . ($r->auditoriaCompleta ? '' : '<p><strong>El análisis es parcial.</strong> En «Alcance» se indica qué no se ha comprobado.</p>')
            . '<table><thead><tr><th>Severidad</th><th class="n">Hallazgos</th><th>Plazo orientativo</th></tr></thead><tbody>' . $filas . '</tbody></table>'
            . '<p class="nota">Son resultados de un análisis automático. Confirma cada hallazgo antes de darlo por válido; «probable» indica más evidencia que «potencial».</p></section>';
    }

    /** @param array<string,list<Hallazgo>> $grupos */
    private function plan(array $grupos): string
    {
        if ($grupos === []) {
            return '';
        }
        $filas = '';
        $orden = 0;
        foreach ($grupos as $regla => $hallazgos) {
            $orden++;
            $filas .= "<tr><td class=\"n\">{$orden}</td><td><a href=\"#{$this->e($regla)}\">{$this->e($hallazgos[0]->titulo)}</a></td><td>"
                . $this->etiqueta($hallazgos[0]->severidad) . '</td><td class="n">' . count($hallazgos) . '</td><td class="n">'
                . count(array_unique(array_map(static fn (Hallazgo $h): string => $h->fichero, $hallazgos))) . '</td></tr>';
        }
        return '<section><h2>2. Orden de corrección</h2><p>De mayor a menor gravedad. Cada problema enlaza con su guía.</p>'
            . '<table><thead><tr><th class="n">Orden</th><th>Problema</th><th>Severidad máxima</th><th class="n">Hallazgos</th><th class="n">Ficheros</th></tr></thead><tbody>'
            . $filas . '</tbody></table></section>';
    }

    /** @param array<string,list<Hallazgo>> $grupos */
    private function guia(array $grupos, Resultado $r): string
    {
        if ($grupos === []) {
            return '';
        }
        $html = '<section><h2>3. Guía de corrección</h2><p>Los ejemplos son genéricos: el informe no reproduce código del proyecto. Marca cada casilla al corregirla.</p>';
        foreach ($grupos as $regla => $hallazgos) {
            $guia = GuiaCorreccion::para($regla, $r->proyecto->framework);
            $html .= "<article id=\"{$this->e($regla)}\"><h3>{$this->e($hallazgos[0]->titulo)}</h3>"
                . "<p class=\"nota\">{$this->e($regla)}" . ($guia['cwe'] === '' ? '' : " · {$guia['cwe']}") . '</p>'
                . ($guia['riesgo'] === '' ? '' : "<p><strong>Qué puede ocurrir.</strong> {$this->e($guia['riesgo'])}</p>");
            if ($guia['seguro'] !== '') {
                $html .= ($guia['inseguro'] === '' ? '' : '<p class="rotulo">Ejemplo inseguro</p><pre class="mal">' . $this->e($guia['inseguro'], false) . '</pre>')
                    . '<p class="rotulo">' . ($guia['inseguro'] === '' ? 'Cómo corregirlo' : 'Ejemplo corregido') . '</p><pre class="bien">' . $this->e($guia['seguro'], false) . '</pre>';
            }
            $html .= $guia['comprobacion'] === '' ? '' : "<p><strong>Cómo comprobarlo.</strong> {$this->e($guia['comprobacion'])}</p>";

            $porCaso = [];
            foreach ($hallazgos as $h) {
                $porCaso[$h->severidad->value . '|' . $h->certeza->value . '|' . $h->descripcion . '|' . $h->recomendacion][] = $h;
            }
            foreach ($porCaso as $caso) {
                $html .= '<div class="caso"><p>' . $this->etiqueta($caso[0]->severidad) . " <span class=\"nota\">certeza: {$caso[0]->certeza->value}</span></p>"
                    . "<p>{$this->e($caso[0]->descripcion)}</p><p><strong>Solución.</strong> {$this->e($caso[0]->recomendacion)}</p><ul>";
                foreach ($caso as $h) {
                    $id = Seguimiento::idHallazgo($h);
                    $estado = $r->seguimiento[$id]['estado'] ?? 'abierto';
                    $html .= '<li><span class="casilla"></span><code>' . $this->e($h->ficheroInforme() . ($h->linea > 0 ? ":{$h->linea}" : ''))
                        . "</code> <span class=\"nota\">{$id} · {$this->e((string) $estado)}</span></li>";
                }
                $html .= '</ul></div>';
            }
            $html .= '</article>';
        }
        return $html . '</section>';
    }

    private function alcance(Resultado $r): string
    {
        $puntos = array_map(fn (string $a): string => $this->e($a), $r->avisos);
        if ($r->ocultosPorBaseline > 0) {
            $puntos[] = "{$r->ocultosPorBaseline} hallazgos no aparecen porque están en la baseline.";
        }
        if ($r->ocultosPorSeveridad > 0) {
            $puntos[] = "{$r->ocultosPorSeveridad} hallazgos no aparecen por estar por debajo de la severidad mínima elegida.";
        }
        $puntos[] = 'El análisis no ejecuta la aplicación: no comprueba el servidor, los permisos reales ni la lógica de negocio.';
        return '<section><h2>' . ($r->hallazgos === [] ? '2' : '4') . '. Alcance y límites</h2><ul><li>' . implode('</li><li>', $puntos) . '</li></ul>'
            . '<p class="nota">Documento confidencial: describe puntos débiles del proyecto. Compártelo solo con quien deba corregirlos o decidir sobre ellos.</p></section>';
    }

    private function etiqueta(Severidad $s): string
    {
        return '<span class="sev ' . strtolower($s->name) . '">' . ucfirst(strtr(strtolower($s->name), ['critica' => 'crítica'])) . '</span>';
    }

    private function e(string $texto, bool $sanear = true): string
    {
        return htmlspecialchars($sanear ? SanitizadorSalida::texto($texto) : $texto, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    private const CSS = <<<'CSS'
    :root{color-scheme:light}*{box-sizing:border-box}
    body{margin:0;background:#fff;color:#1c2430;font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
    main{max-width:920px;margin:0 auto;padding:32px 20px 64px}
    h1{font-size:1.8rem;line-height:1.2;margin:0 0 4px;overflow-wrap:anywhere}h2{font-size:1.35rem;margin:44px 0 12px;padding-bottom:6px;border-bottom:1px solid #d5dbe3}
    h3{font-size:1.15rem;margin:0}header p,.nota{color:#55606f;font-size:.9rem}p{margin:8px 0}a{color:#0b5cad}
    table{width:100%;border-collapse:collapse;margin:14px 0}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e3e7ec;vertical-align:top}
    th{font-size:.85rem;color:#55606f}.n{text-align:right;font-variant-numeric:tabular-nums}
    .veredicto{padding:14px 18px;border-radius:6px;background:#f3f5f8}.veredicto strong{font-size:1.15rem}
    .veredicto.critica{background:#fbe9ec}.veredicto.alta{background:#fdeee2}.veredicto.media{background:#fdf6dc}.veredicto.baja{background:#e9f2fb}
    .sev{display:inline-block;padding:1px 9px;border-radius:4px;font-size:.85rem;font-weight:600;white-space:nowrap}
    .sev.critica{background:#a3162c;color:#fff}.sev.alta{background:#b54708;color:#fff}.sev.media{background:#f4d35e;color:#3b2f00}.sev.baja{background:#d6e6f7;color:#123a63}
    article{margin:32px 0;padding-top:4px}.caso{margin:14px 0;padding:10px 16px;border:1px solid #d5dbe3;border-radius:6px}
    .rotulo{font-size:.85rem;font-weight:600;margin:12px 0 4px}pre{margin:0;padding:12px 14px;border-radius:6px;font-size:.86rem;white-space:pre-wrap;overflow-wrap:anywhere}
    pre.mal{background:#fbeff0}pre.bien{background:#ebf6ee}code{font-size:.88rem;overflow-wrap:anywhere}
    .caso ul{list-style:none;padding:0;margin:8px 0}.caso li{padding:3px 0 3px 26px;position:relative}
    .casilla{position:absolute;left:0;top:7px;width:14px;height:14px;border:1.5px solid #55606f;border-radius:3px}
    @media(max-width:600px){th,td{padding:6px 5px;font-size:.85rem}}
    @media print{body{font-size:11pt}main{max-width:none;padding:0}.caso,pre,tr{break-inside:avoid}h2,h3{break-after:avoid}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
    CSS;
}
