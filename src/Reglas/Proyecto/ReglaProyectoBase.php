<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Reglas\ReglaProyecto;

abstract class ReglaProyectoBase implements ReglaProyecto
{
    /** @var list<Hallazgo> */
    protected array $hallazgos = [];
    /** @var list<string> incidencias que hacen parcial la revisión */
    public array $avisos = [];
    protected Proyecto $proyecto;

    public function analizar(Proyecto $proyecto): array
    {
        $this->proyecto = $proyecto;
        $this->hallazgos = [];
        $this->avisos = [];
        try {
            $this->revisar();
        } catch (\Throwable $e) {
            // Un directorio ilegible o un código inesperado no debe perder el resto del análisis.
            $this->avisos[] = "La regla {$this->id()} no terminó (" . get_class($e) . "): sus resultados son parciales.";
        }
        return $this->hallazgos;
    }

    abstract protected function revisar(): void;

    protected function reportar(
        Severidad $severidad,
        string $fichero,
        int $linea,
        string $descripcion,
        string $recomendacion,
        ?string $fragmento = null,
        Certeza $certeza = Certeza::POTENCIAL,
        TipoHallazgo $tipo = TipoHallazgo::VULNERABILIDAD,
    ): void {
        if ($fragmento === null && $linea > 0) {
            $lineas = preg_split('/\R/', $this->proyecto->leer($fichero) ?? '') ?: [];
            $fragmento = trim($lineas[$linea - 1] ?? '');
        }
        $this->hallazgos[] = new Hallazgo(
            $this->id(),
            $this->titulo(),
            $severidad,
            $fichero,
            $linea,
            $descripcion,
            $recomendacion,
            (string) $fragmento,
            $certeza,
            $tipo,
        );
    }

    /** Línea (1-based) de la primera coincidencia de una expresión regular, o 0. */
    protected function lineaDe(string $contenido, string $patron): int
    {
        if (preg_match($patron, $contenido, $m, PREG_OFFSET_CAPTURE)) {
            return substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
        }
        return 0;
    }

    /** Lee un fichero .env en un array clave => valor (sin comillas). */
    protected function leerEnv(string $relativa): ?array
    {
        $contenido = $this->proyecto->leer($relativa);
        if ($contenido === null) {
            return null;
        }
        $valores = [];
        foreach (preg_split('/\R/', $contenido) ?: [] as $i => $linea) {
            if (preg_match('/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)$/', $linea, $m)) {
                $valor = trim(preg_replace('/\s+#.*$/', '', $m[2]) ?? '');
                $valores[$m[1]] = ['valor' => trim($valor, "\"'"), 'linea' => $i + 1];
            }
        }
        return $valores;
    }
}
