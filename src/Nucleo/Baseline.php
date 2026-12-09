<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/**
 * Baseline guardada FUERA del proyecto analizado (~/.config/scaner-php/baselines),
 * para no tocar el código ni el repositorio del proyecto.
 */
final class Baseline
{
    /** @var array<string,true> */
    private array $huellas = [];

    public function __construct(public readonly string $fichero)
    {
        if (is_file($fichero)) {
            $datos = json_decode((string) file_get_contents($fichero), true);
            foreach ($datos['huellas'] ?? [] as $huella) {
                $this->huellas[$huella] = true;
            }
        }
    }

    public static function rutaPorDefecto(string $rutaProyecto): string
    {
        $base = getenv('XDG_CONFIG_HOME') ?: ((getenv('HOME') ?: sys_get_temp_dir()) . '/.config');
        $nombre = preg_replace('/[^A-Za-z0-9_.-]/', '_', basename($rutaProyecto));
        return "{$base}/scaner-php/baselines/{$nombre}-" . substr(sha1($rutaProyecto), 0, 12) . '.json';
    }

    public function existe(): bool
    {
        return is_file($this->fichero);
    }

    public function contiene(Hallazgo $hallazgo): bool
    {
        return isset($this->huellas[$hallazgo->huella()]);
    }

    /** @param list<Hallazgo> $hallazgos */
    public function guardar(array $hallazgos, string $rutaProyecto): void
    {
        $directorio = dirname($this->fichero);
        if (!is_dir($directorio) && !mkdir($directorio, 0700, true) && !is_dir($directorio)) {
            throw new \RuntimeException("No se pudo crear el directorio {$directorio}");
        }
        $huellas = array_values(array_unique(array_map(fn (Hallazgo $h) => $h->huella(), $hallazgos)));
        sort($huellas);
        $datos = [
            'proyecto' => $rutaProyecto,
            'generada' => date(DATE_ATOM),
            'total' => count($huellas),
            'huellas' => $huellas,
        ];
        file_put_contents($this->fichero, json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
    }
}
