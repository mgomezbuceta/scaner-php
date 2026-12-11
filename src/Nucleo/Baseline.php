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
        if (!is_file($fichero)) {
            return;
        }

        $contenido = file_get_contents($fichero);
        if ($contenido === false) {
            throw new \RuntimeException("No se pudo leer la baseline {$fichero}");
        }

        try {
            $datos = json_decode($contenido, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException("La baseline {$fichero} contiene JSON inválido: {$e->getMessage()}", 0, $e);
        }

        if (!is_array($datos) || !isset($datos['huellas']) || !is_array($datos['huellas']) || !array_is_list($datos['huellas'])) {
            throw new \RuntimeException("La baseline {$fichero} no tiene una estructura válida (se esperaba una lista 'huellas')");
        }

        foreach ($datos['huellas'] as $huella) {
            if (!is_string($huella) || !preg_match('/^[a-f0-9]{40}$/D', $huella)) {
                throw new \RuntimeException("La baseline {$fichero} contiene una huella no válida");
            }
            $this->huellas[$huella] = true;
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
        if (!is_dir($directorio) && !@mkdir($directorio, 0700, true) && !is_dir($directorio)) {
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

        try {
            $json = json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
        } catch (\JsonException $e) {
            throw new \RuntimeException("No se pudo serializar la baseline: {$e->getMessage()}", 0, $e);
        }

        $temporal = tempnam($directorio, '.baseline-');
        if ($temporal === false) {
            throw new \RuntimeException("No se pudo crear un fichero temporal en {$directorio}");
        }

        try {
            if (file_put_contents($temporal, $json, LOCK_EX) === false) {
                throw new \RuntimeException("No se pudo escribir el fichero temporal de la baseline en {$directorio}");
            }
            @chmod($temporal, 0600);
            if (!rename($temporal, $this->fichero)) {
                throw new \RuntimeException("No se pudo reemplazar la baseline {$this->fichero}");
            }
        } finally {
            if (is_file($temporal)) {
                @unlink($temporal);
            }
        }

        $this->huellas = array_fill_keys($huellas, true);
    }
}
