<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/**
 * Baseline guardada fuera del proyecto analizado para no modificar su código ni repositorio.
 */
final class Baseline
{
    private const MAX_BYTES = 10485760;

    /** @var array<string,true> */
    private array $huellas = [];

    public function __construct(public readonly string $fichero)
    {
        $directorio = dirname($fichero);
        if (is_link($directorio) || is_link($fichero)) {
            throw new \RuntimeException('La baseline no puede leerse a través de enlaces simbólicos.');
        }
        if (!file_exists($fichero)) {
            return;
        }
        if (!is_file($fichero) || (filesize($fichero) ?: 0) > self::MAX_BYTES
            || !@chmod($fichero, 0600) || !Permisos::privados($fichero)) {
            throw new \RuntimeException('La baseline no es un fichero regular válido, supera el tamaño permitido o no puede protegerse.');
        }

        $contenido = file_get_contents($fichero);
        if ($contenido === false) {
            throw new \RuntimeException('No se pudo leer la baseline.');
        }
        try {
            $datos = json_decode($contenido, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException('La baseline contiene JSON inválido.', 0, $e);
        }
        if (!is_array($datos) || !isset($datos['huellas']) || !is_array($datos['huellas']) || !array_is_list($datos['huellas'])) {
            throw new \RuntimeException('La baseline no tiene una estructura válida (se esperaba una lista de huellas).');
        }
        foreach ($datos['huellas'] as $huella) {
            if (!is_string($huella) || !preg_match('/^[a-f0-9]{40}$/D', $huella)) {
                throw new \RuntimeException('La baseline contiene una huella no válida.');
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
        return is_file($this->fichero) && !is_link($this->fichero);
    }

    public function contiene(Hallazgo $hallazgo): bool
    {
        return isset($this->huellas[$hallazgo->huella()]);
    }

    /** @param list<Hallazgo> $hallazgos */
    public function guardar(array $hallazgos, string $rutaProyecto): void
    {
        $directorio = dirname($this->fichero);
        if (is_link($directorio)) {
            throw new \RuntimeException('El directorio de baseline no puede ser un enlace simbólico.');
        }
        // Con --baseline=ruta/propia.json el directorio puede ser el del proyecto: cambiar sus
        // permisos lo dejaría inaccesible para el servidor web. El fichero sí es siempre 0600.
        $esPropio = !file_exists($directorio) || $directorio === dirname(self::rutaPorDefecto($rutaProyecto));
        if (!is_dir($directorio) && !@mkdir($directorio, 0700, true) && !is_dir($directorio)) {
            throw new \RuntimeException('No se pudo crear el directorio privado de baseline.');
        }
        if (!$esPropio && !is_writable($directorio)) {
            throw new \RuntimeException('El directorio indicado para la baseline no permite escritura.');
        }
        if ($esPropio && (!@chmod($directorio, 0700) || !Permisos::privados($directorio))) {
            throw new \RuntimeException('No se pudieron asegurar los permisos del directorio de baseline.');
        }

        $huellas = array_values(array_unique(array_map(fn (Hallazgo $h) => $h->huella(), $hallazgos)));
        sort($huellas);
        $datos = [
            'proyecto_id' => hash('sha256', $rutaProyecto),
            'generada' => date(DATE_ATOM),
            'total' => count($huellas),
            'huellas' => $huellas,
        ];
        try {
            $json = json_encode($datos, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
        } catch (\JsonException $e) {
            throw new \RuntimeException('No se pudo serializar la baseline.', 0, $e);
        }

        $temporal = tempnam($directorio, '.baseline-');
        if ($temporal === false) {
            throw new \RuntimeException('No se pudo crear un fichero temporal de baseline.');
        }
        try {
            if (!@chmod($temporal, 0600) || file_put_contents($temporal, $json, LOCK_EX) === false
                || !@chmod($temporal, 0600) || !Permisos::privados($temporal)) {
                throw new \RuntimeException('No se pudo escribir la baseline con permisos privados.');
            }
            if (!rename($temporal, $this->fichero) || !Permisos::privados($this->fichero)) {
                throw new \RuntimeException('No se pudo publicar la baseline con permisos privados.');
            }
        } finally {
            if (is_file($temporal) || is_link($temporal)) {
                @unlink($temporal);
            }
        }
        $this->huellas = array_fill_keys($huellas, true);
    }
}
