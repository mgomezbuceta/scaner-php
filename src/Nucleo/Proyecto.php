<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

final class Proyecto
{
    /** @var array<string,array<string,mixed>>|null */
    private ?array $lock = null;
    private ?string $errorLock = null;

    public function __construct(
        public readonly string $ruta,
        public readonly TipoFramework $framework,
        public readonly ?string $versionFramework,
    ) {
    }

    public static function detectar(string $ruta): self
    {
        $real = realpath($ruta);
        if ($real === false || !is_dir($real)) {
            throw new \RuntimeException("La ruta no existe o no es un directorio: {$ruta}");
        }
        $proyecto = new self($real, TipoFramework::DESCONOCIDO, null);
        $paquetes = $proyecto->paquetesInstalados();

        foreach (['laravel/framework' => TipoFramework::LARAVEL, 'cakephp/cakephp' => TipoFramework::CAKEPHP] as $nombre => $tipo) {
            if (isset($paquetes[$nombre])) {
                return new self($real, $tipo, ltrim((string) $paquetes[$nombre]['version'], 'v'));
            }
        }
        // Sin composer.lock: deducir por estructura.
        if (is_file($real . '/artisan')) {
            return new self($real, TipoFramework::LARAVEL, null);
        }
        if (is_dir($real . '/src/Controller') && is_file($real . '/config/app.php')) {
            return new self($real, TipoFramework::CAKEPHP, null);
        }
        return $proyecto;
    }

    public function versionMayor(): ?int
    {
        if ($this->versionFramework === null || !preg_match('/^(\d+)/', $this->versionFramework, $m)) {
            return null;
        }
        return (int) $m[1];
    }

    public function esLaravel(): bool
    {
        return $this->framework === TipoFramework::LARAVEL;
    }

    public function esCake(): bool
    {
        return $this->framework === TipoFramework::CAKEPHP;
    }

    public function versionSoportada(): bool
    {
        $mayor = $this->versionMayor();
        return match ($this->framework) {
            TipoFramework::LARAVEL => $mayor === null || ($mayor >= 11 && $mayor <= 13),
            TipoFramework::CAKEPHP => $mayor === null || ($mayor >= 4 && $mayor <= 5),
            default => false,
        };
    }

    public function rutaAbsoluta(string $relativa): string
    {
        return $this->ruta . '/' . ltrim($relativa, '/');
    }

    public function existe(string $relativa): bool
    {
        return file_exists($this->rutaAbsoluta($relativa));
    }

    public function leer(string $relativa): ?string
    {
        $ruta = $this->rutaAbsoluta($relativa);
        if (!is_file($ruta) || !is_readable($ruta)) {
            return null;
        }
        $contenido = file_get_contents($ruta);
        return $contenido === false ? null : $contenido;
    }

    /** Devuelve el motivo por el que no se pudo interpretar composer.lock, si lo hay. */
    public function errorLock(): ?string
    {
        $this->paquetesInstalados();
        return $this->errorLock;
    }

    /**
     * Paquetes de composer.lock indexados por nombre (incluye 'dev' => bool).
     * @return array<string,array<string,mixed>>
     */
    public function paquetesInstalados(): array
    {
        if ($this->lock !== null) {
            return $this->lock;
        }
        $this->lock = [];
        if (!$this->existe('composer.lock')) {
            return $this->lock;
        }

        $json = $this->leer('composer.lock');
        if ($json === null) {
            $this->errorLock = 'el fichero existe pero no se pudo leer';
            return $this->lock;
        }

        try {
            $datos = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            $this->errorLock = 'JSON inválido: ' . $e->getMessage();
            return $this->lock;
        }

        if (!is_array($datos) || !isset($datos['packages'], $datos['packages-dev'])
            || !is_array($datos['packages']) || !is_array($datos['packages-dev'])) {
            $this->errorLock = "estructura inválida: se esperaban las listas 'packages' y 'packages-dev'";
            return $this->lock;
        }

        foreach (['packages' => false, 'packages-dev' => true] as $clave => $dev) {
            foreach ($datos[$clave] as $indice => $paquete) {
                if (!is_array($paquete) || !isset($paquete['name'], $paquete['version'])
                    || !is_string($paquete['name']) || !is_string($paquete['version'])) {
                    $this->errorLock = "entrada no válida en {$clave}[{$indice}]";
                    continue;
                }
                $paquete['dev'] = $dev;
                $this->lock[$paquete['name']] = $paquete;
            }
        }
        return $this->lock;
    }

    /** Paquetes declarados en "require" (no require-dev) de composer.json. */
    public function requiereEnProduccion(string $paquete): bool
    {
        $json = $this->leer('composer.json');
        $datos = $json === null ? null : json_decode($json, true);
        return is_array($datos) && isset($datos['require'][$paquete]);
    }

    /** Comprueba de forma aproximada si .gitignore cubre una ruta. */
    public function ignoradoPorGit(string $relativa): bool
    {
        $gitignore = $this->leer('.gitignore');
        if ($gitignore === null) {
            return false;
        }
        $relativa = ltrim($relativa, '/');
        foreach (preg_split('/\R/', $gitignore) ?: [] as $linea) {
            $patron = trim($linea);
            if ($patron === '' || str_starts_with($patron, '#') || str_starts_with($patron, '!')) {
                continue;
            }
            $patron = ltrim($patron, '/');
            if (fnmatch($patron, $relativa) || fnmatch($patron, basename($relativa)) || fnmatch(rtrim($patron, '/') . '/*', $relativa)) {
                return true;
            }
        }
        return false;
    }
}
