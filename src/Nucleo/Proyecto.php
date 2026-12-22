<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

final class Proyecto
{
    private const MAX_BYTES_LECTURA = 10485760;
    /** @var array<string,array<string,mixed>>|null */
    private ?array $lock = null;
    private ?string $errorLock = null;
    /** @var list<string> */
    private array $avisos = [];
    private bool $permisoEnv = false;
    /** @var array<string,string> contenido de los .env autorizados */
    private array $env = [];
    private ?string $identidad = null;

    public function __construct(
        public readonly string $ruta,
        public readonly TipoFramework $framework,
        public readonly ?string $versionFramework,
        array $avisosIniciales = [],
    ) {
        $this->avisos = $avisosIniciales;
    }

    public static function detectar(string $ruta): self
    {
        $real = realpath($ruta);
        if ($real === false || !is_dir($real)) {
            throw new \RuntimeException('La ruta indicada no existe o no es un directorio.');
        }
        $proyecto = new self($real, TipoFramework::DESCONOCIDO, null);
        $paquetes = $proyecto->paquetesInstalados();

        foreach (['laravel/framework' => TipoFramework::LARAVEL, 'cakephp/cakephp' => TipoFramework::CAKEPHP] as $nombre => $tipo) {
            if (isset($paquetes[$nombre])) {
                return new self($real, $tipo, ltrim((string) $paquetes[$nombre]['version'], 'v'), $proyecto->avisos());
            }
        }
        // Sin composer.lock: deducir por estructura.
        if (is_file($real . '/artisan')) {
            return new self($real, TipoFramework::LARAVEL, null, $proyecto->avisos());
        }
        if (is_dir($real . '/src/Controller') && is_file($real . '/config/app.php')) {
            return new self($real, TipoFramework::CAKEPHP, null, $proyecto->avisos());
        }
        return $proyecto;
    }

    /** El contenido de los .env y de config/app_local.php solo se lee si el usuario lo ha autorizado. */
    public function permitirEnv(bool $permitido = true): void
    {
        $this->permisoEnv = $permitido;
    }

    /**
     * Ficheros de configuración local que exigen permiso, se puedan leer o no: los .env y, solo si
     * no hay ninguno, config/app_local.php de CakePHP, que entonces ocupa su lugar.
     *
     * @return list<string>
     */
    public function ficherosEnv(): array
    {
        $presente = function (string $relativa): bool {
            $ruta = $this->ruta . '/' . $relativa;
            // Sin acceso al directorio no se puede saber si el fichero existe: se trata como presente.
            return file_exists($ruta) || is_link($ruta) || (is_dir(dirname($ruta)) && !is_executable(dirname($ruta)));
        };
        if ($this->esLaravel()) {
            return array_values(array_filter(['.env'], $presente));
        }
        // Con config/ inaccesible tampoco se reconoce CakePHP: se comprueba en todo proyecto que no sea Laravel.
        $env = array_values(array_filter(['config/.env', '.env'], $presente));
        return $env !== [] ? $env : array_values(array_filter(['config/app_local.php'], $presente));
    }

    /** Motivo por el que un .env presente no se puede leer, sin llegar a abrirlo; null si es legible. */
    public function impedimentoEnv(string $relativa): ?string
    {
        $ruta = $this->ruta . '/' . $relativa;
        return match (true) {
            is_link($ruta) || is_link(dirname($ruta)) && dirname($ruta) !== $this->ruta
                => 'es o está dentro de un enlace simbólico, y scaner-php no sigue enlaces para no salir del proyecto. Analiza la URL del repositorio o una copia que contenga el fichero real',
            !is_executable(dirname($ruta)) => 'no hay permiso para acceder a su directorio',
            !is_file($ruta) => 'no es un fichero normal',
            !is_readable($ruta) => 'el usuario que ejecuta scaner-php no tiene permiso de lectura sobre él',
            filesize($ruta) > self::MAX_BYTES_LECTURA => 'supera el tamaño máximo de 10 MiB',
            default => null,
        };
    }

    /** Lee un .env ya autorizado y lo conserva en memoria: el análisis usa siempre ese mismo contenido. */
    public function cargarEnv(string $relativa): bool
    {
        $this->permisoEnv = true;
        $contenido = $this->leer($relativa);
        if ($contenido === null) {
            return false;
        }
        $this->env[$relativa] = $contenido;
        return true;
    }

    /** Clave estable para el seguimiento: la URL en un repositorio descargado, la ruta en uno local. */
    public function establecerIdentidad(string $identidad): void
    {
        $this->identidad = $identidad;
    }

    public function identidad(): string
    {
        return $this->identidad ?? $this->ruta;
    }

    /** Nombre para el informe, sin la ruta absoluta. */
    public function nombre(): string
    {
        return basename($this->identidad());
    }

    /** Indica si una ruta, exista o no, queda dentro del proyecto. */
    public function contiene(string $ruta): bool
    {
        $pendiente = '';
        $actual = $ruta;
        while (($real = realpath($actual)) === false) {
            $padre = dirname($actual);
            if ($padre === $actual) {
                return false;
            }
            $pendiente = '/' . basename($actual) . $pendiente;
            $actual = $padre;
        }
        return str_starts_with(rtrim($real, '/') . $pendiente . '/', rtrim($this->ruta, '/') . '/');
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

    /** @return list<string> */
    public function avisos(): array
    {
        return array_values(array_unique($this->avisos));
    }

    private function avisar(string $mensaje): void
    {
        $this->avisos[] = $mensaje;
    }

    public function rutaAbsoluta(string $relativa): string
    {
        $normalizada = $this->normalizarRelativa($relativa);
        if ($normalizada === null) {
            $this->avisar('Se ha omitido una ruta relativa inválida por seguridad.');
            return $this->ruta . '/.scaner-ruta-omitida';
        }
        $actual = $this->ruta;
        foreach (explode('/', $normalizada) as $parte) {
            $actual .= DIRECTORY_SEPARATOR . $parte;
            if (is_link($actual)) {
                $this->avisar('Se ha omitido una ruta de configuración que atraviesa un enlace simbólico.');
                return $this->ruta . '/.scaner-enlace-omitido';
            }
        }
        return $actual;
    }

    public function existe(string $relativa): bool
    {
        return $this->rutaSegura($relativa) !== null;
    }

    public function leer(string $relativa): ?string
    {
        if (isset($this->env[$relativa])) {
            return $this->env[$relativa];
        }
        $ruta = $this->rutaSegura($relativa);
        if ($ruta === null) {
            return null;
        }
        if (!$this->permisoEnv && !$this->esLaravel() && $this->normalizarRelativa($relativa) === 'config/app_local.php') {
            return null;
        }
        if (!$this->permisoEnv && preg_match('/^\.env(?!\.(?:example|dist|sample|template)$)(?:\..*)?$/i', basename($relativa))) {
            return null;
        }

        if (!is_file($ruta) || is_link($ruta)) {
            if (file_exists($ruta)) $this->avisar('Se ha omitido un elemento que no es un fichero regular.');
            return null;
        }
        $handle = @fopen($ruta, 'rb');
        if ($handle === false) {
            $this->avisar('No se pudo leer un fichero de configuración del proyecto.');
            return null;
        }
        try {
            $abierto = fstat($handle);
            $rutaActual = realpath($ruta);
            $raiz = realpath($this->ruta);
            $actual = lstat($ruta);
            if ($abierto === false || $actual === false || $rutaActual === false || $raiz === false
                || (($abierto['mode'] & 0170000) !== 0100000)
                || (($actual['mode'] & 0170000) !== 0100000)
                || $abierto['dev'] !== $actual['dev'] || $abierto['ino'] !== $actual['ino']
                || !str_starts_with($rutaActual, rtrim($raiz, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
                || $abierto['size'] > self::MAX_BYTES_LECTURA) {
                $this->avisar('Se ha omitido un fichero por cambio concurrente, tipo no regular, acceso inseguro o tamaño superior a 10 MiB.');
                return null;
            }
            $contenido = stream_get_contents($handle, self::MAX_BYTES_LECTURA + 1);
            if ($contenido === false || strlen($contenido) > self::MAX_BYTES_LECTURA) {
                $this->avisar('No se pudo completar la lectura de un fichero de configuración.');
                return null;
            }
            return $contenido;
        } finally {
            fclose($handle);
        }
    }

    private function normalizarRelativa(string $relativa): ?string
    {
        if ($relativa === '' || str_contains($relativa, chr(0)) || str_contains($relativa, chr(92))
            || str_starts_with($relativa, '/') || preg_match('/^[A-Za-z]:/', $relativa)) {
            return null;
        }
        $partes = explode('/', $relativa);
        if (in_array('..', $partes, true)) {
            return null;
        }
        $partes = array_values(array_filter($partes, fn (string $parte) => $parte !== '' && $parte !== '.'));
        return $partes === [] ? null : implode('/', $partes);
    }

    private function rutaSegura(string $relativa): ?string
    {
        $normalizada = $this->normalizarRelativa($relativa);
        if ($normalizada === null) {
            $this->avisar('Se ha rechazado una ruta relativa inválida durante el análisis.');
            return null;
        }
        $actual = $this->ruta;
        foreach (explode('/', $normalizada) as $parte) {
            $actual .= DIRECTORY_SEPARATOR . $parte;
            if (is_link($actual)) {
                $this->avisar('Se ha omitido un fichero o directorio enlazado simbólicamente.');
                return null;
            }
        }
        $real = realpath($actual);
        $raiz = realpath($this->ruta);
        if ($real === false || $raiz === false) {
            if (file_exists($actual)) $this->avisar('No se pudo resolver de forma segura una ruta del proyecto.');
            return null;
        }
        if (!str_starts_with($real, rtrim($raiz, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
            $this->avisar('Se ha rechazado una ruta que apunta fuera del árbol del proyecto.');
            return null;
        }
        return $real;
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
        // En .gitignore decide el último patrón que coincide, y '!' vuelve a incluir la ruta.
        $ignorado = false;
        foreach (preg_split('/\R/', $gitignore) ?: [] as $linea) {
            $patron = trim($linea);
            if ($patron === '' || str_starts_with($patron, '#')) {
                continue;
            }
            $negado = str_starts_with($patron, '!');
            $patron = ltrim($negado ? substr($patron, 1) : $patron, '/');
            if (fnmatch($patron, $relativa) || fnmatch($patron, basename($relativa)) || fnmatch(rtrim($patron, '/') . '/*', $relativa)) {
                $ignorado = !$negado;
            }
        }
        return $ignorado;
    }
}
