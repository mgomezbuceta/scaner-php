<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use Composer\Semver\Intervals;
use Composer\Semver\Semver;
use Composer\Semver\VersionParser;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;

/**
 * Dependencias comprometidas o abandonadas. Usa composer.lock (versión instalada) y, si no
 * existe, las restricciones de composer.json (versiones que se podrían instalar).
 */
final class Dependencias extends ReglaProyectoBase
{
    private const API = 'https://packagist.org/api/security-advisories/';
    private const LOTE = 40;
    private const MAX_RESPUESTA = 5242880;

    /** @param (\Closure(list<string>):?array<string,mixed>)|null $consulta sustituye a la API en las pruebas */
    public function __construct(private readonly bool $conRed = true, private readonly ?\Closure $consulta = null)
    {
    }

    public function id(): string
    {
        return 'DEPENDENCIA_VULNERABLE';
    }

    public function titulo(): string
    {
        return 'Dependencia con vulnerabilidad conocida';
    }

    protected function revisar(): void
    {
        $paquetes = $this->proyecto->paquetesInstalados();
        if (($errorLock = $this->proyecto->errorLock()) !== null) {
            $this->avisos[] = "No se pudo analizar composer.lock: {$errorLock}. Las dependencias no se han comprobado.";
            return;
        }
        $restricciones = [];
        if ($paquetes === []) {
            if (!$this->proyecto->existe('composer.json') || $this->proyecto->existe('composer.lock')) {
                return;
            }
            $this->avisos[] = 'No hay composer.lock: solo se pueden revisar las versiones que permite composer.json, no las instaladas.';
            $restricciones = $this->restricciones();
        }
        $this->revisarAbandonados($paquetes);
        if (!$this->conRed) {
            $this->avisos[] = 'Comprobación de dependencias desactivada; usa --con-red para consultar Packagist.';
            return;
        }

        $publicos = array_filter($paquetes, $this->esDePackagist(...));
        if (($privados = count($paquetes) - count($publicos)) > 0) {
            // Sus nombres pueden revelar proyectos internos y Packagist no tiene avisos sobre ellos.
            $this->avisos[] = "{$privados} paquete(s) no proceden de Packagist: no se ha enviado su nombre ni se han comprobado.";
        }
        $avisos = $this->consultarTodos(array_keys($publicos + $restricciones));
        if ($avisos === null) {
            $this->avisos[] = 'No se pudo consultar la API de avisos de Packagist; las dependencias no se han comprobado.';
            return;
        }
        $ramas = 0;
        foreach ($publicos as $nombre => $paquete) {
            if ($this->esRama((string) $paquete['version'])) {
                $ramas++;
                continue;
            }
            $this->evaluarPaquete($paquete, $avisos[$nombre] ?? []);
        }
        if ($ramas > 0) {
            $this->avisos[] = "{$ramas} paquete(s) instalados desde una rama de desarrollo: su versión no se puede comparar con los avisos.";
        }
        foreach ($restricciones as $nombre => $restriccion) {
            $this->evaluarRestriccion($nombre, $restriccion, $avisos[$nombre] ?? []);
        }
    }

    /** @return array<string,array{texto:string,dev:bool}> paquetes de composer.json (sin php ni extensiones) */
    private function restricciones(): array
    {
        $datos = json_decode($this->proyecto->leer('composer.json') ?? '', true);
        if (!is_array($datos)) {
            $this->avisos[] = 'composer.json no contiene JSON válido: las dependencias no se han comprobado.';
            return [];
        }
        $restricciones = [];
        foreach (['require-dev' => true, 'require' => false] as $clave => $dev) {
            foreach (is_array($datos[$clave] ?? null) ? $datos[$clave] : [] as $nombre => $texto) {
                if (is_string($texto) && str_contains((string) $nombre, '/')) {
                    $restricciones[strtolower((string) $nombre)] = ['texto' => $texto, 'dev' => $dev];
                }
            }
        }
        return $restricciones;
    }

    private function esDePackagist(array $paquete): bool
    {
        return is_string($paquete['notification-url'] ?? null)
            && str_starts_with($paquete['notification-url'], 'https://packagist.org/');
    }

    private function esRama(string $version): bool
    {
        return str_starts_with($version, 'dev-') || str_ends_with($version, '-dev');
    }

    /** Composer anota en composer.lock los paquetes abandonados: no hace falta red. */
    private function revisarAbandonados(array $paquetes): void
    {
        foreach ($paquetes as $nombre => $paquete) {
            $abandonado = $paquete['abandoned'] ?? false;
            if ($abandonado === false) {
                continue;
            }
            $this->reportar(Severidad::BAJA, 'composer.lock', 0,
                "{$nombre} está abandonado por sus autores: no recibirá correcciones de seguridad.",
                is_string($abandonado) && $abandonado !== ''
                    ? "Sustitúyelo por {$abandonado}, el reemplazo que proponen sus autores."
                    : 'Busca una alternativa mantenida o asume su mantenimiento.',
                $nombre, Certeza::PROBABLE, TipoHallazgo::RECOMENDACION);
        }
    }

    /** @return array<string,list<array<string,mixed>>>|null */
    private function consultarTodos(array $nombres): ?array
    {
        $todos = [];
        foreach (array_chunk($nombres, self::LOTE) as $lote) {
            $respuesta = $this->consulta === null ? $this->consultar($lote) : ($this->consulta)($lote);
            if ($respuesta === null) {
                return null;
            }
            foreach ($respuesta as $nombre => $avisos) {
                if (is_array($avisos)) {
                    $todos[$nombre] = array_values(array_filter($avisos, 'is_array'));
                }
            }
        }
        return $todos;
    }

    /** @param list<array<string,mixed>> $avisos */
    private function evaluarPaquete(array $paquete, array $avisos): void
    {
        $version = ltrim((string) $paquete['version'], 'v');
        $corregida = null;
        foreach ($avisos as $aviso) {
            if (!$this->afecta($version, $aviso)) {
                continue;
            }
            $corregida ??= $this->versionCorregida($version, $avisos) ?? '';
            $severidad = $this->severidad($aviso['severity'] ?? null);
            if ($paquete['dev']) {
                $severidad = $severidad->rebajar();
            }
            $this->reportar($severidad, 'composer.lock', 0,
                sprintf('%s %s%s: %s', $paquete['name'], $version, $paquete['dev'] ? ' (require-dev)' : '', $this->resumenAviso($aviso)),
                $corregida === ''
                    ? "No consta una versión corregida de {$paquete['name']}. Revisa el aviso, aplica la mitigación que indique o sustituye la librería."
                    : "Actualiza {$paquete['name']} {$corregida} (composer update {$paquete['name']} --with-dependencies) y confirma el resultado con composer audit.",
                $paquete['name'] . ' ' . $version, Certeza::PROBABLE);
        }
    }

    /** @param array{texto:string,dev:bool} $restriccion @param list<array<string,mixed>> $avisos */
    private function evaluarRestriccion(string $nombre, array $restriccion, array $avisos): void
    {
        $analizador = new VersionParser();
        try {
            $permitidas = $analizador->parseConstraints($restriccion['texto']);
        } catch (\Throwable) {
            return;
        }
        $posibles = 0;
        foreach ($avisos as $aviso) {
            try {
                $afectadas = $analizador->parseConstraints((string) ($aviso['affectedVersions'] ?? ''));
                if (($aviso['affectedVersions'] ?? '') === '' || !Intervals::haveIntersections($permitidas, $afectadas)) {
                    continue;
                }
                $todas = Intervals::isSubsetOf($permitidas, $afectadas);
            } catch (\Throwable) {
                continue;
            }
            if (!$todas) {
                $posibles++;
                continue;
            }
            $severidad = $this->severidad($aviso['severity'] ?? null);
            $this->reportar($restriccion['dev'] ? $severidad->rebajar() : $severidad, 'composer.json', 0,
                "Todas las versiones de {$nombre} que permite composer.json están afectadas: " . $this->resumenAviso($aviso),
                "Cambia la restricción de {$nombre} para admitir una versión corregida (afectadas: {$aviso['affectedVersions']}).",
                $nombre, Certeza::PROBABLE);
        }
        if ($posibles > 0) {
            $this->reportar(Severidad::BAJA, 'composer.json', 0,
                "La restricción de {$nombre} admite versiones con {$posibles} aviso(s) de seguridad. Sin composer.lock no se puede saber cuál se instala.",
                'Versiona composer.lock y vuelve a analizar el proyecto; así se comprueba la versión exacta.',
                $nombre, Certeza::POTENCIAL, TipoHallazgo::RECOMENDACION);
        }
    }

    private function resumenAviso(array $aviso): string
    {
        $texto = static fn (string $clave): string => is_string($aviso[$clave] ?? null) ? $aviso[$clave] : '';
        $id = $texto('cve') ?: ($texto('remoteId') ?: $texto('advisoryId'));
        return trim(($texto('title') ?: 'vulnerabilidad') . " [{$id}] " . $texto('link'));
    }

    private function afecta(string $version, array $aviso): bool
    {
        $afectadas = $aviso['affectedVersions'] ?? null;
        try {
            return is_string($afectadas) && $afectadas !== '' && Semver::satisfies($version, $afectadas);
        } catch (\Throwable) {
            return false;
        }
    }

    /** Destino de la actualización («al menos a X» o «a una versión posterior a X»), si se puede deducir. */
    private function versionCorregida(string $version, array $avisos): ?string
    {
        $analizador = new VersionParser();
        $destino = null;
        for ($vuelta = 0; $vuelta < 100; $vuelta++) {
            $aviso = array_values(array_filter($avisos, fn (array $a): bool => $this->afecta($version, $a)))[0] ?? null;
            if ($aviso === null) {
                return $destino;
            }
            $siguiente = null;
            $incluida = false;
            $normalizada = $analizador->normalize($version);
            foreach (Intervals::get($analizador->parseConstraints($aviso['affectedVersions']))['numeric'] as $intervalo) {
                $fin = $intervalo->getEnd();
                if (in_array($fin->getOperator(), ['<', '<='], true) && Semver::satisfies($normalizada, "{$intervalo->getStart()->getOperator()}{$intervalo->getStart()->getVersion()}")
                    && version_compare($normalizada, $fin->getVersion(), $fin->getOperator())) {
                    $siguiente = $fin->getVersion();
                    $incluida = $fin->getOperator() === '<=';
                    break;
                }
            }
            if ($siguiente === null || preg_match('/^(\d+\.\d+\.\d+)(?:\.0)?(?:-dev)?$/', $siguiente, $m) !== 1 || (int) $m[1] > 9000000) {
                return null;
            }
            $version = $m[1];
            $destino = "al menos a {$version}";
            if ($incluida) {
                // «<=3.0.59» no dice cuál es la siguiente versión publicada, solo que debe ser posterior.
                $destino = "a una versión posterior a {$version}";
                $partes = explode('.', $version);
                $partes[2] = (string) ((int) $partes[2] + 1);
                $version = implode('.', $partes);
            }
        }
        return null;
    }

    private function severidad(mixed $texto): Severidad
    {
        if (!is_string($texto) || $texto === '') {
            return Severidad::MEDIA;
        }
        try {
            return Severidad::desdeTexto($texto);
        } catch (\InvalidArgumentException) {
            return Severidad::MEDIA;
        }
    }

    /**
     * @param list<string> $nombres
     * @return array<string,mixed>|null
     */
    private function consultar(array $nombres): ?array
    {
        // Solo se envían identificadores con el formato válido de nombre Composer.
        foreach ($nombres as $nombre) {
            if (!preg_match('#^[a-z0-9_.-]+/[a-z0-9_.-]+$#D', $nombre)) {
                return null;
            }
        }
        $url = self::API . '?' . implode('&', array_map(fn ($n) => 'packages[]=' . rawurlencode($n), $nombres));
        $cuerpo = null;
        if (function_exists('curl_init')) {
            $curl = curl_init($url);
            if ($curl === false) {
                return null;
            }
            $buffer = '';
            // El recurso se libera solo: curl_close() está obsoleta desde PHP 8.5.
            if (!curl_setopt_array($curl, [
                CURLOPT_RETURNTRANSFER => false,
                CURLOPT_CONNECTTIMEOUT => 10,
                CURLOPT_TIMEOUT => 30,
                // No se siguen redirecciones para no reenviar metadatos a otro host.
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_WRITEFUNCTION => static function ($recurso, string $trozo) use (&$buffer): int {
                    if (strlen($buffer) + strlen($trozo) > self::MAX_RESPUESTA) {
                        return 0;
                    }
                    $buffer .= $trozo;
                    return strlen($trozo);
                },
                CURLOPT_USERAGENT => 'scaner-php (+https://github.com/mgomezbuceta/scaner-php)',
            ])) {
                return null;
            }
            $resultado = curl_exec($curl);
            $codigo = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
            $cuerpo = ($resultado !== false && $codigo === 200) ? $buffer : null;
        } else {
            $contexto = stream_context_create(['http' => [
                'timeout' => 30,
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
                'header' => "User-Agent: scaner-php\r\n",
            ]]);
            $flujo = @fopen($url, 'rb', false, $contexto);
            if ($flujo !== false) {
                try {
                    $meta = stream_get_meta_data($flujo);
                    $estados = array_values(array_filter(
                        $meta['wrapper_data'] ?? [],
                        fn ($linea) => is_string($linea) && preg_match('/^HTTP\/\S+\s+\d{3}/', $linea)
                    ));
                    $estadoFinal = $estados === [] ? null : end($estados);
                    $resultado = stream_get_contents($flujo, self::MAX_RESPUESTA + 1);
                    $cuerpo = ($resultado !== false && strlen($resultado) <= self::MAX_RESPUESTA
                        && is_string($estadoFinal) && preg_match('/^HTTP\/\S+\s+200(?:\s|$)/', $estadoFinal))
                        ? $resultado
                        : null;
                } finally {
                    fclose($flujo);
                }
            }
        }
        if ($cuerpo === null) {
            return null;
        }
        $datos = json_decode($cuerpo, true);
        return is_array($datos['advisories'] ?? null) ? $datos['advisories'] : null;
    }

}
