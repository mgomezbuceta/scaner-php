<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use Composer\Semver\Semver;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;

/** Vulnerabilidades conocidas en composer.lock, consultando la API de avisos de Packagist. */
final class Dependencias extends ReglaProyectoBase
{
    private const API = 'https://packagist.org/api/security-advisories/';
    private const LOTE = 40;
    private const MAX_RESPUESTA = 5242880;

    /** @var list<string> */
    public array $avisos = [];

    public function __construct(private readonly bool $conRed = true)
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
        if ($paquetes === []) {
            if ($this->proyecto->existe('composer.json') && !$this->proyecto->existe('composer.lock')) {
                $this->avisos[] = 'No hay composer.lock: no se pueden comprobar las dependencias.';
            }
            return;
        }
        if (!$this->conRed) {
            $this->avisos[] = 'Comprobación de dependencias desactivada; usa --con-red para consultar Packagist.';
            return;
        }
        foreach (array_chunk(array_keys($paquetes), self::LOTE) as $lote) {
            $respuesta = $this->consultar($lote);
            if ($respuesta === null) {
                $this->avisos[] = 'No se pudo consultar la API de avisos de Packagist; las dependencias no se han comprobado.';
                return;
            }
            foreach ($respuesta as $nombre => $avisos) {
                $paquete = $paquetes[$nombre] ?? null;
                if ($paquete === null || !is_array($avisos)) {
                    continue;
                }
                $this->evaluarPaquete($paquete, $avisos);
            }
        }
    }

    /** @param list<array<string,mixed>> $avisos */
    private function evaluarPaquete(array $paquete, array $avisos): void
    {
        $version = ltrim((string) $paquete['version'], 'v');
        if (str_starts_with($version, 'dev-') || str_ends_with($version, '-dev')) {
            return; // ramas de desarrollo: no comparables por versión
        }
        foreach ($avisos as $aviso) {
            $restriccion = (string) ($aviso['affectedVersions'] ?? '');
            try {
                if ($restriccion === '' || !Semver::satisfies($version, $restriccion)) {
                    continue;
                }
            } catch (\Throwable) {
                continue;
            }
            $severidad = $this->severidad($aviso['severity'] ?? null);
            if ($paquete['dev']) {
                $severidad = $severidad->rebajar();
            }
            $identificador = $aviso['cve'] ?? null ?: ($aviso['advisoryId'] ?? '');
            $this->reportar($severidad, 'composer.lock', 0,
                sprintf('%s %s%s: %s [%s] %s', $paquete['name'], $version, $paquete['dev'] ? ' (require-dev)' : '',
                    $aviso['title'] ?? 'vulnerabilidad', $identificador, $aviso['link'] ?? ''),
                "Actualiza {$paquete['name']} a una versión no afectada (afectadas: {$restriccion}). Ejecuta composer update {$paquete['name']} y revisa composer audit.",
                $paquete['name'] . ' ' . $version, Certeza::PROBABLE);
        }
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
            try {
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
            } finally {
                curl_close($curl);
            }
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
