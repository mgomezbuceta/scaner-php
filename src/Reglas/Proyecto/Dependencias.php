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
        $url = self::API . '?' . implode('&', array_map(fn ($n) => 'packages[]=' . rawurlencode($n), $nombres));
        $cuerpo = null;
        if (function_exists('curl_init')) {
            $curl = curl_init($url);
            if ($curl === false) {
                return null;
            }
            try {
                if (!curl_setopt_array($curl, [
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_CONNECTTIMEOUT => 10,
                    CURLOPT_TIMEOUT => 30,
                    CURLOPT_FOLLOWLOCATION => true,
                    CURLOPT_MAXREDIRS => 3,
                    CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                    CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
                    CURLOPT_USERAGENT => 'scaner-php (+https://github.com/mgomezbuceta/scaner-php)',
                ])) {
                    return null;
                }
                $resultado = curl_exec($curl);
                $codigo = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
                $cuerpo = ($resultado !== false && $codigo === 200) ? (string) $resultado : null;
            } finally {
                curl_close($curl);
            }
        } else {
            $contexto = stream_context_create(['http' => [
                'timeout' => 30,
                // Sin cURL no seguimos redirecciones: el wrapper HTTP no permite
                // restringir de forma fiable el protocolo de cada salto a HTTPS.
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
                'header' => "User-Agent: scaner-php\r\n",
            ]]);
            $resultado = @file_get_contents($url, false, $contexto);
            $estados = array_values(array_filter($http_response_header ?? [], fn ($linea) => preg_match('/^HTTP\\/\\S+\\s+\\d{3}/', $linea)));
            $estadoFinal = $estados === [] ? null : end($estados);
            $cuerpo = ($resultado !== false && is_string($estadoFinal) && preg_match('/^HTTP\\/\\S+\\s+200(?:\\s|$)/', $estadoFinal))
                ? $resultado
                : null;
        }
        if ($cuerpo === null) {
            return null;
        }
        $datos = json_decode($cuerpo, true);
        return is_array($datos['advisories'] ?? null) ? $datos['advisories'] : null;
    }
}
