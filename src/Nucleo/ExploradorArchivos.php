<?php
declare(strict_types=1);

namespace ScanerPhp\Nucleo;

/** Recorre el proyecto devolviendo rutas relativas de ficheros a analizar. */
final class ExploradorArchivos
{
    private const EXCLUIDOS_SIEMPRE = [
        'vendor', 'node_modules', '.git', '.svn', '.snapshots', '.idea', '.vscode',
        'storage', 'tmp', 'logs', 'bootstrap/cache', 'public/build', 'webroot/build',
    ];
    private const MAX_ARCHIVOS = 20000;
    private const MAX_PROFUNDIDAD = 32;
    private const MAX_BYTES = 2097152;

    private int $symlinksOmitidos = 0;
    private int $archivosGrandesOmitidos = 0;
    private bool $truncado = false;
    private bool $errorRecorrido = false;

    /** @param list<string> $excluidosExtra */
    public function __construct(
        private readonly string $raiz,
        private readonly bool $incluirTests = false,
        private readonly array $excluidosExtra = [],
    ) {
    }

    /** @return list<string> */
    public function avisos(): array
    {
        $avisos = [];
        if ($this->symlinksOmitidos > 0) {
            $avisos[] = "Se han omitido {$this->symlinksOmitidos} enlaces simbólicos para evitar salir del árbol del proyecto.";
        }
        if ($this->archivosGrandesOmitidos > 0) {
            $avisos[] = "Se han omitido {$this->archivosGrandesOmitidos} ficheros PHP de más de 2 MiB.";
        }
        if ($this->truncado) {
            $avisos[] = 'Análisis truncado: se ha alcanzado el límite de 20.000 ficheros o 32 niveles de profundidad.';
        }
        if ($this->errorRecorrido) {
            $avisos[] = 'No se pudo completar el recorrido: hay directorios inaccesibles; el análisis es parcial.';
        }
        return $avisos;
    }

    /** @return \Generator<string> rutas relativas */
    public function ficheros(): \Generator
    {
        $this->symlinksOmitidos = 0;
        $this->archivosGrandesOmitidos = 0;
        $this->truncado = false;
        $this->errorRecorrido = false;

        $excluidos = array_merge(self::EXCLUIDOS_SIEMPRE, array_map(fn ($r) => trim($r, '/'), $this->excluidosExtra));
        if (!$this->incluirTests) {
            $excluidos[] = 'tests';
        }

        $filtro = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($this->raiz, \FilesystemIterator::SKIP_DOTS),
            function (\SplFileInfo $actual) use ($excluidos): bool {
                if ($actual->isLink()) {
                    $this->symlinksOmitidos++;
                    return false;
                }

                $relativa = $this->relativa($actual->getPathname());
                $profundidad = substr_count($relativa, '/');
                if ($profundidad > self::MAX_PROFUNDIDAD) {
                    $this->truncado = true;
                    return false;
                }

                if ($actual->isDir()) {
                    return !in_array($relativa, $excluidos, true);
                }

                if (!str_ends_with($relativa, '.php')) {
                    return false;
                }

                $tamano = $actual->getSize();
                if ($tamano !== false && $tamano > self::MAX_BYTES) {
                    $this->archivosGrandesOmitidos++;
                    return false;
                }
                return true;
            }
        );

        $contador = 0;
        try {
            foreach (new \RecursiveIteratorIterator($filtro) as $fichero) {
                if ($contador >= self::MAX_ARCHIVOS) {
                    $this->truncado = true;
                    break;
                }
                $contador++;
                yield $this->relativa($fichero->getPathname());
            }
        } catch (\UnexpectedValueException) {
            // No ocultamos el error ni certificamos una auditoría parcial como completa.
            $this->errorRecorrido = true;
        }
    }

    private function relativa(string $absoluta): string
    {
        return ltrim(substr($absoluta, strlen($this->raiz)), '/');
    }
}
