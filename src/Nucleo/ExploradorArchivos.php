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

    /** @param list<string> $excluidosExtra */
    public function __construct(
        private readonly string $raiz,
        private readonly bool $incluirTests = false,
        private readonly array $excluidosExtra = [],
    ) {
    }

    /** @return \Generator<string> rutas relativas */
    public function ficheros(): \Generator
    {
        $excluidos = array_merge(self::EXCLUIDOS_SIEMPRE, array_map(fn ($r) => trim($r, '/'), $this->excluidosExtra));
        if (!$this->incluirTests) {
            $excluidos[] = 'tests';
        }
        $filtro = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($this->raiz, \FilesystemIterator::SKIP_DOTS),
            function (\SplFileInfo $actual) use ($excluidos): bool {
                $relativa = $this->relativa($actual->getPathname());
                if ($actual->isLink()) {
                    return false;
                }
                if ($actual->isDir()) {
                    return !in_array($relativa, $excluidos, true);
                }
                return str_ends_with($relativa, '.php');
            }
        );
        foreach (new \RecursiveIteratorIterator($filtro) as $fichero) {
            yield $this->relativa($fichero->getPathname());
        }
    }

    private function relativa(string $absoluta): string
    {
        return ltrim(substr($absoluta, strlen($this->raiz)), '/');
    }
}
