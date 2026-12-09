<?php
declare(strict_types=1);

namespace ScanerPhp\Analisis;

use PhpParser\Error;
use PhpParser\NodeTraverser;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use PhpParser\NodeVisitor\NameResolver;
use ScanerPhp\Nucleo\Hallazgo;
use ScanerPhp\Nucleo\Proyecto;
use ScanerPhp\Reglas\ReglaCodigo;

final class AnalizadorCodigo
{
    private Parser $parser;
    /** @var list<string> */
    public array $errores = [];
    public int $analizados = 0;

    /** @param list<ReglaCodigo> $reglas */
    public function __construct(
        private readonly Proyecto $proyecto,
        private readonly array $reglas,
        private readonly ?IndiceMetodos $indiceMetodos = null,
    ) {
        $this->parser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /** @return list<Hallazgo> */
    public function analizarFichero(string $relativa): array
    {
        $codigo = $this->proyecto->leer($relativa);
        if ($codigo === null) {
            return [];
        }
        try {
            $ast = $this->parser->parse($codigo);
        } catch (Error $e) {
            $this->errores[] = "{$relativa}: {$e->getMessage()}";
            return [];
        }
        if ($ast === null) {
            return [];
        }
        $this->analizados++;
        $contexto = new Contexto($this->proyecto, $relativa, $codigo, $this->indiceMetodos);
        $recorredor = new NodeTraverser();
        // Añade FQCN y nombres resueltos respetando namespaces e imports antes del análisis.
        $recorredor->addVisitor(new NameResolver(null, ['replaceNodes' => false]));
        $recorredor->addVisitor(new Visitante($contexto, $this->reglas));
        $recorredor->traverse($ast);
        return $contexto->hallazgos();
    }
}
