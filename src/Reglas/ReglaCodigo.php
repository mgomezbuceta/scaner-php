<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas;

use PhpParser\Node;
use ScanerPhp\Analisis\Contexto;

/** Regla que inspecciona nodos del AST de cada fichero PHP. */
interface ReglaCodigo
{
    public function id(): string;

    public function titulo(): string;

    public function inspeccionar(Node $nodo, Contexto $contexto): void;
}
